package warpmasque

import (
	"context"
	"crypto/ecdsa"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"

	"golang.org/x/net/http2"
)

const (
	defaultMTU               = 1280
	defaultServerPort        = 443
	defaultKeepAlivePeriod   = 30 * time.Second
	defaultInitialPacketSize = 1242
	// Worst case per IP packet: short header with a 20-byte connection ID and a 4-byte packet number (25), AEAD tag
	// (16), DATAGRAM frame header (3), quarter stream ID and context ID (2).
	datagramOverhead = 46
)

var (
	_ adapter.FlowOutbound               = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener    = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination = (*Endpoint)(nil)
	_ tun.Port                           = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WARPMASQUEEndpointOptions](registry, C.TypeMASQUE, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx             context.Context
	router          adapter.Router
	logger          log.ContextLogger
	dnsRouter       adapter.DNSRouter
	loopContext     context.Context
	cancelLoop      context.CancelFunc
	outboundDialer  N.Dialer
	handshakeDialer N.Dialer
	serverName      string
	serverAddr      M.Socksaddr
	tlsOptions      option.OutboundTLSOptions
	privateKey      *ecdsa.PrivateKey
	privateKeyPEM   string
	timeFunc        func() time.Time
	quicConfig      *quic.Config
	h2Transport     *http2.Transport
	versionFallback bool
	http2Only       bool
	localAddresses  []netip.Prefix
	mtu             uint32
	system          bool
	deviceOptions   *device.Options
	device          device.Device
	startOnce       sync.Once
	startErr        error
	access          sync.Mutex
	conn            masquetransport.Conn
	ready           chan struct{}
	cancelConnect   context.CancelFunc
	loopDone        chan struct{}
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WARPMASQUEEndpointOptions) (adapter.Endpoint, error) {
	if options.Server == "" {
		return nil, E.New("missing `server`")
	}
	if len(options.Address) == 0 {
		return nil, E.New("missing `address`")
	}
	for addressIndex, address := range options.Address {
		if !address.IsValid() {
			return nil, E.New("`address[", addressIndex, "]` is invalid")
		}
	}
	switch options.HTTPVersion {
	case 0, 2, 3:
	default:
		return nil, E.New("unknown HTTP version: ", options.HTTPVersion)
	}
	if options.HandshakeDetour.Tag != "" {
		if options.Detour.Tag != "" {
			return nil, E.New("`handshake_detour` is conflict with `detour`")
		}
		if options.HTTPVersion == 2 {
			return nil, E.New("`handshake_detour` requires HTTP/3")
		}
	}
	tlsOptions, err := newTLSOptions(options)
	if err != nil {
		return nil, err
	}
	privateKey, privateKeyPEM, err := loadPrivateKey(options.PrivateKey)
	if err != nil {
		return nil, err
	}
	timeFunc := ntp.TimeFuncFromContext(ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	connectTLSOptions, err := clientTLSOptions(tlsOptions, privateKey, privateKeyPEM, timeFunc())
	if err != nil {
		return nil, err
	}
	useHTTP3 := options.HTTPVersion != 2
	useHTTP2 := options.HTTPVersion == 2 || !options.DisableVersionFallback && options.HandshakeDetour.Tag == ""
	stdConfig, err := tls.NewSTDClient(ctx, logger, options.Server, connectTLSOptions)
	if err != nil {
		return nil, err
	}
	if useHTTP2 || options.HandshakeDetour.Tag != "" {
		_, err = tls.NewClient(ctx, logger, options.Server, connectTLSOptions)
		if err != nil {
			return nil, err
		}
	}
	mtu := endpointMTU(options)
	quicConfig := newQUICConfig(options, stdConfig.HandshakeTimeout())
	h2Transport, err := http2.ConfigureTransports(&http.Transport{
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     int(options.StreamReceiveWindow.Value()),
			MaxReceiveBufferPerConnection: int(options.ConnectionReceiveWindow.Value()),
			MaxConcurrentStreams:          options.MaxConcurrentStreams,
			SendPingTimeout:               quicConfig.KeepAlivePeriod,
			PingTimeout:                   time.Duration(options.IdleTimeout),
		},
	})
	if err != nil {
		return nil, E.Cause(err, "configure HTTP/2 transport")
	}
	h2Transport.DisableCompression = true
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   options.ServerIsDomain(),
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	var handshakeDialer N.Dialer
	if options.HandshakeDetour.Tag != "" {
		handshakeDialer, err = dialer.New(ctx, option.DialerOptions{Detour: options.HandshakeDetour}, false)
		if err != nil {
			return nil, err
		}
	}
	serverAddr := options.ServerOptions.Build()
	if serverAddr.Port == 0 {
		serverAddr.Port = defaultServerPort
	}
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	loopContext, cancelLoop := context.WithCancel(ctx)
	ep := &Endpoint{
		Adapter:         endpoint.NewAdapter(C.TypeMASQUE, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, common.FilterNotDefault([]string{options.Detour.Tag, options.HandshakeDetour.Tag})),
		ctx:             ctx,
		router:          router,
		logger:          logger,
		dnsRouter:       service.FromContext[adapter.DNSRouter](ctx),
		loopContext:     loopContext,
		cancelLoop:      cancelLoop,
		outboundDialer:  outboundDialer,
		handshakeDialer: handshakeDialer,
		serverName:      options.Server,
		serverAddr:      serverAddr,
		tlsOptions:      tlsOptions,
		privateKey:      privateKey,
		privateKeyPEM:   privateKeyPEM,
		timeFunc:        timeFunc,
		quicConfig:      quicConfig,
		h2Transport:     h2Transport,
		versionFallback: useHTTP3 && useHTTP2,
		http2Only:       !useHTTP3,
		localAddresses:  options.Address,
		mtu:             mtu,
		system:          options.System,
		ready:           make(chan struct{}),
	}
	ep.deviceOptions = &device.Options{
		Context:         ctx,
		Logger:          logger,
		System:          options.System,
		Handler:         ep,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		UDPMapping:      tun.NATMapping(options.UDPMapping),
		UDPFiltering:    tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: service.FromContext[adapter.NetworkManager](ctx).InterfaceFinder(),
		Name:            options.Name,
		NamePrefix:      "masque",
		MTU:             mtu,
		Configuration: device.Configuration{
			MTU:     mtu,
			Address: options.Address,
		},
	}
	return ep, nil
}

// newTLSOptions requires TLS and turns peer_public_key into a server key pin; the client certificate is added per dial.
func newTLSOptions(options option.WARPMASQUEEndpointOptions) (option.OutboundTLSOptions, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return option.OutboundTLSOptions{}, C.ErrTLSRequired
	}
	tlsOptions := *options.TLS
	if tlsOptions.Reality != nil && tlsOptions.Reality.Enabled {
		return option.OutboundTLSOptions{}, E.New("reality is not supported")
	}
	if len(tlsOptions.ClientCertificate) > 0 || tlsOptions.ClientCertificatePath != "" || len(tlsOptions.ClientKey) > 0 || tlsOptions.ClientKeyPath != "" {
		return option.OutboundTLSOptions{}, E.New("`tls.client_certificate` and `tls.client_key` are derived from `private_key`")
	}
	if options.PeerPublicKey != "" {
		if len(tlsOptions.CertificatePublicKeySHA256) > 0 {
			return option.OutboundTLSOptions{}, E.New("`peer_public_key` is conflict with `tls.certificate_public_key_sha256`")
		}
		if len(tlsOptions.Certificate) > 0 || tlsOptions.CertificatePath != "" {
			return option.OutboundTLSOptions{}, E.New("`peer_public_key` is conflict with `tls.certificate` and `tls.certificate_path`")
		}
		publicKeySHA256, err := peerPublicKeySHA256(options.PeerPublicKey)
		if err != nil {
			return option.OutboundTLSOptions{}, err
		}
		tlsOptions.CertificatePublicKeySHA256 = badoption.Listable[[]byte]{publicKeySHA256}
	}
	return tlsOptions, nil
}

func loadPrivateKey(content string) (*ecdsa.PrivateKey, string, error) {
	if content == "" {
		return nil, "", E.New("missing `private_key`")
	}
	privateKey, err := parsePrivateKey(content)
	if err != nil {
		return nil, "", err
	}
	privateKeyPEM, err := encodePrivateKey(privateKey)
	if err != nil {
		return nil, "", E.Cause(err, "encode private_key")
	}
	return privateKey, privateKeyPEM, nil
}

func endpointMTU(options option.WARPMASQUEEndpointOptions) uint32 {
	if options.MTU == 0 {
		return defaultMTU
	}
	return options.MTU
}

func newQUICConfig(options option.WARPMASQUEEndpointOptions, handshakeTimeout time.Duration) *quic.Config {
	keepAlivePeriod := time.Duration(options.KeepAlivePeriod)
	if keepAlivePeriod == 0 {
		keepAlivePeriod = defaultKeepAlivePeriod
	}
	quicConfig := &quic.Config{
		HandshakeIdleTimeout:           handshakeTimeout,
		MaxIdleTimeout:                 time.Duration(options.IdleTimeout),
		InitialStreamReceiveWindow:     options.StreamReceiveWindow.Value(),
		MaxStreamReceiveWindow:         options.StreamReceiveWindow.Value(),
		InitialConnectionReceiveWindow: options.ConnectionReceiveWindow.Value(),
		MaxConnectionReceiveWindow:     options.ConnectionReceiveWindow.Value(),
		KeepAlivePeriod:                keepAlivePeriod,
		InitialPacketSize:              defaultInitialPacketSize,
		DisablePathMTUDiscovery:        options.DisablePathMTUDiscovery,
		EnableDatagrams:                true,
	}
	if options.InitialPacketSize > 0 {
		quicConfig.InitialPacketSize = uint16(options.InitialPacketSize)
	} else if options.DisablePathMTUDiscovery {
		// Without PMTUD the packet size never grows, so it must fit a full-MTU packet from the start.
		quicConfig.InitialPacketSize = uint16(min(endpointMTU(options)+datagramOverhead, math.MaxUint16))
	}
	if options.HandshakeDetour.Tag != "" {
		// After a move Cloudflare starts over at the largest size allowed, with the check of the new path inside such
		// packets. A path that drops them goes silent, so allow no more than a full-MTU packet needs.
		quicConfig.MaxUDPPayloadSize = uint16(min(endpointMTU(options)+datagramOverhead, math.MaxUint16))
	}
	if options.MaxConcurrentStreams > 0 {
		quicConfig.MaxIncomingStreams = int64(options.MaxConcurrentStreams)
	}
	return quicConfig
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.device = tunnelDevice
		e.deviceOptions = nil
		scope.Add(e.close)
	case adapter.StartStatePostStart:
		// Dials during preStart (rule-set downloads, DNS) happen before PostStart, so the carrier comes up on first use.
		if !e.system {
			return nil
		}
		// OS-routed traffic enters a system device without passing a dial hook.
		return e.ensureStarted()
	}
	return nil
}

func (e *Endpoint) ensureStarted() error {
	e.startOnce.Do(func() {
		if e.loopContext.Err() != nil {
			e.startErr = net.ErrClosed
			return
		}
		err := e.device.Start()
		if err != nil {
			e.startErr = E.Cause(err, "start device")
			return
		}
		loopDone := make(chan struct{})
		e.access.Lock()
		e.loopDone = loopDone
		e.access.Unlock()
		go e.loop(loopDone)
	})
	return e.startErr
}

func (e *Endpoint) close() error {
	e.cancelLoop()
	// Waits out an in-flight ensureStarted and keeps any later one from starting the device or loop.
	e.startOnce.Do(func() {
		e.startErr = net.ErrClosed
	})
	e.access.Lock()
	conn := e.conn
	e.clearConnLocked()
	loopDone := e.loopDone
	e.access.Unlock()
	if conn != nil {
		conn.Close()
	}
	err := e.device.Close()
	if loopDone != nil {
		<-loopDone
	}
	return err
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e.access.Lock()
	conn := e.conn
	e.clearConnLocked()
	cancelConnect := e.cancelConnect
	e.access.Unlock()
	if cancelConnect != nil {
		cancelConnect()
	}
	if conn != nil {
		go conn.Close()
	}
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	// The tun inbound's GSO check probes without a destination; that is not a use.
	if !destination.IsValid() {
		return adapter.PreMatchFlow
	}
	err := e.ensureStarted()
	if err != nil {
		e.logger.Error(E.Cause(err, "start MASQUE"))
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.device.PortMTU()
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if e.isLocalAddress(destination.Addr()) {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return adapter.JudgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(e.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	if e.isLocalAddress(destination.Addr) {
		metadata.OriginDestination = destination
		destination.Addr = loopbackAddressFor(destination.Addr)
	}
	metadata.Destination = destination
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	if e.isLocalAddress(destination.Addr) {
		metadata.OriginDestination = destination
		destination.Addr = loopbackAddressFor(destination.Addr)
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, destination)
	}
	metadata.Destination = destination
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (e *Endpoint) isLocalAddress(address netip.Addr) bool {
	for _, localPrefix := range e.localAddresses {
		if address == localPrefix.Addr() {
			return true
		}
	}
	return false
}

func loopbackAddressFor(address netip.Addr) netip.Addr {
	if address.Is4() {
		return netip.AddrFrom4([4]uint8{127, 0, 0, 1})
	}
	return netip.IPv6Loopback()
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	err := e.ensureStarted()
	if err != nil {
		return nil, err
	}
	e.waitReady(ctx)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.device.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	err := e.ensureStarted()
	if err != nil {
		return nil, netip.Addr{}, err
	}
	e.waitReady(ctx)
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, e.device, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(e.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(e.logger, packetConn), netip.Addr{}, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}
