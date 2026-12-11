package sstp

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	"github.com/sagernet/sing-box/transport/sstp"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.SSTPEndpointOptions](registry, C.TypeSSTP, NewEndpoint)
}

var (
	_ adapter.FlowOutbound               = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener    = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint           = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination = (*Endpoint)(nil)
	_ sstp.ClientHandler                 = (*Endpoint)(nil)
)

type Endpoint struct {
	endpoint.Adapter
	ctx            context.Context
	router         adapter.Router
	logger         log.ContextLogger
	network        adapter.NetworkManager
	dnsRouter      adapter.DNSRouter
	system         bool
	onDemand       bool
	client         *sstp.Client
	deviceOptions  *device.Options
	device         device.Device
	stateAccess    sync.Mutex
	deviceStarted  bool
	localAddresses atomic.Pointer[[]netip.Prefix]
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSTPEndpointOptions) (adapter.Endpoint, error) {
	if options.MTU == 0 {
		options.MTU = sstp.DefaultMTU
	}
	if options.ServerPort == 0 {
		options.ServerPort = 443
	}
	// PAP carries each in a one byte length field.
	if len(options.Username) > 255 || len(options.Password) > 255 {
		return nil, E.New("username and password must be at most 255 bytes")
	}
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
	// SSTP always runs over TLS.
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	tlsOptions.Enabled = true
	// The handshake is HTTP/1.1; without this a uTLS fingerprint offers its browser's h2 as well.
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{"http/1.1"}
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	e := &Endpoint{
		Adapter:   endpoint.NewAdapterWithDialerOptions(C.TypeSSTP, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:       ctx,
		router:    router,
		logger:    logger,
		network:   service.FromContext[adapter.NetworkManager](ctx),
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		system:    options.System,
		onDemand:  options.OnDemand,
	}
	e.localAddresses.Store(&[]netip.Prefix{})
	e.deviceOptions = &device.Options{
		Context:         ctx,
		Logger:          logger,
		System:          options.System,
		Handler:         e,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		InterfaceFinder: e.network.InterfaceFinder(),
		Name:            options.Name,
		NamePrefix:      "sstp",
		MTU:             options.MTU,
		Configuration:   device.Configuration{MTU: options.MTU},
	}
	e.client = sstp.NewClient(sstp.ClientOptions{
		Context:   ctx,
		Logger:    logger,
		Dialer:    outboundDialer,
		Server:    options.ServerOptions.Build(),
		TLSConfig: tlsConfig,
		Username:  options.Username,
		Password:  options.Password,
		MTU:       options.MTU,
		Handler:   e,
	})
	return e, nil
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.ctx)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.device = tunnelDevice
		e.deviceOptions = nil
		scope.Add(e.client.Close)
	case adapter.StartStatePostStart:
		e.client.Start()
	}
	return nil
}

func (e *Endpoint) UpdateConfiguration(configuration sstp.Configuration) error {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	err := e.device.UpdateConfiguration(device.Configuration{
		MTU:       configuration.MTU,
		Address:   configuration.Address,
		BlockIPv6: true,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	if !e.deviceStarted {
		err = e.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		e.deviceStarted = true
	}
	if !slices.Equal(*e.localAddresses.Load(), configuration.Address) {
		e.logger.Info("assigned ", strings.Join(common.Map(configuration.Address, netip.Prefix.String), " "),
			", server DNS ", strings.Join(common.Map(configuration.DNS, netip.Addr.String), " "))
	}
	e.localAddresses.Store(&configuration.Address)
	return nil
}

func (e *Endpoint) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	err := e.device.WaitWriteInboundBuffers(packetBuffers)
	buf.ReleaseMulti(packetBuffers)
	return err
}

func (e *Endpoint) FrontHeadroom() int {
	return e.device.FrontHeadroom()
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e.client.RestartSession()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	if keep {
		e.client.Resume()
	} else {
		e.client.Suspend()
	}
}

// waitReady holds a dial while the session comes up, as Throne's probes expect from tunnels other than OpenVPN and OpenConnect.
// WaitReady returns the last connect error at once, so a failing server still fails fast.
func (e *Endpoint) waitReady(ctx context.Context) error {
	if e.onDemand {
		e.client.Resume()
	}
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	return e.client.WaitReady(waitCtx)
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.device.PortMTU()
}

func (e *Endpoint) UpstreamPort() any {
	return e.device
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	return e.device.DetachReturn(returnPath)
}

func (e *Endpoint) isLocalAddress(address netip.Addr) bool {
	return slices.ContainsFunc(*e.localAddresses.Load(), func(prefix netip.Prefix) bool {
		return address == prefix.Addr()
	})
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if e.isLocalAddress(destination.Addr()) {
		if e.system {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		return adapter.JudgeHostFlow(e.ctx, e.network, e.logger, network, source, destination)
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

func (e *Endpoint) WritePackets(packets [][]byte) error {
	if e.onDemand {
		e.client.Resume()
	}
	if !e.client.Ready() {
		return E.New("endpoint is not ready yet")
	}
	return e.client.WritePacketBuffers(common.Map(packets, func(packet []byte) *buf.Buffer {
		return buf.As(packet).ToOwned()
	}))
}

func (e *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if e.onDemand {
		e.client.Resume()
	}
	return e.client.WritePacketBuffers(packetBuffers)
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
	err := e.waitReady(ctx)
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
		if lookupErr != nil {
			return nil, lookupErr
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
	err := e.waitReady(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
		if lookupErr != nil {
			return nil, netip.Addr{}, lookupErr
		}
		packetConn, destinationAddress, listenErr := N.ListenSerial(ctx, e.device, destination, destinationAddresses)
		if listenErr != nil {
			return nil, netip.Addr{}, listenErr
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
