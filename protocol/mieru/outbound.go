package mieru

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

type Outbound struct {
	outbound.Adapter
	dialer N.Dialer
	logger log.ContextLogger
	client mieruclient.Client
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register(registry, C.TypeMieru, NewOutbound)
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, M.IsDomainName(options.Server))
	if err != nil {
		return nil, err
	}

	config, err := buildMieruClientConfig(options, mieruDialer{dialer: outboundDialer})
	if err != nil {
		return nil, err
	}
	c := mieruclient.NewClient()
	if err := c.Store(config); err != nil {
		return nil, E.Cause(err, "store mieru client config")
	}
	if err := c.Start(); err != nil {
		return nil, E.Cause(err, "start mieru client")
	}
	logger.InfoContext(ctx, "mieru client is started")

	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeMieru, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		dialer:  outboundDialer,
		logger:  logger,
		client:  c,
	}, nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
		d, err := socksAddrToNetAddrSpec(destination, "tcp")
		if err != nil {
			return nil, E.Cause(err, "failed to convert destination address")
		}
		return o.client.DialContext(ctx, d)
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		d, err := socksAddrToNetAddrSpec(destination, "udp")
		if err != nil {
			return nil, E.Cause(err, "failed to convert destination address")
		}
		streamConn, err := o.client.DialContext(ctx, d)
		if err != nil {
			return nil, err
		}
		return &streamer{
			PacketConn: mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(streamConn)),
			Remote:     destination,
		}, nil
	default:
		return nil, os.ErrInvalid
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	o.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
	d, err := socksAddrToNetAddrSpec(destination, "udp")
	if err != nil {
		return nil, E.Cause(err, "failed to convert destination address")
	}
	streamConn, err := o.client.DialContext(ctx, d)
	if err != nil {
		return nil, err
	}
	return mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(streamConn)), nil
}

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return common.Close(o.client)
	})
	return nil
}

// mieruDialer is an adapter to mieru dialer interface.
type mieruDialer struct {
	dialer N.Dialer
}

func (md mieruDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	addr := M.ParseSocksaddr(address)
	return md.dialer.DialContext(ctx, network, addr)
}

func (md mieruDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	addr := M.ParseSocksaddr(raddr)
	return md.dialer.ListenPacket(ctx, addr)
}

var (
	_ mierucommon.Dialer       = (*mieruDialer)(nil)
	_ mierucommon.PacketDialer = (*mieruDialer)(nil)
)

// streamer converts a net.PacketConn to a net.Conn.
type streamer struct {
	net.PacketConn
	Remote net.Addr
}

var _ net.Conn = (*streamer)(nil)

func (s *streamer) Read(b []byte) (n int, err error) {
	n, _, err = s.PacketConn.ReadFrom(b)
	return
}

func (s *streamer) Write(b []byte) (n int, err error) {
	return s.WriteTo(b, s.Remote)
}

func (s *streamer) RemoteAddr() net.Addr {
	return s.Remote
}

// socksAddrToNetAddrSpec converts a Socksaddr object to NetAddrSpec, and overrides the network.
func socksAddrToNetAddrSpec(sa M.Socksaddr, network string) (mierumodel.NetAddrSpec, error) {
	var nas mierumodel.NetAddrSpec
	if err := nas.From(sa); err != nil {
		return nas, err
	}
	nas.Net = network
	return nas, nil
}

func buildMieruClientConfig(options option.MieruOutboundOptions, dialer mieruDialer) (*mieruclient.ClientConfig, error) {
	if options.Server == "" {
		return nil, E.New("missing server address")
	}
	if options.UserName == "" {
		return nil, E.New("missing username")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	portBindings, err := buildMieruPortBindings(options)
	if err != nil {
		return nil, err
	}
	server := &mierupb.ServerEndpoint{
		PortBindings: portBindings,
	}
	if M.IsDomainName(options.Server) {
		server.DomainName = proto.String(options.Server)
	} else {
		server.IpAddress = proto.String(options.Server)
	}
	profile := &mierupb.ClientProfile{
		ProfileName: proto.String("sing-box"),
		User: &mierupb.User{
			Name:     proto.String(options.UserName),
			Password: proto.String(options.Password),
		},
		Servers: []*mierupb.ServerEndpoint{server},
	}
	if options.Multiplexing != "" {
		level, loaded := mierupb.MultiplexingLevel_value[options.Multiplexing]
		if !loaded {
			return nil, E.New("unknown multiplexing level: ", options.Multiplexing)
		}
		profile.Multiplexing = &mierupb.MultiplexingConfig{
			Level: mierupb.MultiplexingLevel(level).Enum(),
		}
	}
	if options.HandshakeMode != "" {
		mode, loaded := mierupb.HandshakeMode_value[options.HandshakeMode]
		if !loaded {
			return nil, E.New("unknown handshake mode: ", options.HandshakeMode)
		}
		profile.HandshakeMode = mierupb.HandshakeMode(mode).Enum()
	}
	if options.MTU != 0 {
		if options.MTU < 1280 || options.MTU > 1500 {
			return nil, E.New("mtu must be between 1280 and 1500")
		}
		profile.Mtu = proto.Int32(int32(options.MTU))
	}
	if options.TrafficPattern != "" {
		trafficPattern, err := mierutp.Decode(options.TrafficPattern)
		if err != nil {
			return nil, E.Cause(err, "decode traffic pattern")
		}
		err = mierutp.Validate(trafficPattern)
		if err != nil {
			return nil, E.Cause(err, "invalid traffic pattern")
		}
		profile.TrafficPattern = trafficPattern
	}
	return &mieruclient.ClientConfig{
		Profile:      profile,
		Dialer:       dialer,
		PacketDialer: dialer,
		DNSConfig: &mierucommon.ClientDNSConfig{
			BypassDialerDNS: true,
		},
	}, nil
}

func buildMieruPortBindings(options option.MieruOutboundOptions) ([]*mierupb.PortBinding, error) {
	var transport *mierupb.TransportProtocol
	if options.Transport != "" {
		var err error
		transport, err = parseMieruTransport(options.Transport)
		if err != nil {
			return nil, err
		}
	} else if options.ServerPort != 0 || len(options.ServerPortRanges) > 0 {
		return nil, E.New("missing transport")
	}
	var portBindings []*mierupb.PortBinding
	if options.ServerPort != 0 {
		portBindings = append(portBindings, &mierupb.PortBinding{
			Port:     proto.Int32(int32(options.ServerPort)),
			Protocol: transport,
		})
	}
	for _, portRange := range options.ServerPortRanges {
		err := validateMieruPortRange(portRange)
		if err != nil {
			return nil, E.Cause(err, "server_ports")
		}
		portBindings = append(portBindings, &mierupb.PortBinding{
			PortRange: proto.String(portRange),
			Protocol:  transport,
		})
	}
	for i, binding := range options.PortBindings {
		portBinding, err := buildMieruPortBinding(binding, transport)
		if err != nil {
			return nil, E.Cause(err, "port_bindings[", i, "]")
		}
		portBindings = append(portBindings, portBinding)
	}
	if len(portBindings) == 0 {
		return nil, E.New("missing server_port, server_ports or port_bindings")
	}
	return portBindings, nil
}

func buildMieruPortBinding(binding option.MieruPortBinding, transport *mierupb.TransportProtocol) (*mierupb.PortBinding, error) {
	if binding.Transport != "" {
		var err error
		transport, err = parseMieruTransport(binding.Transport)
		if err != nil {
			return nil, err
		}
	} else if transport == nil {
		return nil, E.New("missing transport")
	}
	switch {
	case binding.Port != 0 && binding.PortRange != "":
		return nil, E.New("port and port_range are mutually exclusive")
	case binding.Port != 0:
		return &mierupb.PortBinding{
			Port:     proto.Int32(int32(binding.Port)),
			Protocol: transport,
		}, nil
	case binding.PortRange != "":
		err := validateMieruPortRange(binding.PortRange)
		if err != nil {
			return nil, err
		}
		return &mierupb.PortBinding{
			PortRange: proto.String(binding.PortRange),
			Protocol:  transport,
		}, nil
	default:
		return nil, E.New("missing port or port_range")
	}
}

func parseMieruTransport(transport string) (*mierupb.TransportProtocol, error) {
	switch transport {
	case "TCP":
		return mierupb.TransportProtocol_TCP.Enum(), nil
	case "UDP":
		return mierupb.TransportProtocol_UDP.Enum(), nil
	default:
		return nil, E.New("unknown transport: ", transport)
	}
}

func validateMieruPortRange(portRange string) error {
	beginPort, endPort, found := strings.Cut(portRange, "-")
	if !found {
		return E.New("bad port range: ", portRange)
	}
	begin, err := strconv.ParseUint(beginPort, 10, 16)
	if err != nil {
		return E.Cause(err, "bad port range: ", portRange)
	}
	end, err := strconv.ParseUint(endPort, 10, 16)
	if err != nil {
		return E.Cause(err, "bad port range: ", portRange)
	}
	if begin == 0 || begin > end {
		return E.New("bad port range: ", portRange)
	}
	return nil
}
