package wireguard

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// ProbeHandshake measures one handshake of the endpoint with target, from a socket bound through listenerControl.
func ProbeHandshake(ctx context.Context, options option.WireGuardEndpointOptions, target netip.AddrPort, listenerControl control.Func) (time.Duration, error) {
	if len(options.Peers) != 1 {
		return 0, E.New("probe requires exactly one peer")
	}
	privateKey, err := wireguard.ParseKey(options.PrivateKey)
	if err != nil {
		return 0, E.Cause(err, "parse private key")
	}
	amneziaConfig, err := newAmneziaConfig(options.AmneziaWG)
	if err != nil {
		return 0, E.Cause(err, "parse amnezia_wg")
	}
	peer, err := newPeerConfig(0, options.Peers[0])
	if err != nil {
		return 0, err
	}
	// The endpoint's own dialer lets these sockets fragment unless udp_fragment is off.
	if options.UDPFragment == nil || *options.UDPFragment {
		listenerControl = control.Append(listenerControl, control.EnableUDPFragment())
	} else {
		listenerControl = control.Append(listenerControl, control.DisableUDPFragment())
	}
	linkOptions := udp.Options{
		Logger:        logger.NOP(),
		UDPListener:   probeListener{listenerControl},
		Prelude:       amneziaConfig.Prelude,
		MaxPacketSize: amneziaConfig.MaxPacketSize,
	}
	if options.QUICOpener {
		linkOptions.NewOpener = dialer.NewQUICOpener
	}
	device, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:         logger.NOP(),
		PrivateKey:     privateKey,
		MTU:            int(options.MTU),
		Workers:        1,
		Framing:        amneziaConfig.Framing,
		Padding:        amneziaConfig.Padding,
		Timing:         amneziaConfig.timing,
		DisableCookies: amneziaConfig.disableCookies,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packetBuffers []*buf.Buffer) error {
			buf.ReleaseMulti(packetBuffers)
			return nil
		},
	})
	if err != nil {
		return 0, E.Cause(err, "create WireGuard device")
	}
	link := udp.NewLink(ctx, device, linkOptions, 0)
	defer link.Close()
	established := make(chan struct{}, 1)
	failed := make(chan error, 1)
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	peer.options.Endpoint = &probeEndpoint{link.Endpoint(M.SocksaddrFromNetIP(target), peer.reserved), failed}
	// A persistent keepalive would send the initiation before the clock starts.
	peer.options.PersistentKeepalive = 0
	peer.options.PersistentKeepaliveJitter = 0
	peer.options.OnSession = func() *buf.Buffer {
		select {
		case established <- struct{}{}:
		default:
		}
		return nil
	}
	err = device.SetPeers([]wireguard.PeerOptions{peer.options}, nil)
	if err != nil {
		return 0, err
	}
	err = link.Start()
	if err != nil {
		return 0, err
	}
	start := time.Now()
	device.Peer(peer.options.PublicKey).Restart()
	select {
	case <-established:
		return time.Since(start), nil
	case err = <-failed:
		return 0, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

type probeListener struct {
	control control.Func
}

func (l probeListener) OpenUDP(_ context.Context, _ string, open func(bindAddress netip.Addr, control control.Func) error) (*control.Interface, error) {
	return nil, open(netip.Addr{}, l.control)
}

func (l probeListener) WatchUDPEgress(string, logger.Logger, func(interfaceIndex int, prefix netip.Prefix, control control.Func) (remove func(), err error)) (stop func()) {
	return nil
}

// probeEndpoint reports a failed send, which the device only logs.
type probeEndpoint struct {
	wireguard.Endpoint
	failed chan<- error
}

func (e *probeEndpoint) SendInitiation(packet *buf.Buffer) error {
	err := e.Endpoint.SendInitiation(packet)
	if err != nil {
		select {
		case e.failed <- err:
		default:
		}
	}
	return err
}
