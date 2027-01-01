package warpmasque

import (
	"context"
	stdTLS "crypto/tls"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// The detour's UDP gets this long before the handshake is also tried inside a tunnel.
	detourTunnelDelay = time.Second
	// Over TCP, a WARP address is shared with servers that are not WARP, and every connection may reach another one.
	detourTunnelAttempts = 6
)

// handshakeDetour has the detour carry the UDP of an HTTP/3 handshake. When that stays unanswered, as with a detour
// without UDP, the same handshake goes inside a temporary HTTP/2 tunnel, which takes only TCP.
func (e *Endpoint) handshakeDetour(ctx context.Context, tlsOptions option.OutboundTLSOptions, stdConfig *stdTLS.Config) (carrierHandshake, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type handshakeResult struct {
		inTunnel  bool
		handshake carrierHandshake
		err       error
	}
	results := make(chan handshakeResult, 2)
	go func() {
		handshake, err := e.handshakeDetourUDP(ctx, stdConfig)
		results <- handshakeResult{false, handshake, err}
	}()
	var (
		pending     = 1
		udpErr      error
		tunnelErr   error
		tunnelStart = time.After(detourTunnelDelay)
	)
	defer func() {
		for range pending {
			go func() {
				result := <-results
				common.Close(result.handshake)
			}()
		}
	}()
	startTunnel := func() {
		tunnelStart = nil
		pending++
		go func() {
			handshake, err := e.handshakeDetourTunnel(ctx, tlsOptions, stdConfig)
			results <- handshakeResult{true, handshake, err}
		}()
	}
	for udpErr == nil || tunnelErr == nil {
		select {
		case <-tunnelStart:
			e.logger.Debug("handshake detour did not answer over UDP in ", detourTunnelDelay, ", trying an HTTP/2 tunnel")
			startTunnel()
		case result := <-results:
			pending--
			switch {
			case result.err == nil:
				return result.handshake, nil
			case result.inTunnel:
				tunnelErr = E.Cause(result.err, "HTTP/2 tunnel")
			default:
				udpErr = E.Cause(result.err, "UDP")
				if tunnelStart != nil {
					e.logger.Debug("handshake detour: ", udpErr, ", trying an HTTP/2 tunnel")
					startTunnel()
				}
			}
		}
	}
	return nil, E.Cause(E.Errors(udpErr, tunnelErr), "handshake detour")
}

func (e *Endpoint) handshakeDetourUDP(ctx context.Context, stdConfig *stdTLS.Config) (carrierHandshake, error) {
	ctx, cancel := context.WithTimeout(ctx, http3HandshakeTimeout)
	defer cancel()
	packetConn, serverAddr, err := e.listenPacket(ctx, e.handshakeDialer)
	if err != nil {
		return nil, err
	}
	return e.handshakeDetourPacket(ctx, packetConn, serverAddr, stdConfig)
}

func (e *Endpoint) handshakeDetourTunnel(ctx context.Context, tlsOptions option.OutboundTLSOptions, stdConfig *stdTLS.Config) (carrierHandshake, error) {
	serverAddr := e.serverAddr
	if serverAddr.IsDomain() {
		addresses, err := e.lookupServer(ctx)
		if err != nil {
			return nil, err
		}
		serverAddr = M.SocksaddrFrom(addresses[0], serverAddr.Port)
	}
	sourceAddr := common.Find(e.localAddresses, func(it netip.Prefix) bool {
		return it.Addr().Is4() == serverAddr.IsIPv4()
	}).Addr()
	if !sourceAddr.IsValid() {
		return nil, E.New("`address` has none of the same family as ", serverAddr.Addr)
	}
	handshake, err := e.handshakeTunnel(ctx, serverAddr, tlsOptions)
	if err != nil {
		return nil, err
	}
	tunnel, err := handshake.Open(ctx, e.loopContext, e.h2Transport)
	if err != nil {
		return nil, err
	}
	// The ports stay clear of those that verify the move.
	source := netip.AddrPortFrom(sourceAddr, 32768+rand.N[uint16](16384))
	return e.handshakeDetourPacket(ctx, masquetransport.NewTunnelPacketConn(tunnel, source, serverAddr.AddrPort()), serverAddr, stdConfig)
}

// handshakeTunnel tries again after any failure, as a server that is not WARP either refuses the connection or fails TLS.
func (e *Endpoint) handshakeTunnel(ctx context.Context, serverAddr M.Socksaddr, tlsOptions option.OutboundTLSOptions) (*masquetransport.HTTP2Handshake, error) {
	tlsConfig, err := tls.NewClient(e.ctx, e.logger, e.serverName, tlsOptions)
	if err != nil {
		return nil, err
	}
	for range detourTunnelAttempts {
		var handshake *masquetransport.HTTP2Handshake
		handshake, err = masquetransport.HandshakeHTTP2(ctx, e.handshakeDialer, serverAddr, tlsConfig)
		if err == nil || ctx.Err() != nil {
			return handshake, err
		}
	}
	return nil, err
}

// handshakeDetourPacket takes ownership of packetConn.
func (e *Endpoint) handshakeDetourPacket(ctx context.Context, packetConn net.PacketConn, serverAddr M.Socksaddr, stdConfig *stdTLS.Config) (carrierHandshake, error) {
	listenDirect := func(ctx context.Context) (net.PacketConn, error) {
		return e.outboundDialer.ListenPacket(ctx, serverAddr)
	}
	handshake, err := masquetransport.HandshakeHTTP3Detour(ctx, packetConn, listenDirect, e.localAddresses[0].Addr(), serverAddr, stdConfig, e.quicConfig)
	if err != nil {
		return nil, err
	}
	return handshake, nil
}
