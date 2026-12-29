package warpmasque

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

const (
	handoverProbeInterval = 150 * time.Millisecond
	handoverSettleTimeout = 1200 * time.Millisecond
	handoverRoundTimeout  = 600 * time.Millisecond
	// A socket that has received something has found the right server, even if the reply to the probes is lost.
	handoverConfirmTimeout = 2 * time.Second
	handoverRounds         = 9
	handoverRoundSockets   = 48
	handoverProbePort      = 52000
)

// HandoverHandshake is an HTTP3Handshake made behind a detour, which Open moves to a direct socket.
type HandoverHandshake struct {
	*HTTP3Handshake
	packetConn   *handoverConn
	listenDirect func(ctx context.Context) (net.PacketConn, error)
	localAddress netip.Addr
}

// HandshakeHTTP3Detour takes ownership of packetConn. The probes that verify the direct path come from localAddress.
func HandshakeHTTP3Detour(ctx context.Context, packetConn net.PacketConn, listenDirect func(ctx context.Context) (net.PacketConn, error), localAddress netip.Addr, destination M.Socksaddr, tlsConfig *tls.Config, quicConfig *quic.Config) (*HandoverHandshake, error) {
	conn := &handoverConn{sockets: []net.PacketConn{packetConn}, remote: destination.UDPAddr()}
	handshake, err := HandshakeHTTP3(ctx, conn, destination, tlsConfig, quicConfig)
	if err != nil {
		return nil, err
	}
	return &HandoverHandshake{HTTP3Handshake: handshake, packetConn: conn, listenDirect: listenDirect, localAddress: localAddress}, nil
}

func (h *HandoverHandshake) Open(ctx context.Context) (Conn, error) {
	conn, err := h.HTTP3Handshake.Open(ctx)
	if err != nil {
		return nil, err
	}
	err = h.handover(ctx, conn.(*http3Conn))
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// handover needs many sockets where Cloudflare does not forward to the server that made the handshake, as the source port picks one.
func (h *HandoverHandshake) handover(ctx context.Context, conn *http3Conn) error {
	conn.moved = true
	// The tunnel should carry packets before its path changes, but the move decides.
	_, err := h.awaitReply(ctx, conn, handoverProbePort, handoverSettleTimeout)
	if err != nil {
		return err
	}
	socketCount := 1
	for round := range handoverRounds {
		sockets, err := h.listen(ctx, socketCount)
		if err != nil {
			return E.Cause(err, "listen on the direct path")
		}
		err = h.packetConn.replace(sockets)
		if err != nil {
			return err
		}
		port := handoverProbePort + 1 + uint16(round)
		replied, err := h.awaitReply(ctx, conn, port, handoverRoundTimeout)
		if !replied && err == nil && h.packetConn.hasReceived() {
			replied, err = h.awaitReply(ctx, conn, port, handoverConfirmTimeout)
		}
		if replied || err != nil {
			return err
		}
		socketCount = handoverRoundSockets
	}
	return E.New("no reply on the direct path: UDP is blocked, or the handshake detour reaches another data center")
}

func (h *HandoverHandshake) listen(ctx context.Context, count int) ([]net.PacketConn, error) {
	sockets := make([]net.PacketConn, 0, count)
	for range count {
		socket, err := h.listenDirect(ctx)
		if err != nil {
			if len(sockets) > 0 {
				break
			}
			return nil, err
		}
		sockets = append(sockets, socket)
	}
	return sockets, nil
}

// awaitReply sends probes from a port no other round uses, as late replies to those are no proof for this path.
func (h *HandoverHandshake) awaitReply(ctx context.Context, conn *http3Conn, port uint16, timeout time.Duration) (bool, error) {
	probe, err := buildHandoverProbe(h.localAddress, port)
	if err != nil {
		return false, err
	}
	replyCtx, cancel := context.WithTimeout(conn.ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	go func() {
		ticker := time.NewTicker(handoverProbeInterval)
		defer ticker.Stop()
		for replyCtx.Err() == nil {
			_ = conn.WritePacket(probe)
			select {
			case <-ticker.C:
			case <-replyCtx.Done():
			}
		}
	}()
	for {
		datagram, err := conn.stream.ReceiveDatagram(replyCtx)
		if err != nil {
			break
		}
		if isHandoverReply(datagram, port) {
			return true, nil
		}
	}
	if ctx.Err() != nil {
		return false, context.Cause(ctx)
	}
	return false, context.Cause(conn.ctx)
}

func isHandoverReply(datagram []byte, port uint16) bool {
	if len(datagram) == 0 || datagram[0] != 0 {
		return false
	}
	packet := datagram[1:]
	headerLength := header.IPv6MinimumSize
	if header.IPVersion(packet) == header.IPv4Version {
		if len(packet) < header.IPv4MinimumSize {
			return false
		}
		headerLength = int(header.IPv4(packet).HeaderLength())
	}
	return len(packet) >= headerLength+header.UDPMinimumSize && header.UDP(packet[headerLength:]).DestinationPort() == port
}

func buildHandoverProbe(source netip.Addr, port uint16) ([]byte, error) {
	var message mDNS.Msg
	message.SetQuestion("cloudflare.com.", mDNS.TypeA)
	payload, err := message.Pack()
	if err != nil {
		return nil, E.Cause(err, "pack handover probe")
	}
	udpLength := header.UDPMinimumSize + len(payload)
	var (
		packet      []byte
		destination netip.Addr
	)
	if source.Is4() {
		destination = netip.AddrFrom4([4]byte{1, 1, 1, 1})
		packet = make([]byte, header.IPv4MinimumSize+udpLength)
		ipHeader := header.IPv4(packet)
		ipHeader.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(packet)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     source,
			DstAddr:     destination,
		})
		ipHeader.SetChecksum(^ipHeader.CalculateChecksum())
	} else {
		destination = netip.MustParseAddr("2606:4700:4700::1111")
		packet = make([]byte, header.IPv6MinimumSize+udpLength)
		header.IPv6(packet).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(udpLength),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source,
			DstAddr:           destination,
		})
	}
	udpHeader := header.UDP(packet[len(packet)-udpLength:])
	udpHeader.Encode(&header.UDPFields{
		SrcPort: port,
		DstPort: 53,
		Length:  uint16(udpLength),
	})
	copy(udpHeader.Payload(), payload)
	udpHeader.SetChecksumFromPayload(source.AsSlice(), destination.AsSlice())
	return packet, nil
}

var _ net.PacketConn = (*handoverConn)(nil)

// handoverConn swaps the socket under a QUIC connection, as Cloudflare refuses a migration, and keeps the first of several that receives.
type handoverConn struct {
	remote  *net.UDPAddr
	access  sync.Mutex
	sockets []net.PacketConn
	// The packet that decided for the only socket left, if quic-go has not read it yet.
	packet   []byte
	received bool
	closed   bool
}

func (c *handoverConn) current() net.PacketConn {
	c.access.Lock()
	defer c.access.Unlock()
	return c.sockets[0]
}

func (c *handoverConn) hasReceived() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.received
}

func (c *handoverConn) replace(sockets []net.PacketConn) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		closeSockets(sockets)
		return net.ErrClosed
	}
	previous := c.sockets
	c.sockets, c.packet, c.received = sockets, nil, false
	closeSockets(previous)
	for _, socket := range sockets[1:] {
		go c.receive(socket)
	}
	return nil
}

// receive waits for the first packet of a socket that quic-go does not read.
func (c *handoverConn) receive(socket net.PacketConn) {
	buffer := make([]byte, buf.BufferSize)
	n, _, err := socket.ReadFrom(buffer)
	if err == nil {
		c.settle(socket, buffer[:n])
	}
}

func (c *handoverConn) settle(socket net.PacketConn, packet []byte) {
	c.access.Lock()
	defer c.access.Unlock()
	index := slices.Index(c.sockets, socket)
	if c.closed || c.received || index == -1 {
		return
	}
	losers := slices.Delete(slices.Clone(c.sockets), index, index+1)
	c.sockets, c.packet, c.received = []net.PacketConn{socket}, packet, true
	closeSockets(losers)
	qtls.SetDesiredBufferSizes(socket)
}

func (c *handoverConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.access.Lock()
		socket, packet, received := c.sockets[0], c.packet, c.received
		c.packet = nil
		c.access.Unlock()
		if packet != nil {
			return copy(p, packet), c.remote, nil
		}
		n, _, err := socket.ReadFrom(p)
		if err != nil && socket != c.current() {
			continue
		}
		if err == nil && !received {
			c.settle(socket, nil)
		}
		return n, c.remote, err
	}
}

func (c *handoverConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.access.Lock()
	sockets := c.sockets
	c.access.Unlock()
	if len(sockets) > 1 {
		for _, socket := range sockets {
			_, _ = socket.WriteTo(p, c.remote)
		}
		return len(p), nil
	}
	n, err := sockets[0].WriteTo(p, c.remote)
	if err != nil && sockets[0] != c.current() {
		return len(p), nil
	}
	return n, err
}

func (c *handoverConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	closeSockets(c.sockets)
	return nil
}

func closeSockets(sockets []net.PacketConn) {
	for _, socket := range sockets {
		socket.Close()
	}
}

func (c *handoverConn) LocalAddr() net.Addr {
	return c.current().LocalAddr()
}

func (c *handoverConn) SetDeadline(t time.Time) error {
	return c.current().SetDeadline(t)
}

func (c *handoverConn) SetReadDeadline(t time.Time) error {
	return c.current().SetReadDeadline(t)
}

func (c *handoverConn) SetWriteDeadline(t time.Time) error {
	return c.current().SetWriteDeadline(t)
}
