package warpmasque

import (
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

var _ net.PacketConn = (*tunnelPacketConn)(nil)

type tunnelPacketConn struct {
	conn        Conn
	source      netip.AddrPort
	destination netip.AddrPort
}

// NewTunnelPacketConn takes ownership of conn, which then carries a single UDP flow.
func NewTunnelPacketConn(conn Conn, source netip.AddrPort, destination netip.AddrPort) net.PacketConn {
	return &tunnelPacketConn{conn: conn, source: source, destination: destination}
}

func (c *tunnelPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buffer := buf.NewPacket()
	defer buffer.Release()
	for {
		buffer.Reset()
		err := c.conn.ReadPacket(buffer)
		if err != nil {
			return 0, nil, err
		}
		source, destination, payload := parseUDPPacket(buffer.Bytes())
		if source == c.destination && destination == c.source {
			return copy(p, payload), net.UDPAddrFromAddrPort(source), nil
		}
	}
}

func (c *tunnelPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	err := c.conn.WritePacket(buildUDPPacket(c.source, c.destination, p))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *tunnelPacketConn) Close() error {
	return c.conn.Close()
}

func (c *tunnelPacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.source)
}

func (c *tunnelPacketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *tunnelPacketConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *tunnelPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

// buildUDPPacket expects both addresses to be of the same family.
func buildUDPPacket(source netip.AddrPort, destination netip.AddrPort, payload []byte) []byte {
	udpLength := header.UDPMinimumSize + len(payload)
	var packet []byte
	if destination.Addr().Is4() {
		packet = make([]byte, header.IPv4MinimumSize+udpLength)
		ipHeader := header.IPv4(packet)
		ipHeader.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(packet)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     source.Addr(),
			DstAddr:     destination.Addr(),
		})
		ipHeader.SetChecksum(^ipHeader.CalculateChecksum())
	} else {
		packet = make([]byte, header.IPv6MinimumSize+udpLength)
		header.IPv6(packet).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(udpLength),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source.Addr(),
			DstAddr:           destination.Addr(),
		})
	}
	udpHeader := header.UDP(packet[len(packet)-udpLength:])
	udpHeader.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(udpLength),
	})
	copy(udpHeader.Payload(), payload)
	udpHeader.SetChecksumFromPayload(source.Addr().AsSlice(), destination.Addr().AsSlice())
	return packet
}

// parseUDPPacket returns zero values for anything but a whole UDP packet.
func parseUDPPacket(packet []byte) (source netip.AddrPort, destination netip.AddrPort, payload []byte) {
	var (
		sourceAddr      netip.Addr
		destinationAddr netip.Addr
		udpHeader       header.UDP
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ipHeader := header.IPv4(packet)
		if !ipHeader.IsValid(len(packet)) || ipHeader.TransportProtocol() != header.UDPProtocolNumber || ipHeader.IsFragment() {
			return
		}
		sourceAddr, destinationAddr, udpHeader = ipHeader.SourceAddr(), ipHeader.DestinationAddr(), ipHeader.Payload()
	case header.IPv6Version:
		ipHeader := header.IPv6(packet)
		if !ipHeader.IsValid(len(packet)) || ipHeader.TransportProtocol() != header.UDPProtocolNumber {
			return
		}
		sourceAddr, destinationAddr, udpHeader = ipHeader.SourceAddr(), ipHeader.DestinationAddr(), ipHeader.Payload()
	default:
		return
	}
	if !udpHeader.IsValid(len(udpHeader)) {
		return
	}
	source = netip.AddrPortFrom(sourceAddr, udpHeader.SourcePort())
	destination = netip.AddrPortFrom(destinationAddr, udpHeader.DestinationPort())
	return source, destination, udpHeader[header.UDPMinimumSize:udpHeader.Length()]
}
