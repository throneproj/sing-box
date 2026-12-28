package sudoku

import (
	"bytes"
	"net"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/SUDOKU-ASCII/tsudoku/mux"
)

type datagramStream interface {
	ReadDatagram() ([]byte, error)
	WriteDatagram(datagram []byte) error
	Close() error
	LocalAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

var (
	_ datagramStream  = (*mux.Stream)(nil)
	_ N.PacketConn    = (*packetConn)(nil)
	_ N.FrontHeadroom = (*packetConn)(nil)
)

type packetConn struct {
	datagramStream
}

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		datagram, err := c.ReadDatagram()
		if err != nil {
			return M.Socksaddr{}, err
		}
		reader := bytes.NewReader(datagram)
		source, err := M.SocksaddrSerializer.ReadAddrPort(reader)
		if err != nil || reader.Len() > buffer.FreeLen() {
			continue
		}
		common.Must1(buffer.ReadFullFrom(reader, reader.Len()))
		return source, nil
	}
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	header := buf.With(buffer.ExtendHeader(M.SocksaddrSerializer.AddrPortLen(destination)))
	err := M.SocksaddrSerializer.WriteAddrPort(header, destination)
	if err != nil {
		return err
	}
	if buffer.Len() > mux.MaxDatagram {
		return nil
	}
	return c.WriteDatagram(buffer.Bytes())
}

func (c *packetConn) FrontHeadroom() int {
	return M.MaxSocksaddrLength
}

func (c *packetConn) Upstream() any {
	return c.datagramStream
}
