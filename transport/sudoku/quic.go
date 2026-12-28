package sudoku

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"github.com/SUDOKU-ASCII/tsudoku/mux"
	"github.com/SUDOKU-ASCII/tsudoku/session"
)

const (
	quicNextProto         = "tsudoku"
	quicIdleTimeout       = 30 * time.Second
	quicInitialPacketSize = 1452
	quicKeepAlivePeriod   = 10 * time.Second
	datagramQueueSize     = 64 << 10
)

type quicConnection struct {
	*quic.Conn
	rawConn net.Conn
	streams atomic.Int32
}

func (c *Client) dialQUICConn(ctx context.Context, address []byte) (net.Conn, error) {
	stream, conn, err := c.openQUICStream(ctx, append([]byte{mux.KindStream}, address...))
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{Stream: stream, conn: conn}, nil
}

func (c *Client) dialQUICDatagram(ctx context.Context) (*quicDatagramConn, error) {
	stream, conn, err := c.openQUICStream(ctx, []byte{mux.KindDatagram})
	if err != nil {
		return nil, err
	}
	return &quicDatagramConn{
		stream: stream,
		conn:   conn,
		reader: bufio.NewReaderSize(stream, 2+mux.MaxDatagram),
	}, nil
}

func (c *Client) openQUICStream(ctx context.Context, header []byte) (*quic.Stream, *quicConnection, error) {
	conn, err := c.acquireQUIC(ctx)
	if err != nil {
		return nil, nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.streams.Add(-1)
		return nil, nil, qtls.WrapError(err)
	}
	_, err = stream.Write(header)
	if err != nil {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		conn.streams.Add(-1)
		return nil, nil, qtls.WrapError(err)
	}
	return stream, conn, nil
}

func (c *Client) acquireQUIC(ctx context.Context) (*quicConnection, error) {
	c.quicAccess.Lock()
	defer c.quicAccess.Unlock()
	conn := c.quicConn
	if conn == nil || conn.Context().Err() != nil {
		var err error
		conn, err = c.dialQUIC(ctx)
		if err != nil {
			return nil, err
		}
		c.quicConn = conn
	}
	conn.streams.Add(1)
	return conn, nil
}

func (c *Client) dialQUIC(ctx context.Context) (*quicConnection, error) {
	sessionCtx := c.sessionContext()
	ctx, cancel := dialContext(ctx, sessionCtx)
	defer cancel()
	udpConn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.server)
	if err != nil {
		return nil, err
	}
	qtls.SetDesiredBufferSizes(udpConn)
	hello, packets, finish, err := c.handshake.PacketHello()
	if err != nil {
		udpConn.Close()
		return nil, err
	}
	rawConn := &packetSessionConn{
		Conn:    udpConn,
		hello:   hello,
		packets: packets,
		finish:  finish,
	}
	quicConn, err := quic.DialConn(ctx, rawConn, newQUICTLSConfig(packets), &quic.Config{
		MaxIdleTimeout:          quicIdleTimeout,
		InitialPacketSize:       quicInitialPacketSize,
		DisablePathMTUDiscovery: true,
		MaxIncomingStreams:      -1,
		MaxIncomingUniStreams:   -1,
		EnableDatagrams:         true,
	})
	if err != nil {
		rawConn.Close()
		return nil, qtls.WrapError(err)
	}
	quicConn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(quicConn.InitialPacketSize(), congestion_meta2.ProfileStandard))
	conn := &quicConnection{Conn: quicConn, rawConn: rawConn}
	go conn.loopKeepAlive(sessionCtx)
	return conn, nil
}

func (c *quicConnection) loopKeepAlive(ctx context.Context) {
	defer c.rawConn.Close()
	timer := time.NewTimer(nextKeepAlive())
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			if c.streams.Load() > 0 {
				_ = c.SendDatagram(nil)
			}
			timer.Reset(nextKeepAlive())
		case <-ctx.Done():
			c.CloseWithError(0, "")
			return
		case <-c.Context().Done():
			return
		}
	}
}

func nextKeepAlive() time.Duration {
	return quicKeepAlivePeriod + rand.N(quicKeepAlivePeriod)
}

// The server signs its certificate with a key derived from the session secret.
func newQUICTLSConfig(packets *session.Packets) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{quicNextProto},
		CurvePreferences:   []tls.CurveID{tls.X25519},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return E.New("unexpected certificate count: ", len(rawCerts))
			}
			certificate, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			publicKey := ed25519.NewKeyFromSeed(packets.Secret()).Public().(ed25519.PublicKey)
			if !publicKey.Equal(certificate.PublicKey) {
				return E.New("certificate does not match the session")
			}
			return nil
		},
	}
}

type packetSessionConn struct {
	net.Conn
	hello       []byte
	packets     *session.Packets
	finish      func(serverHello []byte) error
	established atomic.Bool
}

func (c *packetSessionConn) Read(p []byte) (n int, err error) {
	for {
		n, err = c.Conn.Read(p)
		if errors.Is(err, syscall.ECONNREFUSED) {
			continue
		} else if err != nil {
			return 0, err
		}
		if !c.established.Load() {
			c.established.Store(c.finish(p[:n]) == nil)
			continue
		}
		message, loaded := c.packets.Decode(p[:n])
		if loaded && len(message) > 0 {
			return copy(p, message), nil
		}
	}
}

// Write repeats the hello until the server answers, so that QUIC retransmissions cover it.
func (c *packetSessionConn) Write(p []byte) (n int, err error) {
	if !c.established.Load() {
		_, _ = c.Conn.Write(c.hello)
	}
	_ = c.packets.Encode(p, func(packet []byte) error {
		_, err := c.Conn.Write(packet)
		return err
	})
	return len(p), nil
}

type quicStreamConn struct {
	*quic.Stream
	conn        *quicConnection
	writeClosed atomic.Bool
	closeOnce   sync.Once
}

func (c *quicStreamConn) Read(p []byte) (n int, err error) {
	n, err = c.Stream.Read(p)
	return n, qtls.WrapError(err)
}

func (c *quicStreamConn) Write(p []byte) (n int, err error) {
	n, err = c.Stream.Write(p)
	return n, qtls.WrapError(err)
}

func (c *quicStreamConn) CloseWrite() error {
	c.writeClosed.Store(true)
	return c.Stream.Close()
}

func (c *quicStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.Stream.CancelRead(0)
		if !c.writeClosed.Load() {
			c.Stream.CancelWrite(0)
		}
		c.conn.streams.Add(-1)
	})
	return nil
}

func (c *quicStreamConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *quicStreamConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

type quicDatagramConn struct {
	stream      *quic.Stream
	conn        *quicConnection
	reader      *bufio.Reader
	pending     int
	writeAccess sync.Mutex
	writeQueue  []byte
	writeBuffer []byte
	writing     bool
	writeErr    error
	closeOnce   sync.Once
}

func (c *quicDatagramConn) ReadDatagram() ([]byte, error) {
	_, _ = c.reader.Discard(c.pending)
	c.pending = 0
	header, err := c.reader.Peek(2)
	if err != nil {
		return nil, qtls.WrapError(err)
	}
	length := int(binary.BigEndian.Uint16(header))
	if length > mux.MaxDatagram {
		return nil, E.New("datagram too large: ", length)
	}
	message, err := c.reader.Peek(2 + length)
	if err != nil {
		return nil, qtls.WrapError(err)
	}
	c.pending = len(message)
	return message[2:], nil
}

// WriteDatagram drops the datagram while the stream is congested.
func (c *quicDatagramConn) WriteDatagram(datagram []byte) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	if len(c.writeQueue) >= datagramQueueSize {
		return nil
	}
	c.writeQueue = binary.BigEndian.AppendUint16(c.writeQueue, uint16(len(datagram)))
	c.writeQueue = append(c.writeQueue, datagram...)
	if !c.writing {
		c.writing = true
		go c.loopWrite()
	}
	return nil
}

func (c *quicDatagramConn) loopWrite() {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	for len(c.writeQueue) > 0 && c.writeErr == nil {
		c.writeBuffer, c.writeQueue = c.writeQueue, c.writeBuffer[:0]
		c.writeAccess.Unlock()
		_, err := c.stream.Write(c.writeBuffer)
		c.writeAccess.Lock()
		c.writeErr = qtls.WrapError(err)
	}
	c.writing = false
}

func (c *quicDatagramConn) Close() error {
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		c.stream.CancelWrite(0)
		c.conn.streams.Add(-1)
	})
	return nil
}

func (c *quicDatagramConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *quicDatagramConn) SetDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *quicDatagramConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *quicDatagramConn) SetWriteDeadline(t time.Time) error {
	return nil
}
