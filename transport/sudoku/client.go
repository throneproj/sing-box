package sudoku

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/SUDOKU-ASCII/tsudoku/mux"
	"github.com/SUDOKU-ASCII/tsudoku/session"
	"github.com/SUDOKU-ASCII/tsudoku/sudoku"
)

const (
	UDPModeOn    = "on"
	UDPModeOff   = "off"
	UDPModeForce = "force"

	TableTypeASCII   = "prefer_ascii"
	TableTypeEntropy = "prefer_entropy"

	defaultConnections = 2
)

type ClientOptions struct {
	Context         context.Context
	Dialer          N.Dialer
	Server          M.Socksaddr
	PrivateKey      string
	ServerPublicKey string
	UDPMode         string
	Connections     int
	PaddingRate     float64
	TableType       string
	HTTPMask        bool
	HTTPMaskHost    string
	TLSConfig       tls.Config
}

type Client struct {
	ctx           context.Context
	cancel        context.CancelFunc
	dialer        N.Dialer
	server        M.Socksaddr
	handshake     *session.Client
	httpMask      *httpMask
	tcpOverQUIC   bool
	udpOverQUIC   bool
	slots         []sessionSlot
	nextSlot      atomic.Uint32
	quicAccess    sync.Mutex
	quicConn      *quicConnection
	resetAccess   sync.Mutex
	sessionCtx    context.Context
	sessionCancel context.CancelFunc
}

type sessionSlot struct {
	access  sync.Mutex
	session atomic.Pointer[mux.Session]
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.PaddingRate < 0 || options.PaddingRate > 1 {
		return nil, E.New("padding_rate must be between 0 and 1")
	}
	if options.Connections < 0 {
		return nil, E.New("connections must not be negative")
	} else if options.Connections == 0 {
		options.Connections = defaultConnections
	}
	handshake, err := session.NewClient(options.ServerPublicKey, options.PrivateKey, options.PaddingRate)
	if err != nil {
		return nil, E.Cause(err, "parse server_public_key or private_key")
	}
	switch options.TableType {
	case "", TableTypeASCII:
	case TableTypeEntropy:
		handshake.Layout = sudoku.LowEntropy
	default:
		return nil, E.New("unknown table type: ", options.TableType)
	}
	switch options.UDPMode {
	case "":
		options.UDPMode = UDPModeOn
	case UDPModeOn, UDPModeOff, UDPModeForce:
	default:
		return nil, E.New("unknown UDP mode: ", options.UDPMode)
	}
	client := &Client{
		dialer:    options.Dialer,
		server:    options.Server,
		handshake: handshake,
		slots:     make([]sessionSlot, options.Connections),
	}
	if options.HTTPMask {
		client.httpMask, err = newHTTPMask(options)
		if err != nil {
			return nil, err
		}
	} else {
		if options.TLSConfig != nil {
			return nil, E.New("tls requires http_mask")
		}
		client.tcpOverQUIC = options.UDPMode == UDPModeForce
		client.udpOverQUIC = options.UDPMode != UDPModeOff
	}
	client.ctx, client.cancel = context.WithCancel(options.Context)
	client.sessionCtx, client.sessionCancel = context.WithCancel(client.ctx)
	return client, nil
}

func (c *Client) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	var address bytes.Buffer
	err := M.SocksaddrSerializer.WriteAddrPort(&address, destination)
	if err != nil {
		return nil, err
	}
	if c.tcpOverQUIC {
		return c.dialQUICConn(ctx, address.Bytes())
	}
	stream, err := c.openStream(ctx, mux.KindStream, address.Bytes())
	if err != nil {
		return nil, err
	}
	return stream, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	var (
		stream datagramStream
		err    error
	)
	if c.udpOverQUIC {
		stream, err = c.dialQUICDatagram(ctx)
	} else {
		stream, err = c.openStream(ctx, mux.KindDatagram, nil)
	}
	if err != nil {
		return nil, err
	}
	return bufio.NewNetPacketConn(&packetConn{stream}), nil
}

func (c *Client) openStream(ctx context.Context, kind byte, address []byte) (*mux.Stream, error) {
	slot := c.selectSlot()
	slot.access.Lock()
	defer slot.access.Unlock()
	muxSession := slot.session.Load()
	if muxSession != nil {
		stream, err := muxSession.Open(kind, address)
		if err == nil {
			return stream, nil
		}
	}
	muxSession, err := c.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	slot.session.Store(muxSession)
	return muxSession.Open(kind, address)
}

func (c *Client) selectSlot() *sessionSlot {
	for index := range c.slots {
		muxSession := c.slots[index].session.Load()
		if muxSession != nil && muxSession.Err() == nil && muxSession.NumStreams() == 0 {
			return &c.slots[index]
		}
	}
	return &c.slots[c.nextSlot.Add(1)%uint32(len(c.slots))]
}

func (c *Client) dialSession(ctx context.Context) (*mux.Session, error) {
	sessionCtx := c.sessionContext()
	ctx, cancel := dialContext(ctx, sessionCtx)
	defer cancel()
	var (
		conn net.Conn
		err  error
	)
	if c.httpMask != nil {
		conn, err = c.httpMask.DialContext(ctx, sessionCtx)
	} else {
		conn, err = c.dialer.DialContext(ctx, N.NetworkTCP, c.server)
	}
	if err != nil {
		return nil, err
	}
	sessionConn, err := c.handshake.Handshake(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	muxSession := mux.Client(sessionConn)
	go func() {
		select {
		case <-sessionCtx.Done():
			muxSession.Close()
		case <-muxSession.Done():
		}
	}()
	return muxSession, nil
}

// dialContext also ends the dial with the sessions, which outlive the connection that asked for them.
func dialContext(ctx context.Context, sessionCtx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(adapter.ContextForMultiplexSession(ctx))
	stop := context.AfterFunc(sessionCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (c *Client) sessionContext() context.Context {
	c.resetAccess.Lock()
	defer c.resetAccess.Unlock()
	return c.sessionCtx
}

func (c *Client) Reset() {
	c.resetAccess.Lock()
	defer c.resetAccess.Unlock()
	c.sessionCancel()
	c.sessionCtx, c.sessionCancel = context.WithCancel(c.ctx)
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	for index := range c.slots {
		slot := &c.slots[index]
		if !slot.access.TryLock() {
			continue
		}
		muxSession := slot.session.Load()
		if muxSession != nil && muxSession.NumStreams() == 0 {
			muxSession.Close()
		}
		slot.access.Unlock()
	}
	if !c.quicAccess.TryLock() {
		return
	}
	defer c.quicAccess.Unlock()
	if c.quicConn != nil && c.quicConn.streams.Load() == 0 {
		c.quicConn.CloseWithError(0, "")
	}
}

func (c *Client) Close() error {
	c.cancel()
	return nil
}
