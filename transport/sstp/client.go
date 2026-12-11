package sstp

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	reconnectBackoffInitial = time.Second
	reconnectBackoffMax     = time.Minute
	helloInterval           = 30 * time.Second
	deadTimeout             = 90 * time.Second
	negotiationTimeout      = 60 * time.Second
	dataHeaderLength        = sstpHeaderLength + 4
)

type Configuration struct {
	MTU     uint32
	Address []netip.Prefix
	DNS     []netip.Addr
}

type ClientHandler interface {
	UpdateConfiguration(configuration Configuration) error
	WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
}

type ClientOptions struct {
	Context   context.Context
	Logger    logger.ContextLogger
	Dialer    N.Dialer
	Server    M.Socksaddr
	TLSConfig tls.Config
	Username  string
	Password  string
	MTU       uint32
	Handler   ClientHandler
}

type Client struct {
	ctx          context.Context
	cancel       context.CancelFunc
	logger       logger.ContextLogger
	dialer       N.Dialer
	server       M.Socksaddr
	tlsConfig    tls.Config
	username     string
	password     string
	mtu          uint32
	handler      ClientHandler
	access       sync.Mutex
	current      *session
	suspended    bool
	restarting   bool
	lastError    error
	stateUpdated chan struct{}
	loopDone     chan struct{}
}

func NewClient(options ClientOptions) *Client {
	ctx, cancel := context.WithCancel(options.Context)
	mtu := options.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	return &Client{
		ctx:          ctx,
		cancel:       cancel,
		logger:       options.Logger,
		dialer:       options.Dialer,
		server:       options.Server,
		tlsConfig:    options.TLSConfig,
		username:     options.Username,
		password:     options.Password,
		mtu:          min(mtu, maxPacketLength-dataHeaderLength),
		handler:      options.Handler,
		stateUpdated: make(chan struct{}),
	}
}

func (c *Client) Start() {
	c.loopDone = make(chan struct{})
	go c.loop()
}

func (c *Client) Close() error {
	c.cancel()
	if c.loopDone != nil {
		<-c.loopDone
	}
	return nil
}

func (c *Client) notifyStateLocked() {
	close(c.stateUpdated)
	c.stateUpdated = make(chan struct{})
}

func (c *Client) loop() {
	defer close(c.loopDone)
	backoff := reconnectBackoffInitial
	for {
		c.access.Lock()
		suspended := c.suspended
		stateUpdated := c.stateUpdated
		c.restarting = false
		if !suspended {
			c.lastError = nil
		}
		c.access.Unlock()
		if suspended {
			select {
			case <-stateUpdated:
				continue
			case <-c.ctx.Done():
				return
			}
		}
		connectedAt := time.Now()
		established, err := c.connect()
		if c.ctx.Err() != nil {
			return
		}
		c.access.Lock()
		interrupted := c.suspended || c.restarting
		// A dropped session is not a connect failure: WaitReady should hold dials for the reconnect.
		if !interrupted && !established {
			c.lastError = err
		}
		c.notifyStateLocked()
		stateUpdated = c.stateUpdated
		c.access.Unlock()
		if interrupted {
			backoff = reconnectBackoffInitial
			continue
		}
		if err != nil {
			c.logger.Error(E.Cause(err, "connection closed"))
		}
		// Two clients on one account kick each other out within seconds; only a session that lasted resets the backoff.
		if established && time.Since(connectedAt) > reconnectBackoffMax {
			backoff = reconnectBackoffInitial
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-stateUpdated:
			timer.Stop()
		case <-c.ctx.Done():
			timer.Stop()
			return
		}
		backoff = min(backoff*2, reconnectBackoffMax)
	}
}

func (c *Client) connect() (bool, error) {
	conn, reader, certificate, err := c.dial()
	if err != nil {
		return false, err
	}
	c.access.Lock()
	if c.suspended || c.restarting {
		c.access.Unlock()
		conn.Close()
		return false, nil
	}
	current := newSession(c, conn, reader, certificate)
	c.current = current
	c.access.Unlock()
	err = current.run()
	c.access.Lock()
	c.current = nil
	c.access.Unlock()
	return current.ready.Load(), err
}

func (c *Client) dial() (net.Conn, *bufio.Reader, []byte, error) {
	ctx, cancel := context.WithTimeout(c.ctx, C.TCPTimeout)
	defer cancel()
	conn, err := c.dialer.DialContext(ctx, N.NetworkTCP, c.server)
	if err != nil {
		return nil, nil, nil, err
	}
	tlsConn, err := tls.ClientHandshake(ctx, conn, c.tlsConfig)
	if err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	peerCertificates := tlsConn.ConnectionState().PeerCertificates
	if len(peerCertificates) == 0 {
		tlsConn.Close()
		return nil, nil, nil, E.New("server sent no certificate")
	}
	host := c.tlsConfig.ServerName()
	if host == "" {
		host = c.server.AddrString()
	}
	if c.server.Port != 443 {
		host = net.JoinHostPort(host, F.ToString(c.server.Port))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	stopClose := context.AfterFunc(ctx, func() {
		tlsConn.Close()
	})
	reader := bufio.NewReader(tlsConn)
	err = writeHandshake(tlsConn, host)
	if err == nil {
		err = readHandshake(reader)
	}
	if !stopClose() {
		err = E.Cause(ctx.Err(), "SSTP handshake")
	}
	if err != nil {
		tlsConn.Close()
		return nil, nil, nil, err
	}
	return tlsConn, reader, peerCertificates[0].Raw, nil
}

func (c *Client) activeSession() *session {
	c.access.Lock()
	defer c.access.Unlock()
	return c.current
}

func (c *Client) Ready() bool {
	current := c.activeSession()
	return current != nil && current.ready.Load()
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.access.Lock()
		current := c.current
		lastError := c.lastError
		stateUpdated := c.stateUpdated
		c.access.Unlock()
		if current != nil {
			if current.ready.Load() {
				return nil
			}
		} else if lastError != nil {
			return lastError
		}
		select {
		case <-stateUpdated:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	}
}

func (c *Client) Suspend() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.suspended {
		return
	}
	c.suspended = true
	if c.current != nil {
		c.current.cancel(E.New("suspended"))
	}
	c.notifyStateLocked()
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.suspended {
		return
	}
	c.suspended = false
	c.lastError = nil
	c.notifyStateLocked()
}

func (c *Client) RestartSession() {
	c.access.Lock()
	defer c.access.Unlock()
	c.restarting = true
	if c.current != nil {
		c.current.cancel(E.New("network changed"))
	}
	c.lastError = nil
	c.notifyStateLocked()
}

func (c *Client) WritePacketBuffers(packetBuffers []*buf.Buffer) error {
	current := c.activeSession()
	if current == nil || !current.ready.Load() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	err := current.writePackets(packetBuffers)
	if err != nil {
		current.cancel(err)
	}
	return nil
}

type session struct {
	ctx         context.Context
	cancel      context.CancelCauseFunc
	stopClose   func() bool
	client      *Client
	conn        net.Conn
	reader      *bufio.Reader
	certificate []byte
	writeAccess sync.Mutex
	writer      *bufio.Writer
	start       time.Time
	// lastReceived is the time since start, so a wall clock step cannot kill a healthy session.
	lastReceived atomic.Int64
	lastHello    time.Time
	ready        atomic.Bool
	// linkMTU is set before ready and read only after it.
	linkMTU int
	access  sync.Mutex
	binding *cryptoBindingRequest
	ppp     pppState
}

func newSession(client *Client, conn net.Conn, reader *bufio.Reader, certificate []byte) *session {
	ctx, cancel := context.WithCancelCause(client.ctx)
	return &session{
		ctx:         ctx,
		cancel:      cancel,
		stopClose:   context.AfterFunc(ctx, func() { conn.Close() }),
		client:      client,
		conn:        conn,
		reader:      reader,
		certificate: certificate,
		writer:      bufio.NewWriterSize(conn, 16*1024),
	}
}

func (s *session) run() error {
	defer s.stopClose()
	s.start = time.Now()
	s.ppp.deadline = s.start.Add(negotiationTimeout)
	var loops sync.WaitGroup
	err := s.writeControl(newCallConnectRequest())
	if err == nil {
		loops.Go(s.loopTick)
		err = s.loopRead()
	}
	s.cancel(err)
	s.conn.Close()
	loops.Wait()
	return context.Cause(s.ctx)
}

func (s *session) loopRead() error {
	var header [sstpHeaderLength]byte
	for {
		_, err := io.ReadFull(s.reader, header[:])
		if err != nil {
			return err
		}
		if header[0] != sstpVersion {
			return E.New("unsupported SSTP version ", header[0])
		}
		length := int(binary.BigEndian.Uint16(header[2:]) & maxPacketLength)
		if length < sstpHeaderLength {
			return E.New("invalid SSTP packet length ", length)
		}
		s.lastReceived.Store(int64(time.Since(s.start)))
		if header[1]&controlPacket != 0 {
			body := make([]byte, length-sstpHeaderLength)
			_, err = io.ReadFull(s.reader, body)
			if err == nil {
				err = s.handleControl(body)
			}
		} else {
			err = s.readFrame(length - sstpHeaderLength)
		}
		if err != nil {
			return err
		}
	}
}

func (s *session) handleControl(body []byte) error {
	message, err := parseControlMessage(body)
	if err != nil {
		return err
	}
	switch message.messageType {
	case messageCallConnectAck:
		request, err := parseCryptoBindingRequest(message)
		if err != nil {
			return err
		}
		s.access.Lock()
		defer s.access.Unlock()
		if s.binding != nil {
			return nil
		}
		s.binding = &request
		return s.startLCPLocked()
	case messageCallConnectNak:
		return E.New("server refused the call: ", statusInfo(message))
	case messageCallAbort:
		return E.New("server aborted the call: ", statusInfo(message))
	case messageCallDisconnect:
		_ = s.writeControl(newControlMessage(messageCallDisconnectAck))
		return E.New("server disconnected the call")
	case messageEchoRequest:
		return s.writeControl(newControlMessage(messageEchoResponse))
	}
	return nil
}

func (s *session) readFrame(length int) error {
	headroom := s.client.handler.FrontHeadroom()
	buffer := buf.NewSize(headroom + length)
	buffer.Resize(headroom, 0)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return err
	}
	protocol, headerLength, ok := pppProtocol(buffer.Bytes())
	if !ok {
		buffer.Release()
		return nil
	}
	buffer.Advance(headerLength)
	if protocol == protocolIPv4 {
		if !s.ready.Load() {
			buffer.Release()
			return nil
		}
		err = s.client.handler.WaitWriteInboundBuffers([]*buf.Buffer{buffer})
		if err != nil {
			s.client.logger.Debug(E.Cause(err, "write packet to device"))
		}
		return nil
	}
	defer buffer.Release()
	s.access.Lock()
	configuration, opened, err := s.handlePPPLocked(protocol, buffer.Bytes())
	s.access.Unlock()
	if err != nil || !opened {
		return err
	}
	return s.open(configuration)
}

func (s *session) open(configuration Configuration) error {
	err := s.client.handler.UpdateConfiguration(configuration)
	if err != nil {
		return E.Cause(err, "update configuration")
	}
	s.linkMTU = int(configuration.MTU)
	s.ready.Store(true)
	s.client.access.Lock()
	s.client.lastError = nil
	s.client.notifyStateLocked()
	s.client.access.Unlock()
	return nil
}

func (s *session) loopTick() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			err := s.tick(now)
			if err != nil {
				s.cancel(err)
				return
			}
		}
	}
}

func (s *session) tick(now time.Time) error {
	idle := now.Sub(s.start) - time.Duration(s.lastReceived.Load())
	if idle > deadTimeout {
		return E.New("server stopped responding")
	}
	if idle > helloInterval && now.Sub(s.lastHello) > helloInterval {
		s.lastHello = now
		// Not inline: a writer stuck on a dead link holds writeAccess, and this loop must still reach the dead check.
		go func() {
			err := s.writeControl(newControlMessage(messageEchoRequest))
			if err != nil {
				s.cancel(err)
			}
		}()
	}
	// A frame handler can hold access while its reply waits on a stuck writer; the next tick tries again.
	if !s.access.TryLock() {
		return nil
	}
	defer s.access.Unlock()
	return s.tickPPPLocked(now)
}

func (s *session) writeControl(message []byte) error {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	_, err := s.writer.Write(message)
	if err != nil {
		return err
	}
	return s.writer.Flush()
}

func (s *session) writeFrame(protocol uint16, payload []byte) error {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	err := s.writeFrameLocked(protocol, payload)
	if err != nil {
		return err
	}
	return s.writer.Flush()
}

func (s *session) writeFrameLocked(protocol uint16, payload []byte) error {
	// Only a reply to an oversized frame from a misbehaving server gets here; its length would not fit the header.
	if dataHeaderLength+len(payload) > maxPacketLength {
		return nil
	}
	var header [dataHeaderLength]byte
	putHeader(header[:], false, dataHeaderLength+len(payload))
	header[4] = 0xff
	header[5] = 0x03
	binary.BigEndian.PutUint16(header[6:], protocol)
	_, err := s.writer.Write(header[:])
	if err != nil {
		return err
	}
	_, err = s.writer.Write(payload)
	return err
}

// writePackets sends IPv4 packets only: IPV6CP is not negotiated.
func (s *session) writePackets(packetBuffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(packetBuffers)
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	for _, packetBuffer := range packetBuffers {
		packet := packetBuffer.Bytes()
		if len(packet) == 0 || packet[0]>>4 != 4 || len(packet) > s.linkMTU {
			continue
		}
		err := s.writeFrameLocked(protocolIPv4, packet)
		if err != nil {
			return err
		}
	}
	return s.writer.Flush()
}
