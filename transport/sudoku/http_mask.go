package sudoku

import (
	"context"
	stdTLS "crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	qtls "github.com/sagernet/sing-quic"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

const (
	httpMaskMaxIdleConns    = 2*httpMaskPushers + 2
	httpMaskKeepAlivePeriod = 10 * time.Second
)

type httpMask struct {
	dialer    N.Dialer
	tlsDialer tls.Dialer
	server    M.Socksaddr
	tlsConfig tls.Config
	url       string
	key       []byte
	http3     bool
}

func newHTTPMask(options ClientOptions) (*httpMask, error) {
	mask := &httpMask{
		dialer: options.Dialer,
		server: options.Server,
		key:    deriveHTTPMaskKey(options.ServerPublicKey),
		http3:  options.UDPMode == UDPModeForce,
	}
	host := options.HTTPMaskHost
	if strings.Contains(host, "/") {
		return nil, E.New("http_mask.host must not contain a scheme or a path")
	}
	if options.TLSConfig == nil {
		if mask.http3 {
			return nil, E.New("http_mask with udp_mode force requires TLS")
		}
		if host == "" {
			host = badhttp.FormatHostPort(options.Server.AddrString(), options.Server.Port, 80)
		}
		mask.url = "http://" + host + "/"
		return mask, nil
	}
	mask.tlsConfig = options.TLSConfig
	if mask.http3 {
		_, err := mask.tlsConfig.STDConfig()
		if err != nil {
			return nil, err
		}
		mask.tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	} else if len(mask.tlsConfig.NextProtos()) == 0 {
		mask.tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
	}
	mask.tlsDialer = tls.NewDialer(options.Dialer, mask.tlsConfig)
	if host == "" {
		serverName := mask.tlsConfig.ServerName()
		if serverName == "" {
			serverName = options.Server.AddrString()
		}
		host = badhttp.FormatHostPort(serverName, options.Server.Port, 443)
	}
	mask.url = "https://" + host + "/"
	return mask, nil
}

func (m *httpMask) DialContext(ctx context.Context, sessionCtx context.Context) (net.Conn, error) {
	connCtx, cancel := context.WithCancel(sessionCtx)
	var (
		transport http.RoundTripper
		err       error
	)
	if m.http3 {
		transport, err = m.newHTTP3Transport(ctx, connCtx)
	} else {
		transport, err = m.newTransport(ctx, connCtx)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	return newHTTPMaskConn(connCtx, cancel, m, transport), nil
}

func (m *httpMask) newTransport(ctx context.Context, connCtx context.Context) (http.RoundTripper, error) {
	conn, protocol, err := m.dialHTTP(ctx, connCtx)
	if err != nil {
		return nil, err
	}
	firstConn := make(chan net.Conn, 1)
	firstConn <- conn
	dial := func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		select {
		case conn := <-firstConn:
			return conn, nil
		default:
			conn, _, err := m.dialHTTP(ctx, connCtx)
			return conn, err
		}
	}
	if protocol == http2.NextProtoTLS {
		return httpclient.NewHTTP2Transport(nil, dial), nil
	}
	return &http.Transport{
		DialContext:         dial,
		DialTLSContext:      dial,
		MaxIdleConnsPerHost: httpMaskMaxIdleConns,
	}, nil
}

func (m *httpMask) dialHTTP(ctx context.Context, connCtx context.Context) (conn net.Conn, protocol string, err error) {
	if m.tlsConfig != nil {
		var tlsConn tls.Conn
		tlsConn, err = m.tlsDialer.DialTLSContext(ctx, m.server)
		if err != nil {
			return nil, "", err
		}
		conn, protocol = tlsConn, tlsConn.ConnectionState().NegotiatedProtocol
	} else {
		conn, err = m.dialer.DialContext(ctx, N.NetworkTCP, m.server)
		if err != nil {
			return nil, "", err
		}
	}
	stop := context.AfterFunc(connCtx, func() { conn.Close() })
	return &httpMaskRawConn{Conn: conn, stop: stop}, protocol, nil
}

// http.Transport cannot close connections in use, so they are bound to the context of the masked connection.
type httpMaskRawConn struct {
	net.Conn
	stop func() bool
}

func (c *httpMaskRawConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (m *httpMask) newHTTP3Transport(ctx context.Context, connCtx context.Context) (http.RoundTripper, error) {
	quicConfig := &quic.Config{
		Versions:        []quic.Version{quic.Version1},
		KeepAlivePeriod: httpMaskKeepAlivePeriod,
		ChromeParrot:    true,
	}
	conn, err := m.dialHTTP3(ctx, connCtx, quicConfig)
	if err != nil {
		return nil, err
	}
	firstConn := make(chan *quic.Conn, 1)
	firstConn <- conn
	return &http3.Transport{
		QUICConfig: quicConfig,
		Dial: func(ctx context.Context, _ string, _ *stdTLS.Config, quicConfig *quic.Config) (*quic.Conn, error) {
			select {
			case conn := <-firstConn:
				return conn, nil
			default:
				return m.dialHTTP3(ctx, connCtx, quicConfig)
			}
		},
	}, nil
}

func (m *httpMask) dialHTTP3(ctx context.Context, connCtx context.Context, quicConfig *quic.Config) (*quic.Conn, error) {
	udpConn, err := m.dialer.DialContext(ctx, N.NetworkUDP, m.server)
	if err != nil {
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, m.tlsConfig, quicConfig, nil)
	if err != nil {
		udpConn.Close()
		return nil, err
	}
	quicConn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(quicConn.InitialPacketSize(), congestion_meta2.ProfileStandard))
	go func() {
		select {
		case <-connCtx.Done():
			quicConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		case <-quicConn.Context().Done():
		}
		udpConn.Close()
	}()
	return quicConn, nil
}
