package sudoku

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	httpMaskPush = 0
	httpMaskPull = 1

	httpMaskPushers   = 4
	httpMaskWindow    = 16
	httpMaskMaxPush   = 256 << 10
	httpMaskMaxBuffer = 1 << 20

	httpMaskNonceSize  = 12
	httpMaskFieldSize  = 16 + 1 + 4
	httpMaskTagSize    = 8
	httpMaskMaxPadding = 15
)

var _ net.Conn = (*httpMaskConn)(nil)

// httpMaskConn carries a byte stream in HTTP requests: concurrent pushes upstream, one streaming pull at a time downstream.
type httpMaskConn struct {
	ctx        context.Context
	cancel     context.CancelFunc
	mask       *httpMask
	transport  http.RoundTripper
	sessionID  [16]byte
	pipeReader *io.PipeReader
	pipeWriter *io.PipeWriter

	access       sync.Mutex
	updated      sync.Cond
	writeBuffer  []byte
	nextPush     uint32
	oldestPush   uint32
	acknowledged map[uint32]bool
	err          error
}

func newHTTPMaskConn(ctx context.Context, cancel context.CancelFunc, mask *httpMask, transport http.RoundTripper) *httpMaskConn {
	conn := &httpMaskConn{
		ctx:          ctx,
		cancel:       cancel,
		mask:         mask,
		transport:    transport,
		acknowledged: make(map[uint32]bool),
	}
	conn.updated.L = &conn.access
	conn.pipeReader, conn.pipeWriter = io.Pipe()
	_, _ = rand.Read(conn.sessionID[:])
	go conn.loopPull()
	for range httpMaskPushers {
		go conn.loopPush()
	}
	return conn
}

func (c *httpMaskConn) roundTrip(kind byte, sequence uint32, body []byte, writer io.Writer) error {
	request, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.mask.url+c.newToken(kind, sequence), bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	_, err = io.Copy(writer, response.Body)
	return err
}

func (c *httpMaskConn) loopPull() {
	for sequence := uint32(0); ; sequence++ {
		err := c.roundTrip(httpMaskPull, sequence, nil, c.pipeWriter)
		if err != nil {
			c.closeWithError(E.Cause(err, "HTTP pull"))
			return
		}
	}
}

func (c *httpMaskConn) loopPush() {
	for {
		body, sequence, loaded := c.takePush()
		if !loaded {
			return
		}
		err := c.roundTrip(httpMaskPush, sequence, body, io.Discard)
		if err != nil {
			c.closeWithError(E.Cause(err, "HTTP push"))
			return
		}
		c.acknowledge(sequence)
	}
}

func (c *httpMaskConn) takePush() (body []byte, sequence uint32, loaded bool) {
	c.access.Lock()
	defer c.access.Unlock()
	for (len(c.writeBuffer) == 0 || c.nextPush-c.oldestPush >= httpMaskWindow) && c.err == nil {
		c.updated.Wait()
	}
	if c.err != nil {
		return nil, 0, false
	}
	length := min(len(c.writeBuffer), httpMaskMaxPush)
	body = bytes.Clone(c.writeBuffer[:length])
	c.writeBuffer = append(c.writeBuffer[:0], c.writeBuffer[length:]...)
	sequence = c.nextPush
	c.nextPush++
	c.updated.Broadcast()
	return body, sequence, true
}

func (c *httpMaskConn) acknowledge(sequence uint32) {
	c.access.Lock()
	defer c.access.Unlock()
	c.acknowledged[sequence] = true
	for c.acknowledged[c.oldestPush] {
		delete(c.acknowledged, c.oldestPush)
		c.oldestPush++
	}
	c.updated.Broadcast()
}

func (c *httpMaskConn) closeWithError(err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	c.cancel()
	c.pipeWriter.CloseWithError(err)
	c.updated.Broadcast()
}

func (c *httpMaskConn) Read(p []byte) (n int, err error) {
	return c.pipeReader.Read(p)
}

func (c *httpMaskConn) Write(p []byte) (n int, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	for len(c.writeBuffer) >= httpMaskMaxBuffer && c.err == nil {
		c.updated.Wait()
	}
	if c.err != nil {
		return 0, c.err
	}
	c.writeBuffer = append(c.writeBuffer, p...)
	c.updated.Broadcast()
	return len(p), nil
}

func (c *httpMaskConn) Close() error {
	c.closeWithError(net.ErrClosed)
	return nil
}

func (c *httpMaskConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *httpMaskConn) RemoteAddr() net.Addr {
	return c.mask.server
}

func (c *httpMaskConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *httpMaskConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *httpMaskConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func deriveHTTPMaskKey(serverPublicKey string) []byte {
	key := sha256.Sum256([]byte("tsudoku httpht" + serverPublicKey))
	return key[:]
}

// newToken returns base64url(nonce | masked(session ID | kind | sequence) | tag | padding).
func (c *httpMaskConn) newToken(kind byte, sequence uint32) string {
	token := make([]byte, httpMaskNonceSize, httpMaskNonceSize+httpMaskFieldSize+httpMaskTagSize+httpMaskMaxPadding)
	_, _ = rand.Read(token)
	keyStream := make([]byte, httpMaskFieldSize)
	shake := sha3.NewSHAKE256()
	_, _ = shake.Write(c.mask.key)
	_, _ = shake.Write(token)
	_, _ = shake.Read(keyStream)
	token = append(token, c.sessionID[:]...)
	token = append(token, kind)
	token = binary.BigEndian.AppendUint32(token, sequence)
	field := token[httpMaskNonceSize:]
	subtle.XORBytes(field, field, keyStream)
	tag := hmac.New(sha256.New, c.mask.key)
	_, _ = tag.Write(token)
	token = append(token, tag.Sum(nil)[:httpMaskTagSize]...)
	padding := make([]byte, 1+httpMaskMaxPadding)
	_, _ = rand.Read(padding)
	token = append(token, padding[1:1+int(padding[0]&httpMaskMaxPadding)]...)
	return base64.RawURLEncoding.EncodeToString(token)
}
