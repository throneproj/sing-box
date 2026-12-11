package sstp

import (
	"bufio"
	"io"
	"testing"
)

// A server that opens LCP before Call Connect Ack must not reach the crypto binding without a nonce.
func TestPPPBeforeCallConnectAck(t *testing.T) {
	s := &session{client: &Client{}, writer: bufio.NewWriter(io.Discard)}
	s.access.Lock()
	defer s.access.Unlock()
	for _, packet := range [][]byte{newPPPPacket(codeConfigureAck, 0, nil), newPPPPacket(codeConfigureRequest, 1, nil)} {
		if _, _, err := s.handlePPPLocked(protocolLCP, packet); err != nil {
			t.Fatal(err)
		}
	}
	if s.ppp.phase != phaseLCP {
		t.Fatalf("phase %d", s.ppp.phase)
	}
}
