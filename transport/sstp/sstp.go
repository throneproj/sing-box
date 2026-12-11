package sstp

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"github.com/gofrs/uuid/v5"
)

// MS-SSTP: PPP frames carried over an HTTPS connection.

const (
	DefaultMTU       = 1400
	sstpHeaderLength = 4
	maxPacketLength  = 0x0fff
	sstpVersion      = 0x10
	controlPacket    = 0x01

	messageCallConnectRequest = 0x0001
	messageCallConnectAck     = 0x0002
	messageCallConnectNak     = 0x0003
	messageCallConnected      = 0x0004
	messageCallAbort          = 0x0005
	messageCallDisconnect     = 0x0006
	messageCallDisconnectAck  = 0x0007
	messageEchoRequest        = 0x0008
	messageEchoResponse       = 0x0009

	attributeEncapsulatedProtocolID = 0x01
	attributeStatusInfo             = 0x02
	attributeCryptoBinding          = 0x03
	attributeCryptoBindingRequest   = 0x04

	encapsulatedProtocolPPP = 0x0001
	hashProtocolSHA1        = 0x01
	hashProtocolSHA256      = 0x02
	nonceLength             = 32

	handshakePath = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
	cmkSeed       = "SSTP inner method derived CMK"

	maxHandshakeLines = 64
)

func writeHandshake(writer io.Writer, host string) error {
	correlationID, err := uuid.NewV4()
	if err != nil {
		return err
	}
	_, err = io.WriteString(writer, "SSTP_DUPLEX_POST "+handshakePath+" HTTP/1.1\r\n"+
		"Host: "+host+"\r\n"+
		"Content-Length: 18446744073709551615\r\n"+
		"SSTPCORRELATIONID: {"+strings.ToUpper(correlationID.String())+"}\r\n\r\n")
	return err
}

// readHandshake parses the response by hand: net/http rejects its Content-Length of 2^64-1.
// ReadSlice keeps each line within the reader's buffer, so a server cannot make it grow.
func readHandshake(reader *bufio.Reader) error {
	for lineIndex := range maxHandshakeLines {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return E.Cause(err, "read handshake response")
		}
		text := strings.TrimRight(string(line), "\r\n")
		if lineIndex == 0 {
			_, status, _ := strings.Cut(text, " ")
			if code, _, _ := strings.Cut(status, " "); code != "200" {
				return E.New("handshake rejected: ", text)
			}
		} else if text == "" {
			return nil
		}
	}
	return E.New("handshake response has too many header lines")
}

func putHeader(header []byte, control bool, length int) {
	header[0] = sstpVersion
	header[1] = 0
	if control {
		header[1] = controlPacket
	}
	binary.BigEndian.PutUint16(header[2:], uint16(length))
}

func newAttribute(id byte, value []byte) []byte {
	attribute := make([]byte, 4+len(value))
	attribute[1] = id
	binary.BigEndian.PutUint16(attribute[2:], uint16(len(attribute)))
	copy(attribute[4:], value)
	return attribute
}

func newControlMessage(messageType uint16, attributes ...[]byte) []byte {
	message := make([]byte, 8)
	for _, attribute := range attributes {
		message = append(message, attribute...)
	}
	putHeader(message, true, len(message))
	binary.BigEndian.PutUint16(message[4:], messageType)
	binary.BigEndian.PutUint16(message[6:], uint16(len(attributes)))
	return message
}

func newCallConnectRequest() []byte {
	return newControlMessage(messageCallConnectRequest, newAttribute(attributeEncapsulatedProtocolID, []byte{0, encapsulatedProtocolPPP}))
}

type controlMessage struct {
	messageType uint16
	attributes  map[byte][]byte
}

// parseControlMessage reads the body that follows the four byte SSTP header.
func parseControlMessage(body []byte) (controlMessage, error) {
	if len(body) < 4 {
		return controlMessage{}, E.New("short control message")
	}
	message := controlMessage{
		messageType: binary.BigEndian.Uint16(body),
		attributes:  make(map[byte][]byte),
	}
	count := int(binary.BigEndian.Uint16(body[2:]))
	body = body[4:]
	for range count {
		if len(body) < 4 {
			return controlMessage{}, E.New("truncated control message attribute")
		}
		length := int(binary.BigEndian.Uint16(body[2:]) & maxPacketLength)
		if length < 4 || length > len(body) {
			return controlMessage{}, E.New("invalid control message attribute length")
		}
		message.attributes[body[1]] = body[4:length]
		body = body[length:]
	}
	return message, nil
}

// statusInfo describes a Status Info attribute: the attribute it refers to and its status code.
func statusInfo(message controlMessage) string {
	value := message.attributes[attributeStatusInfo]
	if len(value) < 8 {
		return "no status"
	}
	return F.ToString("status ", binary.BigEndian.Uint32(value[4:]), " for attribute ", value[3])
}

type cryptoBindingRequest struct {
	hashProtocol byte
	nonce        []byte
}

func parseCryptoBindingRequest(message controlMessage) (cryptoBindingRequest, error) {
	value := message.attributes[attributeCryptoBindingRequest]
	if len(value) < 4+nonceLength {
		return cryptoBindingRequest{}, E.New("missing crypto binding request")
	}
	var request cryptoBindingRequest
	switch {
	case value[3]&hashProtocolSHA256 != 0:
		request.hashProtocol = hashProtocolSHA256
	case value[3]&hashProtocolSHA1 != 0:
		request.hashProtocol = hashProtocolSHA1
	default:
		return cryptoBindingRequest{}, E.New("unsupported crypto binding hash protocols: ", value[3])
	}
	request.nonce = value[4 : 4+nonceLength]
	return request, nil
}

// newCallConnected binds the PPP authentication to the TLS session: it carries the server certificate's hash
// and a MAC over the whole message keyed from the HLAK, the MS-CHAPv2 MPPE keys or zeros for other methods.
func newCallConnected(request cryptoBindingRequest, certificate []byte, hlak []byte) []byte {
	newHash := sha256.New
	if request.hashProtocol == hashProtocolSHA1 {
		newHash = sha1.New
	}
	value := make([]byte, 4+nonceLength+32+32)
	value[3] = request.hashProtocol
	copy(value[4:], request.nonce)
	copy(value[4+nonceLength:], digest(newHash, certificate))
	message := newControlMessage(messageCallConnected, newAttribute(attributeCryptoBinding, value))

	cmkMAC := hmac.New(newHash, hlak)
	cmkMAC.Write([]byte(cmkSeed))
	cmkMAC.Write([]byte{byte(cmkMAC.Size()), 0, 1})
	compoundMAC := hmac.New(newHash, cmkMAC.Sum(nil))
	compoundMAC.Write(message)
	copy(message[len(message)-32:], compoundMAC.Sum(nil))
	return message
}

func digest(newHash func() hash.Hash, data []byte) []byte {
	h := newHash()
	h.Write(data)
	return h.Sum(nil)
}

// pppProtocol reads the protocol of a frame, with or without address/control and protocol field compression.
func pppProtocol(frame []byte) (protocol uint16, headerLength int, ok bool) {
	if len(frame) >= 2 && frame[0] == 0xff && frame[1] == 0x03 {
		headerLength = 2
	}
	if len(frame) <= headerLength {
		return 0, 0, false
	}
	if frame[headerLength]&1 != 0 {
		return uint16(frame[headerLength]), headerLength + 1, true
	}
	if len(frame) < headerLength+2 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(frame[headerLength:]), headerLength + 2, true
}
