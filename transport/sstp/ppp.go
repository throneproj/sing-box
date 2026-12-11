package sstp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// The client side of PPP (RFC 1661): LCP, then PAP, CHAP-MD5 or MS-CHAPv2, then IPCP with DNS (RFC 1877).

const (
	protocolIPv4 = 0x0021
	protocolIPCP = 0x8021
	protocolLCP  = 0xc021
	protocolPAP  = 0xc023
	protocolCHAP = 0xc223

	codeConfigureRequest = 1
	codeConfigureAck     = 2
	codeConfigureNak     = 3
	codeConfigureReject  = 4
	codeTerminateRequest = 5
	codeTerminateAck     = 6
	codeProtocolReject   = 8
	codeEchoRequest      = 9
	codeEchoReply        = 10

	lcpOptionMRU    = 1
	lcpOptionACCM   = 2
	lcpOptionAuth   = 3
	lcpOptionMagic  = 5
	lcpOptionPFC    = 7
	lcpOptionACFC   = 8
	ipcpOptionAddr  = 3
	ipcpOptionDNS1  = 129
	ipcpOptionDNS2  = 131
	chapMD5         = 0x05
	chapMSCHAPv2    = 0x81
	defaultMRU      = 1500
	minimumMRU      = 576
	restartInterval = 3 * time.Second
	maxRestarts     = 10
)

const (
	phaseLCP = iota
	phaseAuthenticate
	phaseNetwork
	phaseOpened
)

type pppState struct {
	phase      int
	identifier byte
	deadline   time.Time

	lcpRequest     byte
	lcpLocalAcked  bool
	lcpRemoteAcked bool
	mru            uint16
	magic          uint32
	peerMRU        uint16
	authProtocol   uint16
	authAlgorithm  byte

	hlak                  []byte
	authenticatorResponse string

	ipcpRequest     byte
	ipcpLocalAcked  bool
	ipcpRemoteAcked bool
	address         netip.Addr
	dns             [2]netip.Addr
	dnsRejected     [2]bool

	restartProtocol uint16
	restartPacket   []byte
	restartAt       time.Time
	restarts        int
}

func newPPPPacket(code, identifier byte, data []byte) []byte {
	packet := make([]byte, 4+len(data))
	packet[0] = code
	packet[1] = identifier
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[4:], data)
	return packet
}

func parsePPPPacket(payload []byte) (code, identifier byte, data []byte, ok bool) {
	if len(payload) < 4 {
		return
	}
	length := int(binary.BigEndian.Uint16(payload[2:]))
	if length < 4 || length > len(payload) {
		return
	}
	return payload[0], payload[1], payload[4:length], true
}

// walkOptions calls visit for each type-length-value option and reports whether they were well formed.
func walkOptions(options []byte, visit func(option []byte)) bool {
	for len(options) > 0 {
		if len(options) < 2 || options[1] < 2 || int(options[1]) > len(options) {
			return false
		}
		visit(options[:options[1]])
		options = options[options[1]:]
	}
	return true
}

func (s *session) nextIdentifierLocked() byte {
	s.ppp.identifier++
	return s.ppp.identifier
}

// sendRequestLocked sends a packet that is resent until its answer clears it.
func (s *session) sendRequestLocked(protocol uint16, packet []byte) error {
	s.ppp.restartProtocol = protocol
	s.ppp.restartPacket = packet
	s.ppp.restartAt = time.Now().Add(restartInterval)
	s.ppp.restarts = 0
	return s.writeFrame(protocol, packet)
}

func (s *session) clearRequestLocked() {
	s.ppp.restartPacket = nil
}

func (s *session) tickPPPLocked(now time.Time) error {
	if s.ppp.phase == phaseOpened {
		return nil
	}
	if now.After(s.ppp.deadline) {
		return E.New("PPP negotiation timed out")
	}
	if s.ppp.restartPacket == nil || now.Before(s.ppp.restartAt) {
		return nil
	}
	if s.ppp.restarts >= maxRestarts {
		return E.New("PPP negotiation timed out: no answer for protocol ", s.ppp.restartProtocol)
	}
	s.ppp.restarts++
	s.ppp.restartAt = now.Add(restartInterval)
	return s.writeFrame(s.ppp.restartProtocol, s.ppp.restartPacket)
}

func (s *session) handlePPPLocked(protocol uint16, payload []byte) (Configuration, bool, error) {
	// PPP starts after Call Connect Ack, whose nonce the crypto binding needs.
	if s.binding == nil {
		return Configuration{}, false, nil
	}
	switch protocol {
	case protocolLCP:
		return Configuration{}, false, s.handleLCPLocked(payload)
	case protocolPAP:
		return Configuration{}, false, s.handlePAPLocked(payload)
	case protocolCHAP:
		return Configuration{}, false, s.handleCHAPLocked(payload)
	case protocolIPCP:
		return s.handleIPCPLocked(payload)
	}
	if s.ppp.phase == phaseLCP {
		return Configuration{}, false, nil
	}
	// IPV6CP, CCP and anything else this client does not speak.
	data := binary.BigEndian.AppendUint16(nil, protocol)
	data = append(data, payload[:min(len(payload), max(int(s.ppp.peerMRU)-6, 0))]...)
	return Configuration{}, false, s.writeFrame(protocolLCP, newPPPPacket(codeProtocolReject, s.nextIdentifierLocked(), data))
}

func (s *session) startLCPLocked() error {
	var magic [4]byte
	for binary.BigEndian.Uint32(magic[:]) == 0 {
		_, err := rand.Read(magic[:])
		if err != nil {
			return err
		}
	}
	s.ppp.magic = binary.BigEndian.Uint32(magic[:])
	s.ppp.mru = uint16(s.client.mtu)
	s.ppp.peerMRU = defaultMRU
	return s.sendLCPRequestLocked()
}

func (s *session) sendLCPRequestLocked() error {
	var options []byte
	if s.ppp.mru != 0 {
		options = append(options, lcpOptionMRU, 4)
		options = binary.BigEndian.AppendUint16(options, s.ppp.mru)
	}
	if s.ppp.magic != 0 {
		options = append(options, lcpOptionMagic, 6)
		options = binary.BigEndian.AppendUint32(options, s.ppp.magic)
	}
	s.ppp.lcpRequest = s.nextIdentifierLocked()
	return s.sendRequestLocked(protocolLCP, newPPPPacket(codeConfigureRequest, s.ppp.lcpRequest, options))
}

func (s *session) handleLCPLocked(payload []byte) error {
	code, identifier, data, ok := parsePPPPacket(payload)
	if !ok {
		return nil
	}
	switch code {
	case codeConfigureRequest:
		if s.ppp.phase != phaseLCP {
			return E.New("server restarted LCP negotiation")
		}
		return s.handleLCPConfigureRequestLocked(identifier, data)
	case codeConfigureAck:
		if s.ppp.phase != phaseLCP || identifier != s.ppp.lcpRequest {
			return nil
		}
		s.clearRequestLocked()
		s.ppp.lcpLocalAcked = true
		return s.checkLCPOpenedLocked()
	case codeConfigureNak, codeConfigureReject:
		if s.ppp.phase != phaseLCP || identifier != s.ppp.lcpRequest || s.ppp.lcpLocalAcked {
			return nil
		}
		walkOptions(data, func(option []byte) {
			switch {
			case option[0] == lcpOptionMRU && code == codeConfigureNak && len(option) == 4:
				s.ppp.mru = binary.BigEndian.Uint16(option[2:])
			case option[0] == lcpOptionMRU:
				s.ppp.mru = 0
			case option[0] == lcpOptionMagic && code == codeConfigureNak:
				s.ppp.magic++
			case option[0] == lcpOptionMagic:
				s.ppp.magic = 0
			}
		})
		return s.sendLCPRequestLocked()
	case codeTerminateRequest:
		_ = s.writeFrame(protocolLCP, newPPPPacket(codeTerminateAck, identifier, nil))
		if message := strings.TrimSpace(string(data)); message != "" {
			return E.New("server terminated the link: ", message)
		}
		return E.New("server terminated the link")
	case codeProtocolReject:
		if len(data) >= 2 && binary.BigEndian.Uint16(data) == protocolIPCP {
			return E.New("server rejected IPCP")
		}
	case codeEchoRequest:
		if s.ppp.phase == phaseLCP || len(data) < 4 {
			return nil
		}
		reply := binary.BigEndian.AppendUint32(nil, s.ppp.magic)
		reply = append(reply, data[4:]...)
		return s.writeFrame(protocolLCP, newPPPPacket(codeEchoReply, identifier, reply))
	}
	return nil
}

func (s *session) handleLCPConfigureRequestLocked(identifier byte, options []byte) error {
	var nak, reject []byte
	peerMRU := uint16(defaultMRU)
	var authProtocol uint16
	var authAlgorithm byte
	if !walkOptions(options, func(option []byte) {
		switch option[0] {
		case lcpOptionMRU:
			if len(option) == 4 {
				peerMRU = binary.BigEndian.Uint16(option[2:])
				return
			}
		case lcpOptionACCM, lcpOptionMagic:
			if len(option) == 6 {
				return
			}
		case lcpOptionPFC, lcpOptionACFC:
			if len(option) == 2 {
				return
			}
		case lcpOptionAuth:
			if len(option) < 4 {
				break
			}
			protocol := binary.BigEndian.Uint16(option[2:])
			switch {
			case protocol == protocolPAP && len(option) == 4:
				authProtocol = protocol
				return
			case protocol == protocolCHAP && len(option) == 5 && (option[4] == chapMD5 || option[4] == chapMSCHAPv2):
				authProtocol, authAlgorithm = protocol, option[4]
				return
			}
			nak = append(nak, lcpOptionAuth, 5, protocolCHAP>>8, protocolCHAP&0xff, chapMSCHAPv2)
			return
		}
		reject = append(reject, option...)
	}) {
		return nil
	}
	switch {
	case len(reject) > 0:
		return s.writeFrame(protocolLCP, newPPPPacket(codeConfigureReject, identifier, reject))
	case len(nak) > 0:
		return s.writeFrame(protocolLCP, newPPPPacket(codeConfigureNak, identifier, nak))
	}
	err := s.writeFrame(protocolLCP, newPPPPacket(codeConfigureAck, identifier, options))
	if err != nil {
		return err
	}
	s.ppp.lcpRemoteAcked = true
	s.ppp.peerMRU = peerMRU
	s.ppp.authProtocol = authProtocol
	s.ppp.authAlgorithm = authAlgorithm
	return s.checkLCPOpenedLocked()
}

func (s *session) checkLCPOpenedLocked() error {
	if !s.ppp.lcpLocalAcked || !s.ppp.lcpRemoteAcked {
		return nil
	}
	s.ppp.phase = phaseAuthenticate
	switch s.ppp.authProtocol {
	case 0:
		return s.authenticatedLocked(make([]byte, 32))
	case protocolPAP:
		data := append([]byte{byte(len(s.client.username))}, s.client.username...)
		data = append(data, byte(len(s.client.password)))
		data = append(data, s.client.password...)
		return s.sendRequestLocked(protocolPAP, newPPPPacket(papAuthenticateRequest, s.nextIdentifierLocked(), data))
	}
	// CHAP waits for the server's challenge.
	return nil
}

func (s *session) handlePAPLocked(payload []byte) error {
	code, _, data, ok := parsePPPPacket(payload)
	if !ok || s.ppp.phase != phaseAuthenticate || s.ppp.authProtocol != protocolPAP {
		return nil
	}
	s.clearRequestLocked()
	switch code {
	case papAuthenticateAck:
		return s.authenticatedLocked(make([]byte, 32))
	case papAuthenticateNak:
		return E.New("authentication failed: ", papMessage(data))
	}
	return nil
}

func papMessage(data []byte) string {
	if len(data) == 0 || int(data[0]) >= len(data) {
		return "rejected"
	}
	return string(data[1 : 1+int(data[0])])
}

const (
	papAuthenticateRequest = 1
	papAuthenticateAck     = 2
	papAuthenticateNak     = 3

	chapChallenge = 1
	chapResponse  = 2
	chapSuccess   = 3
	chapFailure   = 4
)

func (s *session) handleCHAPLocked(payload []byte) error {
	code, identifier, data, ok := parsePPPPacket(payload)
	if !ok || s.ppp.phase == phaseLCP || s.ppp.authProtocol != protocolCHAP {
		return nil
	}
	switch code {
	case chapChallenge:
		if len(data) == 0 || 1+int(data[0]) > len(data) {
			return nil
		}
		challenge := data[1 : 1+int(data[0])]
		var value []byte
		if s.ppp.authAlgorithm == chapMSCHAPv2 {
			if len(challenge) != 16 {
				return E.New("invalid MS-CHAPv2 challenge length ", len(challenge))
			}
			peerChallenge := make([]byte, 16)
			_, err := rand.Read(peerChallenge)
			if err != nil {
				return err
			}
			ntResponse := msCHAPv2NTResponse(challenge, peerChallenge, s.client.username, s.client.password)
			value = append(peerChallenge, make([]byte, 8)...)
			value = append(value, ntResponse...)
			value = append(value, 0)
			s.ppp.hlak = msCHAPv2HLAK(s.client.password, ntResponse)
			s.ppp.authenticatorResponse = msCHAPv2AuthenticatorResponse(s.client.password, ntResponse, peerChallenge, challenge, s.client.username)
		} else {
			value = chapMD5Response(identifier, s.client.password, challenge)
			s.ppp.hlak = make([]byte, 32)
		}
		response := append([]byte{byte(len(value))}, value...)
		response = append(response, s.client.username...)
		return s.writeFrame(protocolCHAP, newPPPPacket(chapResponse, identifier, response))
	case chapSuccess:
		if s.ppp.phase != phaseAuthenticate || s.ppp.hlak == nil {
			return nil
		}
		if s.ppp.authAlgorithm == chapMSCHAPv2 && !bytes.HasPrefix(bytes.ToUpper(data), []byte(s.ppp.authenticatorResponse)) {
			return E.New("server failed MS-CHAPv2 mutual authentication")
		}
		return s.authenticatedLocked(s.ppp.hlak)
	case chapFailure:
		return E.New("authentication failed: ", strings.TrimSpace(string(data)))
	}
	return nil
}

// authenticatedLocked finishes the SSTP call with the crypto binding, then starts IPCP.
func (s *session) authenticatedLocked(hlak []byte) error {
	if s.ppp.phase != phaseAuthenticate {
		return nil
	}
	err := s.writeControl(newCallConnected(*s.binding, s.certificate, hlak))
	if err != nil {
		return err
	}
	s.ppp.phase = phaseNetwork
	s.ppp.address = netip.IPv4Unspecified()
	s.ppp.dns = [2]netip.Addr{netip.IPv4Unspecified(), netip.IPv4Unspecified()}
	return s.sendIPCPRequestLocked()
}

func (s *session) sendIPCPRequestLocked() error {
	options := append([]byte{ipcpOptionAddr, 6}, s.ppp.address.AsSlice()...)
	for i, optionType := range []byte{ipcpOptionDNS1, ipcpOptionDNS2} {
		if !s.ppp.dnsRejected[i] {
			options = append(options, optionType, 6)
			options = append(options, s.ppp.dns[i].AsSlice()...)
		}
	}
	s.ppp.ipcpRequest = s.nextIdentifierLocked()
	return s.sendRequestLocked(protocolIPCP, newPPPPacket(codeConfigureRequest, s.ppp.ipcpRequest, options))
}

func (s *session) handleIPCPLocked(payload []byte) (Configuration, bool, error) {
	code, identifier, data, ok := parsePPPPacket(payload)
	if !ok || s.ppp.phase < phaseNetwork {
		return Configuration{}, false, nil
	}
	if code == codeTerminateRequest {
		_ = s.writeFrame(protocolIPCP, newPPPPacket(codeTerminateAck, identifier, nil))
		return Configuration{}, false, E.New("server terminated IPCP")
	}
	if s.ppp.phase == phaseOpened {
		if code == codeConfigureRequest {
			return Configuration{}, false, E.New("server restarted IPCP negotiation")
		}
		return Configuration{}, false, nil
	}
	switch code {
	case codeConfigureRequest:
		var reject []byte
		if !walkOptions(data, func(option []byte) {
			if option[0] != ipcpOptionAddr || len(option) != 6 {
				reject = append(reject, option...)
			}
		}) {
			return Configuration{}, false, nil
		}
		if len(reject) > 0 {
			return Configuration{}, false, s.writeFrame(protocolIPCP, newPPPPacket(codeConfigureReject, identifier, reject))
		}
		err := s.writeFrame(protocolIPCP, newPPPPacket(codeConfigureAck, identifier, data))
		if err != nil {
			return Configuration{}, false, err
		}
		s.ppp.ipcpRemoteAcked = true
	case codeConfigureAck:
		if identifier != s.ppp.ipcpRequest {
			return Configuration{}, false, nil
		}
		if s.ppp.address.IsUnspecified() {
			return Configuration{}, false, E.New("server did not assign an IPv4 address")
		}
		s.clearRequestLocked()
		s.ppp.ipcpLocalAcked = true
	case codeConfigureNak, codeConfigureReject:
		if identifier != s.ppp.ipcpRequest || s.ppp.ipcpLocalAcked {
			return Configuration{}, false, nil
		}
		var err error
		walkOptions(data, func(option []byte) {
			index := -1
			switch option[0] {
			case ipcpOptionAddr:
				if code == codeConfigureReject {
					err = E.New("server refused to assign an IPv4 address")
				}
			case ipcpOptionDNS1:
				index = 0
			case ipcpOptionDNS2:
				index = 1
			default:
				return
			}
			if code == codeConfigureReject {
				if index >= 0 {
					s.ppp.dnsRejected[index] = true
				}
				return
			}
			if len(option) != 6 {
				return
			}
			address := netip.AddrFrom4([4]byte(option[2:6]))
			if index < 0 {
				s.ppp.address = address
			} else {
				s.ppp.dns[index] = address
			}
		})
		if err != nil {
			return Configuration{}, false, err
		}
		return Configuration{}, false, s.sendIPCPRequestLocked()
	}
	if !s.ppp.ipcpLocalAcked || !s.ppp.ipcpRemoteAcked {
		return Configuration{}, false, nil
	}
	s.ppp.phase = phaseOpened
	s.clearRequestLocked()
	configuration := Configuration{
		MTU:     min(s.client.mtu, uint32(max(s.ppp.peerMRU, minimumMRU))),
		Address: []netip.Prefix{netip.PrefixFrom(s.ppp.address, 32)},
	}
	for i, address := range s.ppp.dns {
		if !s.ppp.dnsRejected[i] && !address.IsUnspecified() {
			configuration.DNS = append(configuration.DNS, address)
		}
	}
	configuration.DNS = common.Uniq(configuration.DNS)
	return configuration, true, nil
}
