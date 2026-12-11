package sstp

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // MS-CHAPv2 and its MPPE keys are defined over MD4
)

// MS-CHAPv2 (RFC 2759) and its MPPE master keys (RFC 3079), which SSTP uses as the HLAK for crypto binding.

var (
	authenticatorMagic1 = []byte("Magic server to client signing constant")
	authenticatorMagic2 = []byte("Pad to make it do more than one iteration")
	masterKeyMagic      = []byte("This is the MPPE Master Key")
	clientSendMagic     = []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	clientReceiveMagic  = []byte("On the client side, this is the receive key; on the server side, it is the send key.")
	shsPad1             = make([]byte, 40)
	shsPad2             = []byte(strings.Repeat("\xf2", 40))
)

func ntPasswordHash(password string) []byte {
	encoded := utf16.Encode([]rune(password))
	unicodePassword := make([]byte, 0, len(encoded)*2)
	for _, unit := range encoded {
		unicodePassword = append(unicodePassword, byte(unit), byte(unit>>8))
	}
	hash := md4.New()
	hash.Write(unicodePassword)
	return hash.Sum(nil)
}

func md4Sum(data []byte) []byte {
	hash := md4.New()
	hash.Write(data)
	return hash.Sum(nil)
}

func sha1Sum(parts ...[]byte) []byte {
	hash := sha1.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

// msCHAPUsername drops a Windows domain prefix, as the authenticator does when it hashes the challenge.
func msCHAPUsername(username string) string {
	if index := strings.LastIndexByte(username, '\\'); index >= 0 {
		return username[index+1:]
	}
	return username
}

func challengeHash(peerChallenge, authenticatorChallenge []byte, username string) []byte {
	return sha1Sum(peerChallenge, authenticatorChallenge, []byte(msCHAPUsername(username)))[:8]
}

func desExpandKey(key7 []byte) []byte {
	return []byte{
		key7[0] & 0xfe,
		key7[0]<<7 | key7[1]>>1,
		key7[1]<<6 | key7[2]>>2,
		key7[2]<<5 | key7[3]>>3,
		key7[3]<<4 | key7[4]>>4,
		key7[4]<<3 | key7[5]>>5,
		key7[5]<<2 | key7[6]>>6,
		key7[6] << 1,
	}
}

func challengeResponse(challenge, passwordHash []byte) []byte {
	key := make([]byte, 21)
	copy(key, passwordHash)
	response := make([]byte, 24)
	for i := range 3 {
		block, _ := des.NewCipher(desExpandKey(key[i*7 : i*7+7]))
		block.Encrypt(response[i*8:], challenge)
	}
	return response
}

func msCHAPv2NTResponse(authenticatorChallenge, peerChallenge []byte, username, password string) []byte {
	return challengeResponse(challengeHash(peerChallenge, authenticatorChallenge, username), ntPasswordHash(password))
}

func msCHAPv2AuthenticatorResponse(password string, ntResponse, peerChallenge, authenticatorChallenge []byte, username string) string {
	passwordHashHash := md4Sum(ntPasswordHash(password))
	digest := sha1Sum(passwordHashHash, ntResponse, authenticatorMagic1)
	digest = sha1Sum(digest, challengeHash(peerChallenge, authenticatorChallenge, username), authenticatorMagic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(digest))
}

// msCHAPv2HLAK returns the client's MasterSendKey followed by its MasterReceiveKey,
// the order an SSTP server expects (its receive key, then its send key).
func msCHAPv2HLAK(password string, ntResponse []byte) []byte {
	masterKey := sha1Sum(md4Sum(ntPasswordHash(password)), ntResponse, masterKeyMagic)[:16]
	sendKey := sha1Sum(masterKey, shsPad1, clientSendMagic, shsPad2)[:16]
	receiveKey := sha1Sum(masterKey, shsPad1, clientReceiveMagic, shsPad2)[:16]
	return append(sendKey, receiveKey...)
}

func chapMD5Response(identifier byte, password string, challenge []byte) []byte {
	hash := md5.New()
	hash.Write([]byte{identifier})
	hash.Write([]byte(password))
	hash.Write(challenge)
	return hash.Sum(nil)
}
