package sstp

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// Vectors from RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestMSCHAPv2Vectors(t *testing.T) {
	authenticatorChallenge := mustHex(t, "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
	peerChallenge := mustHex(t, "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E")
	expectedNTResponse := mustHex(t, "82 30 9E CD 8D 70 8B 5E A0 8F AA 39 81 CD 83 54 42 33 11 4A 3D 85 D6 DF")

	if hash := ntPasswordHash("clientPass"); !bytes.Equal(hash, mustHex(t, "44 EB BA 8D 53 12 B8 D6 11 47 44 11 F5 69 89 AE")) {
		t.Fatalf("password hash %X", hash)
	}
	if challenge := challengeHash(peerChallenge, authenticatorChallenge, "User"); !bytes.Equal(challenge, mustHex(t, "D0 2E 43 86 BC E9 12 26")) {
		t.Fatalf("challenge hash %X", challenge)
	}
	ntResponse := msCHAPv2NTResponse(authenticatorChallenge, peerChallenge, `DOMAIN\User`, "clientPass")
	if !bytes.Equal(ntResponse, expectedNTResponse) {
		t.Fatalf("NT response %X", ntResponse)
	}
	if response := msCHAPv2AuthenticatorResponse("clientPass", ntResponse, peerChallenge, authenticatorChallenge, "User"); response != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatalf("authenticator response %s", response)
	}
	// RFC 3079 derives the server's send key, which is the client's receive key: the HLAK's second half.
	hlak := msCHAPv2HLAK("clientPass", ntResponse)
	if !bytes.Equal(hlak[16:], mustHex(t, "8B 7C DC 14 9B 99 3A 1B A1 18 CB 15 3F 56 DC CB")) {
		t.Fatalf("HLAK %X", hlak)
	}
}
