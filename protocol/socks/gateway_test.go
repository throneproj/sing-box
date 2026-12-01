package socks

import (
	"net/netip"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestSelectGateway(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		name     string
		gateways []string
		index    int
		expected string
	}{
		{"none", nil, 3, ""},
		{"ipv4 preferred", []string{"fe80::1", "2001:db8::1", "192.168.43.1"}, 3, "192.168.43.1"},
		{"mapped ipv4", []string{"::ffff:10.0.0.1"}, 3, "10.0.0.1"},
		{"first ipv6", []string{"2001:db8::1", "2001:db8::2"}, 3, "2001:db8::1"},
		{"link-local zone", []string{"fe80::1"}, 3, "fe80::1%3"},
		{"link-local without interface", []string{"fe80::1"}, 0, "fe80::1"},
		{"unspecified skipped", []string{"0.0.0.0", "::", "2001:db8::1"}, 3, "2001:db8::1"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			gateways := make([]netip.Addr, 0, len(testCase.gateways))
			for _, gateway := range testCase.gateways {
				gateways = append(gateways, netip.MustParseAddr(gateway))
			}
			selected, found := selectGateway(gateways, testCase.index)
			if testCase.expected == "" {
				if found {
					t.Fatalf("expected no gateway, got %s", selected)
				}
				return
			}
			if !found || selected.String() != testCase.expected {
				t.Fatalf("expected %s, got %s (found=%v)", testCase.expected, selected, found)
			}
		})
	}
}

func TestIsGatewayDestination(t *testing.T) {
	t.Parallel()
	emptyServer := M.ParseSocksaddrHostPort("", 2080)
	staleServer := M.ParseSocksaddrHostPort("192.168.43.1", 2080)
	for _, testCase := range []struct {
		name        string
		network     string
		destination M.Socksaddr
		server      M.Socksaddr
		expected    bool
	}{
		{"empty server", N.NetworkTCP, emptyServer, emptyServer, true},
		{"stale server", N.NetworkTCP, staleServer, staleServer, true},
		{"stale domain server", N.NetworkTCP, M.ParseSocksaddrHostPort("phone.lan", 2080), M.ParseSocksaddrHostPort("phone.lan", 2080), true},
		{"other port", N.NetworkTCP, M.ParseSocksaddrHostPort("192.168.43.1", 2081), staleServer, false},
		{"udp unspecified ipv4 bind", N.NetworkUDP, M.ParseSocksaddrHostPort("0.0.0.0", 40000), emptyServer, true},
		{"udp unspecified ipv6 bind", N.NetworkUDP, M.ParseSocksaddrHostPort("::", 40000), emptyServer, true},
		{"udp empty server host", N.NetworkUDP, M.ParseSocksaddrHostPort("", 40000), emptyServer, true},
		{"udp stale server host", N.NetworkUDP, M.ParseSocksaddrHostPort("192.168.43.1", 40000), staleServer, true},
		{"udp stale domain server host", N.NetworkUDP, M.ParseSocksaddrHostPort("phone.lan", 40000), M.ParseSocksaddrHostPort("phone.lan", 2080), true},
		{"udp specific bind", N.NetworkUDP, M.ParseSocksaddrHostPort("192.168.43.1", 40000), emptyServer, false},
		{"tcp unspecified", N.NetworkTCP, M.ParseSocksaddrHostPort("0.0.0.0", 40000), emptyServer, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if actual := isGatewayDestination(testCase.network, testCase.destination, testCase.server); actual != testCase.expected {
				t.Fatalf("expected %v, got %v", testCase.expected, actual)
			}
		})
	}
}
