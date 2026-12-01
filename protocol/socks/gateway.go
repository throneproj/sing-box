package socks

import (
	"context"
	"net"
	"net/netip"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var errNoGateway = E.New("socks: no gateway on the default network")

type gatewayProvider interface {
	DefaultGateways() []netip.Addr
}

var _ N.Dialer = (*gatewayDialer)(nil)

type gatewayDialer struct {
	dialer         N.Dialer
	networkManager adapter.NetworkManager
	server         M.Socksaddr
}

func newGatewayDialer(ctx context.Context, dialer N.Dialer, server M.Socksaddr) *gatewayDialer {
	return &gatewayDialer{
		dialer:         dialer,
		networkManager: service.FromContext[adapter.NetworkManager](ctx),
		server:         server,
	}
}

func (d *gatewayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	destination, err := d.rewrite(N.NetworkName(network), destination)
	if err != nil {
		return nil, err
	}
	return d.dialer.DialContext(ctx, network, destination)
}

func (d *gatewayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	destination, err := d.rewrite(N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	return d.dialer.ListenPacket(ctx, destination)
}

func (d *gatewayDialer) rewrite(network string, destination M.Socksaddr) (M.Socksaddr, error) {
	if !isGatewayDestination(network, destination, d.server) {
		return destination, nil
	}
	provider, loaded := d.networkManager.(gatewayProvider)
	if !loaded {
		return M.Socksaddr{}, errNoGateway
	}
	var interfaceIndex int
	if defaultInterface := d.networkManager.DefaultNetworkInterface(); defaultInterface != nil {
		interfaceIndex = defaultInterface.Index
	}
	gateway, found := selectGateway(provider.DefaultGateways(), interfaceIndex)
	if !found {
		return M.Socksaddr{}, errNoGateway
	}
	return M.SocksaddrFrom(gateway, destination.Port), nil
}

// The socks client dials the configured server for TCP, and the ASSOCIATE reply's
// bind address for UDP, which is unspecified when the server listens on 0.0.0.0 or ::.
// sing replaces an unspecified bind address with the server's host and keeps the bind port.
func isGatewayDestination(network string, destination M.Socksaddr, server M.Socksaddr) bool {
	if destination == server {
		return true
	}
	if network != N.NetworkUDP {
		return false
	}
	if destination.Addr == server.Addr && destination.Fqdn == server.Fqdn {
		return true
	}
	return destination.IsIP() && destination.Addr.Unmap().IsUnspecified()
}

func selectGateway(gateways []netip.Addr, interfaceIndex int) (netip.Addr, bool) {
	var selected netip.Addr
	for _, gateway := range gateways {
		gateway = gateway.Unmap()
		if !gateway.IsValid() || gateway.IsUnspecified() {
			continue
		}
		if gateway.Is4() {
			selected = gateway
			break
		}
		if !selected.IsValid() {
			selected = gateway
		}
	}
	if !selected.IsValid() {
		return selected, false
	}
	// Numeric zone, like the default dialer's auto-detected one: it needs no interface name lookup.
	if selected.Is6() && selected.Zone() == "" && selected.IsLinkLocalUnicast() && interfaceIndex > 0 {
		selected = selected.WithZone(strconv.Itoa(interfaceIndex))
	}
	return selected, true
}
