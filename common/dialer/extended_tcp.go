// hiddify: TCP dialer with optional anti-DPI features (TCP Fast Open or TLS
// fragmentation), for dialers built outside DefaultDialer.
package dialer

import (
	"context"
	"net"

	"github.com/database64128/tfo-go/v2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// ExtendedTCPDialer is a TCP dialer with extra features such as "TCP Fast Open"
// or "TLS Fragmentation".
type ExtendedTCPDialer struct {
	net.Dialer
	DisableTFO  bool
	TLSFragment *TLSFragment
}

func (d *ExtendedTCPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if (d.DisableTFO && !(d.TLSFragment != nil && d.TLSFragment.Enabled)) || N.NetworkName(network) != N.NetworkTCP {
		switch N.NetworkName(network) {
		case N.NetworkTCP, N.NetworkUDP:
			return d.Dialer.DialContext(ctx, network, destination.String())
		default:
			return d.Dialer.DialContext(ctx, network, destination.AddrString())
		}
	}
	// Create a TLS-Fragmented dialer
	if d.TLSFragment != nil && d.TLSFragment.Enabled {
		fragmentConn := &fragmentConn{
			dialer:      d.Dialer,
			fragment:    *d.TLSFragment,
			network:     network,
			destination: destination,
		}
		conn, err := d.Dialer.DialContext(ctx, network, destination.String())
		if err != nil {
			fragmentConn.err = err
			return nil, err
		}
		fragmentConn.conn = conn
		return fragmentConn, nil
	}
	// Create a TFO dialer
	slowOpenDialer := &DefaultDialer{dialer: tfo.Dialer{Dialer: d.Dialer}}
	return slowOpenDialer.newSlowOpenConn(ctx, network, destination), nil
}
