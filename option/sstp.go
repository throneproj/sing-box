package option

import "github.com/sagernet/sing/common/json/badoption"

type SSTPEndpointOptions struct {
	DialerOptions
	ServerOptions
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	OutboundTLSOptionsContainer
	System     bool               `json:"system,omitempty"`
	Name       string             `json:"name,omitempty"`
	MTU        uint32             `json:"mtu,omitempty"`
	UDPTimeout badoption.Duration `json:"udp_timeout,omitempty"`
	OnDemand   bool               `json:"on_demand,omitempty"`
}
