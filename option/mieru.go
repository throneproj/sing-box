package option

import "github.com/sagernet/sing/common/json/badoption"

type MieruOutboundOptions struct {
	DialerOptions
	ServerOptions
	ServerPortRanges badoption.Listable[string] `json:"server_ports,omitempty"`
	PortBindings     []MieruPortBinding         `json:"port_bindings,omitempty"`
	Transport        string                     `json:"transport,omitempty"`
	UserName         string                     `json:"username,omitempty"`
	Password         string                     `json:"password,omitempty"`
	Multiplexing     string                     `json:"multiplexing,omitempty"`
	HandshakeMode    string                     `json:"handshake_mode,omitempty"`
	MTU              uint32                     `json:"mtu,omitempty"`
	TrafficPattern   string                     `json:"traffic_pattern,omitempty"`
}

type MieruPortBinding struct {
	Port      uint16 `json:"port,omitempty"`
	PortRange string `json:"port_range,omitempty"`
	Transport string `json:"transport,omitempty"`
}

type MieruInboundOptions struct {
	ListenOptions
	Users          []MieruUser `json:"users,omitempty"`
	Transport      string      `json:"transport,omitempty"`
	TrafficPattern string      `json:"traffic_pattern,omitempty"`
	// Deprecated: mieru 3.41 always requires the user hint.
	UserHintIsMandatory bool `json:"user_hint_is_mandatory,omitempty"`
}

type MieruUser struct {
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
}
