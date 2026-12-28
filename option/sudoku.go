package option

type SudokuOutboundOptions struct {
	DialerOptions
	ServerOptions
	PrivateKey      string                 `json:"private_key"`
	ServerPublicKey string                 `json:"server_public_key"`
	UDPMode         string                 `json:"udp_mode,omitempty" enum:"on,off,force"`
	Connections     int                    `json:"connections,omitempty"`
	PaddingRate     float64                `json:"padding_rate,omitempty"`
	TableType       string                 `json:"table_type,omitempty" enum:"prefer_ascii,prefer_entropy"`
	HTTPMask        *SudokuHTTPMaskOptions `json:"http_mask,omitempty"`
	OutboundTLSOptionsContainer
}

type SudokuHTTPMaskOptions struct {
	Enabled bool   `json:"enabled,omitempty"`
	Host    string `json:"host,omitempty"`
}
