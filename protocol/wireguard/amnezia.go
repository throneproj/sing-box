package wireguard

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/amnezia"
	E "github.com/sagernet/sing/common/exceptions"
)

type amneziaConfig struct {
	amnezia.Config
	timing         wireguard.Timing
	disableCookies bool
}

func newAmneziaConfig(options *option.AmneziaWGOptions) (*amneziaConfig, error) {
	config := new(amneziaConfig)
	if options == nil {
		return config, nil
	}
	amneziaOptions := amnezia.Options{
		Jc: options.Jc, Jmin: options.Jmin, Jmax: options.Jmax,
		S1: options.S1, S2: options.S2, S3: options.S3, S4: options.S4,
		I1: options.I1, I2: options.I2, I3: options.I3, I4: options.I4, I5: options.I5,
		RandomTrailers: options.RandomTrailers,
	}
	var err error
	for _, it := range []struct {
		name   string
		value  string
		target *wireguard.Range
	}{
		{"h1", options.H1, &amneziaOptions.H1},
		{"h2", options.H2, &amneziaOptions.H2},
		{"h3", options.H3, &amneziaOptions.H3},
		{"h4", options.H4, &amneziaOptions.H4},
		{"content_padding_addition", string(options.ContentPaddingAddition), &amneziaOptions.ContentPaddingAddition},
		{"rekey_after_time", string(options.RekeyAfterTime), &config.timing.RekeyAfterTime},
		{"rekey_timeout", string(options.RekeyTimeout), &config.timing.RekeyTimeout},
		{"reject_after_time", string(options.RejectAfterTime), &config.timing.RejectAfterTime},
		{"keepalive_timeout", string(options.KeepaliveTimeout), &config.timing.KeepaliveTimeout},
		{"max_handshake_attempts", string(options.MaxHandshakeAttempts), &config.timing.MaxHandshakeAttempts},
	} {
		if it.value == "" {
			continue
		}
		*it.target, err = wireguard.ParseRange(it.value)
		if err != nil {
			return nil, E.Cause(err, "parse ", it.name)
		}
	}
	if options.HeaderProtectionKey != "" {
		amneziaOptions.HeaderProtectionKey, err = wireguard.ParseKey(options.HeaderProtectionKey)
		if err != nil {
			return nil, E.Cause(err, "parse header_protection_key")
		}
	}
	awgConfig, err := amnezia.New(amneziaOptions)
	if err != nil {
		return nil, err
	}
	config.Config = *awgConfig
	config.disableCookies = options.DisableCookies
	return config, nil
}
