// Package tlsprofile builds the TLS ClientHello shapes used for per-vantage
// HTTP/2 fingerprint variation.
package tlsprofile

import (
	"crypto/tls"
	"os"
	"strings"
)

// TLSProfile is one per-vantage TLS ClientHello shape: the offered cipher
// suite order and curve list affect the observable JA3/JA4 fingerprint.
type TLSProfile struct {
	Name         string
	MinVersion   uint16
	CipherSuites []uint16
	Curves       []tls.CurveID
}

var tlsProfiles = []TLSProfile{
	{
		Name: "tls-a", MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		Curves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	},
	{
		Name: "tls-b", MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		Curves: []tls.CurveID{tls.CurveP256, tls.X25519, tls.CurveP384},
	},
	{
		Name: "tls-c", MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		Curves: []tls.CurveID{tls.CurveP384, tls.X25519, tls.CurveP256},
	},
}

// Names lists the per-vantage TLS variants in stable order.
func Names() []string {
	out := make([]string, len(tlsProfiles))
	for i, p := range tlsProfiles {
		out[i] = p.Name
	}
	return out
}

// For resolves a variant by name.
func For(name string) (TLSProfile, bool) {
	name = strings.TrimSpace(name)
	for _, p := range tlsProfiles {
		if p.Name == name {
			return p, true
		}
	}
	return TLSProfile{}, false
}

// Apply installs a named variant on cfg, overriding cipher order and curve
// preferences. It reports whether the name resolved.
func Apply(cfg *tls.Config, name string) bool {
	if cfg == nil {
		return false
	}
	p, ok := For(name)
	if !ok {
		return false
	}
	cfg.MinVersion = p.MinVersion
	cfg.CipherSuites = append([]uint16(nil), p.CipherSuites...)
	cfg.CurvePreferences = append([]tls.CurveID(nil), p.Curves...)
	return true
}

// EnvName is the environment variable selecting the per-vantage TLS variant.
const EnvName = "HARNESS_OPSEC_TLS_PROFILE"

// ApplyEnv installs the variant selected by EnvName, if any.
func ApplyEnv(cfg *tls.Config) bool {
	name := strings.TrimSpace(os.Getenv(EnvName))
	if name == "" {
		return false
	}
	return Apply(cfg, name)
}
