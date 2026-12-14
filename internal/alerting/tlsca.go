package alerting

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// OptionTLSCA is a target's private CA bundle (PEM): when set, the only roots
// its https endpoint, syslog+tls collector or mail server is verified
// against. Verification is never turned off: a target without a bundle is
// verified against the system roots.
const OptionTLSCA = "tls_ca_pem"

// Limits on a CA bundle.
const (
	maxCABytes = 64 << 10
	maxCACerts = 10
)

// CACert is what the API says of a certificate in a target's bundle: never
// the PEM itself.
type CACert struct {
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"not_after"`
	SHA256   string    `json:"sha256"`
}

// caBundle parses a CA bundle: certificate blocks only, each a CA, none
// expired at now, within the size and count limits.
func caBundle(bundle string, now time.Time) ([]*x509.Certificate, error) {
	if len(bundle) > maxCABytes {
		return nil, fmt.Errorf("%s is larger than %d KiB", OptionTLSCA, maxCABytes>>10)
	}
	var certs []*x509.Certificate
	rest := []byte(strings.TrimSpace(bundle))
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		switch {
		case block == nil:
			return nil, fmt.Errorf("%s holds something that is not a PEM certificate", OptionTLSCA)
		case block.Type != "CERTIFICATE":
			return nil, fmt.Errorf("%s holds a %s block: only CA certificates belong in it", OptionTLSCA, block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s: %w", OptionTLSCA, err)
		case !cert.IsCA:
			return nil, fmt.Errorf("%s: %s is not a CA certificate", OptionTLSCA, cert.Subject)
		case now.After(cert.NotAfter):
			return nil, fmt.Errorf("%s: %s expired on %s", OptionTLSCA, cert.Subject, cert.NotAfter.UTC().Format(time.DateOnly))
		}
		certs = append(certs, cert)
		rest = []byte(strings.TrimSpace(string(rest)))
	}
	switch {
	case len(certs) == 0:
		return nil, fmt.Errorf("%s holds no certificate", OptionTLSCA)
	case len(certs) > maxCACerts:
		return nil, fmt.Errorf("%s holds more than %d certificates", OptionTLSCA, maxCACerts)
	}
	return certs, nil
}

// targetCA is a target's CA bundle and its pool, or none.
func targetCA(opts map[string]any) (bundle string, pool *x509.CertPool) {
	bundle, _ = opts[OptionTLSCA].(string)
	if bundle == "" {
		return "", nil
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(bundle))
	return bundle, pool
}

// validateCA checks a bundle when a target is saved, and returns it as
// stored. Only TLS transports take one.
func validateCA(rawURL string, v any) (string, error) {
	bundle, _ := v.(string)
	if !tlsTransport(rawURL) {
		return "", errors.New(OptionTLSCA + " is for a target reached over TLS: https, syslog+tls, smtps or smtp")
	}
	if _, err := caBundle(bundle, time.Now()); err != nil {
		return "", err
	}
	return strings.TrimSpace(bundle), nil
}

// tlsTransport reports whether a target is reached over TLS.
func tlsTransport(rawURL string) bool {
	scheme, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(rawURL)), "://")
	switch scheme {
	case "https", "syslog+tls", "smtps", "smtp":
		return true
	}
	return false
}

// PublicOptions are a target's options as the API returns them: its CA
// bundle as each certificate's subject, expiry and digest.
func PublicOptions(opts map[string]any) map[string]any {
	bundle, _ := opts[OptionTLSCA].(string)
	if bundle == "" {
		return opts
	}
	out := make(map[string]any, len(opts))
	for k, v := range opts {
		if k != OptionTLSCA {
			out[k] = v
		}
	}
	var summary []CACert
	rest := []byte(bundle)
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			sum := sha256.Sum256(cert.Raw)
			summary = append(summary, CACert{Subject: cert.Subject.String(), NotAfter: cert.NotAfter.UTC(), SHA256: hex.EncodeToString(sum[:])})
		}
	}
	out["tls_ca"] = summary
	return out
}
