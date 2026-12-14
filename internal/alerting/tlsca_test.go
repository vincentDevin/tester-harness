package alerting

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// throwawayCA is a private CA's PEM and a function that issues it a server
// certificate for 127.0.0.1.
func throwawayCA(t *testing.T) (string, func() tls.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Private CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	issue := func() tls.Certificate {
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage: x509.KeyUsageDigitalSignature}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{leafDER, der}, PrivateKey: leafKey}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), issue
}

func TestCABundleValidation(t *testing.T) {
	t.Parallel()
	ca, issue := throwawayCA(t)
	other, _ := throwawayCA(t)
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issue().Certificate[0]}))
	if certs, err := caBundle(ca+"\n"+other, time.Now()); err != nil || len(certs) != 2 {
		t.Errorf("two CAs = %d, %v", len(certs), err)
	}
	for name, c := range map[string]struct {
		bundle string
		now    time.Time
		want   string
	}{
		"not PEM":      {"just text", time.Now(), "not a PEM certificate"},
		"a key":        {"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", time.Now(), "a PRIVATE KEY block"},
		"a leaf":       {leaf, time.Now(), "is not a CA certificate"},
		"expired":      {ca, time.Now().Add(48 * time.Hour), "expired on"},
		"empty":        {"  ", time.Now(), "holds no certificate"},
		"too many":     {strings.Repeat(ca+"\n", maxCACerts+1), time.Now(), "more than 10"},
		"too large":    {strings.Repeat("x", maxCABytes+1), time.Now(), "larger than 64 KiB"},
		"a broken one": {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", time.Now(), OptionTLSCA},
	} {
		if _, err := caBundle(c.bundle, c.now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}

	for _, u := range []string{"https://hooks.example.com/a", "syslog+tls://192.0.2.5:6514", "smtps://mail.example.com", "smtp://mail.example.com"} {
		opts := map[string]any{OptionTLSCA: "  " + ca + "  "}
		if u[:4] == "smtp" {
			opts[OptionTo], opts[OptionFrom] = "a@example.com", "h@example.com"
		}
		got, err := ValidateOptions(u, FormatGeneric, opts)
		if err != nil || got[OptionTLSCA] != strings.TrimSpace(ca) {
			t.Errorf("%s with a CA = %v, %v", u, got, err)
		}
	}
	for _, u := range []string{"http://hooks.example.com/a", "syslog+udp://192.0.2.5:514"} {
		if _, err := ValidateOptions(u, FormatGeneric, map[string]any{OptionTLSCA: ca}); err == nil || !strings.Contains(err.Error(), "reached over TLS") {
			t.Errorf("%s took a CA: %v", u, err)
		}
	}
	if _, err := ValidateOptions("https://hooks.example.com/a", FormatGeneric, map[string]any{OptionTLSCA: leaf}); err == nil {
		t.Error("a leaf certificate was taken as a CA")
	}
}

// The API names a bundle's certificates and never returns the PEM.
func TestPublicOptionsSummarizeTheCA(t *testing.T) {
	t.Parallel()
	ca, _ := throwawayCA(t)
	pub := PublicOptions(map[string]any{OptionTLSCA: ca, OptionMinPriority: "act"})
	summary, _ := pub["tls_ca"].([]CACert)
	if _, leaked := pub[OptionTLSCA]; leaked || pub[OptionMinPriority] != "act" || len(summary) != 1 ||
		summary[0].Subject != "CN=Example Private CA" || len(summary[0].SHA256) != 64 || summary[0].NotAfter.IsZero() {
		t.Errorf("public options = %+v", pub)
	}
	plain := map[string]any{OptionMinPriority: "act"}
	if got := PublicOptions(plain); len(got) != 1 {
		t.Errorf("options without a CA = %v", got)
	}
}

// A target with a CA bundle trusts that CA and nothing else: its server is
// reached; without the bundle, or with another CA's, it is refused.
func TestTargetCAIsTheOnlyRoot(t *testing.T) {
	ca, issue := throwawayCA(t)
	other, _ := throwawayCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{issue()}}
	srv.StartTLS()
	defer srv.Close()

	d := testDispatcher(t, Config{HTTPTimeout: 5 * time.Second})
	for name, c := range map[string]struct {
		bundle string
		ok     bool
	}{
		"its CA":         {ca, true},
		"the system CAs": {"", false},
		"another CA":     {other, false},
	} {
		h := pgdb.AlertWebhook{ID: name, URL: srv.URL + "/hook", Format: FormatGeneric}
		if c.bundle != "" {
			h.Options = map[string]any{OptionTLSCA: c.bundle}
		}
		if status := d.send(h, goldenAlert()); (status == "200") != c.ok {
			t.Errorf("https, %s: %q", name, status)
		}
	}

	// A syslog+tls collector and a mail server, the same way.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{issue()}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = bufio.NewReader(conn).ReadString('\n')
			}()
		}
	}()
	syslogTarget := pgdb.AlertWebhook{ID: "s", URL: "syslog+tls://" + ln.Addr().String(), Format: FormatGeneric,
		Options: map[string]any{OptionTLSCA: ca}}
	if status := d.send(syslogTarget, goldenAlert()); status != "sent" {
		t.Errorf("syslog+tls with its CA = %q", status)
	}
	syslogTarget.Options = nil
	if status := d.send(syslogTarget, goldenAlert()); !strings.HasPrefix(status, "error") {
		t.Errorf("syslog+tls with the system CAs = %q", status)
	}

	mail := newFakeSMTP(t, issue(), true, false, false)
	h := emailTarget("smtps", mail)
	h.Options[OptionTLSCA] = ca
	if status := d.send(h, goldenAlert()); status != "250" {
		t.Errorf("smtps with its CA = %q", status)
	}
}

// Certificate verification is never turned off in this package: a target's
// CA bundle is how a private collector is trusted.
func TestNothingSkipsVerification(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
					t.Errorf("%s sets InsecureSkipVerify", fset.Position(x.Pos()))
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "InsecureSkipVerify" {
					t.Errorf("%s reaches InsecureSkipVerify", fset.Position(x.Pos()))
				}
			}
			return true
		})
	}
}
