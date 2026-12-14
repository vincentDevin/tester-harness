package alerting

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// fakeSMTPPassword stands in for a mail account's password; it is not one.
const fakeSMTPPassword = "aaaa-bbbb-aaaa-bbbb"

// loopbackCert is a self-signed certificate for 127.0.0.1, and a pool that
// trusts it.
func loopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// fakeSMTP is a submission server that offers STARTTLS (or speaks TLS from
// the first byte) and keeps what it was sent.
type fakeSMTP struct {
	ln       net.Listener
	implicit bool
	noTLS    bool
	refuse   bool
	cert     tls.Certificate

	mu   sync.Mutex
	auth string
	from string
	rcpt []string
	data string
}

func newFakeSMTP(t *testing.T, cert tls.Certificate, implicit, noTLS, refuse bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{ln: ln, implicit: implicit, noTLS: noTLS, refuse: refuse, cert: cert}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	secure := s.implicit
	if s.implicit {
		conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
	}
	r, w := bufio.NewReader(conn), bufio.NewWriter(conn)
	say := func(line string) { _, _ = w.WriteString(line + "\r\n"); _ = w.Flush() }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		upper := strings.ToUpper(cmd)
		s.mu.Lock()
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			if !secure && !s.noTLS {
				_, _ = w.WriteString("250-fake\r\n250-STARTTLS\r\n")
			} else {
				_, _ = w.WriteString("250-fake\r\n")
			}
			say("250 AUTH PLAIN")
		case upper == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			conn, secure = tc, true
			r, w = bufio.NewReader(conn), bufio.NewWriter(conn)
		case strings.HasPrefix(upper, "AUTH PLAIN "):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(cmd[len("AUTH PLAIN "):]))
			s.auth = string(raw)
			if s.refuse {
				say("535 credentials refused: " + strings.ReplaceAll(s.auth, "\x00", " "))
			} else {
				say("235 ok")
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.from = cmd[len("MAIL FROM:"):]
			say("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			s.rcpt = append(s.rcpt, cmd[len("RCPT TO:"):])
			say("250 ok")
		case upper == "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.data = b.String()
			say("250 queued")
		case upper == "QUIT":
			say("221 bye")
			s.mu.Unlock()
			return
		default:
			say("250 ok")
		}
		s.mu.Unlock()
	}
}

func (s *fakeSMTP) sent() (auth, from string, rcpt []string, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth, s.from, append([]string(nil), s.rcpt...), s.data
}

func emailTarget(scheme string, s *fakeSMTP) pgdb.AlertWebhook {
	return pgdb.AlertWebhook{ID: "mail", URL: scheme + "://" + s.ln.Addr().String(), Format: FormatGeneric, Secret: fakeSMTPPassword,
		Options: map[string]any{OptionTo: []any{"oncall@example.com", "security@example.com"}, OptionFrom: "harness@example.com",
			OptionUsername: "harness"}}
}

// An alert is submitted over STARTTLS, or TLS from the first byte, to the
// target's own recipients, signed in as the target's user; the title cannot
// add a header.
func TestSMTPDelivery(t *testing.T) {
	cert, roots := loopbackCert(t)
	al := goldenAlert()
	al.Title = "[CRITICAL] Finding: x\r\nBcc: attacker@example.net"
	for _, implicit := range []bool{false, true} {
		s := newFakeSMTP(t, cert, implicit, false, false)
		scheme := map[bool]string{false: "smtp", true: "smtps"}[implicit]
		if status := sendSMTP(nil, emailTarget(scheme, s), al, 5*time.Second, roots); status != "250" {
			t.Fatalf("%s: status %q", scheme, status)
		}
		auth, from, rcpt, data := s.sent()
		if auth != "\x00harness\x00"+fakeSMTPPassword || from != "<harness@example.com>" ||
			strings.Join(rcpt, ",") != "<oncall@example.com>,<security@example.com>" {
			t.Errorf("%s: auth %q, from %q, rcpt %v", scheme, auth, from, rcpt)
		}
		for _, want := range []string{"From: harness@example.com\r\n", "To: oncall@example.com, security@example.com\r\n",
			"Subject: [CRITICAL] Finding: x Bcc: attacker@example.net\r\n", "critical-severity finding recorded (engagement 3)",
			"Alert: vulnerability_recorded\r\n", "Engagement: 3\r\n"} {
			if !strings.Contains(data, want) {
				t.Errorf("%s: the message is missing %q:\n%s", scheme, want, data)
			}
		}
		if strings.Contains(data, "\r\nBcc:") {
			t.Errorf("%s: the title added a header:\n%s", scheme, data)
		}
	}
}

// A server that offers no STARTTLS is refused before anything is sent; a
// refused sign-in, or a target without recipients, delivers nothing.
func TestSMTPRefusals(t *testing.T) {
	cert, roots := loopbackCert(t)
	plain := newFakeSMTP(t, cert, false, true, false)
	if status := sendSMTP(nil, emailTarget("smtp", plain), goldenAlert(), 5*time.Second, roots); !strings.Contains(status, "never sent in plaintext") {
		t.Errorf("no STARTTLS = %q", status)
	}
	if _, from, _, _ := plain.sent(); from != "" {
		t.Error("an alert was submitted without TLS")
	}

	refusing := newFakeSMTP(t, cert, true, false, true)
	if status := sendSMTP(nil, emailTarget("smtps", refusing), goldenAlert(), 5*time.Second, roots); !strings.HasPrefix(status, "error: 535") {
		t.Errorf("a refused sign-in = %q", status)
	}
	// The dispatcher masks the password out of whatever it records.
	d := testDispatcher(t, Config{})
	d.cfg.HTTPTimeout = 5 * time.Second
	h := emailTarget("smtps", refusing)
	if status := d.send(h, goldenAlert()); !strings.HasPrefix(status, "error") || strings.Contains(status, fakeSMTPPassword) {
		t.Errorf("a delivery the system roots refuse = %q", status)
	}

	h.Options = map[string]any{OptionFrom: "harness@example.com"}
	if status := sendSMTP(nil, h, goldenAlert(), time.Second, roots); !strings.Contains(status, "needs its to and from") {
		t.Errorf("no recipients = %q", status)
	}
	h = emailTarget("smtps", refusing)
	h.URL = "smtps://127.0.0.1:1"
	if status := sendSMTP(nil, h, goldenAlert(), time.Second, roots); !strings.HasPrefix(status, "error") {
		t.Errorf("a server that is down = %q", status)
	}
}

func TestEmailTargetValidation(t *testing.T) {
	t.Parallel()
	if f, err := ValidateTarget("smtps://mail.example.com", ""); err != nil || f != FormatGeneric {
		t.Errorf("smtps = %q, %v", f, err)
	}
	for _, format := range []string{FormatDiscord, FormatSlack, FormatCEFName} {
		if _, err := ValidateTarget("smtp://mail.example.com:587", format); err == nil {
			t.Errorf("an email target took format %s", format)
		}
	}
	for _, c := range []struct {
		opts map[string]any
		want string
		err  string
	}{
		{map[string]any{"to": "a@example.com, B <b@example.com>", "from": "h@example.com", "username": " ", "min_priority": "attend"},
			`to=[a@example.com b@example.com] from=h@example.com min_priority=attend`, ""},
		{map[string]any{"to": []any{"a@example.com"}, "from": "Harness <h@example.com>", "username": "h"}, `to=[a@example.com] from=h@example.com username=h`, ""},
		{map[string]any{"to": "a@example.com"}, "", "needs to and from"},
		{map[string]any{"to": " , ", "from": "h@example.com"}, "", "at least one address"},
		{map[string]any{"to": "not an address", "from": "h@example.com"}, "", "is not an email address"},
		{map[string]any{"to": "a@example.com", "from": "nobody"}, "", "is not an email address"},
		{map[string]any{"to": "a@example.com", "from": "h@example.com", "chat_id": "1"}, "", "unknown option"},
		{map[string]any{"to": "a@example.com", "from": "h@example.com", "min_priority": 3}, "", "act, attend or track"},
	} {
		got, err := ValidateOptions("smtps://mail.example.com", FormatGeneric, c.opts)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("ValidateOptions(%v) error = %v, want %q", c.opts, err, c.err)
			}
			continue
		}
		var parts []string
		for _, k := range []string{"to", "from", "username", "min_priority"} {
			if v, ok := got[k]; ok {
				parts = append(parts, k+"="+fmtValue(v))
			}
		}
		if err != nil || strings.Join(parts, " ") != c.want {
			t.Errorf("ValidateOptions(%v) = %v, %v; want %s", c.opts, got, err, c.want)
		}
	}
	if isSMTPURL("::not a url") {
		t.Error("a URL that does not parse is an email target")
	}
}

func fmtValue(v any) string {
	if list, ok := v.([]any); ok {
		var s []string
		for _, a := range list {
			s = append(s, a.(string))
		}
		return "[" + strings.Join(s, " ") + "]"
	}
	return v.(string)
}
