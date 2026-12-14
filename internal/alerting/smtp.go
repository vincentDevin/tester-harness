package alerting

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/egress"
)

// smtpPorts are the email transports and their default ports: smtps speaks
// TLS from the first byte, and smtp must offer STARTTLS. A server that does
// not is refused: an alert is never submitted in plaintext.
var smtpPorts = map[string]string{"smtps": "465", "smtp": "587"}

// Options an email target takes: the recipients, the sender, and the user it
// authenticates as, whose password is the target's secret.
const (
	OptionTo       = "to"
	OptionFrom     = "from"
	OptionUsername = "username"
)

// isSMTPURL reports whether a target URL uses an email transport.
func isSMTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	_, ok := smtpPorts[strings.ToLower(u.Scheme)]
	return ok
}

// emailOptions checks an email target's options and returns them in stored
// form: to as a list of addresses, from as one, username as given.
func emailOptions(opts map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range opts {
		switch k {
		case OptionTo:
			var list []string
			switch to := v.(type) {
			case string:
				list = strings.Split(to, ",")
			case []any:
				for _, a := range to {
					s, _ := a.(string)
					list = append(list, s)
				}
			}
			var addrs []any
			for _, a := range list {
				if a = strings.TrimSpace(a); a == "" {
					continue
				}
				p, err := mail.ParseAddress(a)
				if err != nil {
					return nil, fmt.Errorf("%s: %q is not an email address", OptionTo, a)
				}
				addrs = append(addrs, p.Address)
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("%s needs at least one address", OptionTo)
			}
			out[k] = addrs
		case OptionFrom:
			s, _ := v.(string)
			p, err := mail.ParseAddress(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not an email address", OptionFrom, s)
			}
			out[k] = p.Address
		case OptionUsername:
			s, _ := v.(string)
			if s = strings.TrimSpace(s); s != "" {
				out[k] = s
			}
		case OptionMinPriority, OptionTLSCA:
			out[k] = v
		default:
			return nil, fmt.Errorf("unknown option %q: an email target takes %s, %s, %s, %s and %s",
				k, OptionTo, OptionFrom, OptionUsername, OptionMinPriority, OptionTLSCA)
		}
	}
	if out[OptionTo] == nil || out[OptionFrom] == nil {
		return nil, fmt.Errorf("an email target needs %s and %s", OptionTo, OptionFrom)
	}
	return out, nil
}

// sendSMTP submits the alert as a plain-text email over TLS to the target's
// recipients, through the egress governor, and reports the outcome. The
// recipients are the target's; nothing in the event chooses them.
func sendSMTP(g *egress.Governor, h pgdb.AlertWebhook, al Alert, timeout time.Duration, roots *x509.CertPool) string {
	u, err := url.Parse(strings.TrimSpace(h.URL))
	if err != nil {
		return "error: " + err.Error()
	}
	scheme := strings.ToLower(u.Scheme)
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), smtpPorts[scheme])
	}
	from, _ := h.Options[OptionFrom].(string)
	var to []string
	if list, ok := h.Options[OptionTo].([]any); ok {
		for _, a := range list {
			if s, ok := a.(string); ok {
				to = append(to, s)
			}
		}
	}
	if from == "" || len(to) == 0 {
		return "error: an email target needs its to and from options"
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := g.DialContext(ctx, "tcp", addr, timeout)
	if err != nil {
		return "error: " + err.Error()
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsConfig := &tls.Config{ServerName: u.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12}
	if scheme == "smtps" {
		tc := tls.Client(conn, tlsConfig)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return "error: " + err.Error()
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, u.Hostname())
	if err != nil {
		_ = conn.Close()
		return "error: " + err.Error()
	}
	defer func() { _ = c.Close() }()
	if scheme == "smtp" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return "error: the server does not offer STARTTLS, and an alert is never sent in plaintext"
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			return "error: " + err.Error()
		}
	}
	if user, _ := h.Options[OptionUsername].(string); user != "" {
		if err := c.Auth(smtp.PlainAuth("", user, h.Secret, u.Hostname())); err != nil {
			return "error: " + err.Error()
		}
	}
	if err := c.Mail(from); err != nil {
		return "error: " + err.Error()
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return "error: " + err.Error()
		}
	}
	w, err := c.Data()
	if err != nil {
		return "error: " + err.Error()
	}
	if _, err := w.Write(emailMessage(from, to, al, time.Now())); err != nil {
		return "error: " + err.Error()
	}
	if err := w.Close(); err != nil {
		return "error: " + err.Error()
	}
	_ = c.Quit()
	return "250"
}

// emailMessage is the alert as a plain-text email. Its subject is the
// alert's title on one line: target text cannot add a header.
func emailMessage(from string, to []string, al Alert, now time.Time) []byte {
	subject := strings.Join(strings.Fields(al.Title), " ")
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n", from, strings.Join(to, ", "),
		mime.QEncoding.Encode("utf-8", subject), now.UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
	fmt.Fprintf(&b, "%s\r\n\r\nAlert: %s\r\nSeverity: %s\r\n", al.Summary, al.Kind, al.Severity)
	if al.Event.EngagementID != 0 {
		fmt.Fprintf(&b, "Engagement: %d\r\n", al.Event.EngagementID)
	}
	return b.Bytes()
}
