package alerting

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"tester-harness/internal/egress"
)

// RFC 5424 syslog transport, alongside the existing HTTP POST.
//
// A SIEM ingests CEF over syslog far more often than over a webhook, so this is
// what makes D5's stream reach the systems it is for. It is a TRANSPORT choice,
// independent of format: the target's `format` column decides what is sent, the
// URL scheme decides how.
//
// # Degradation is the requirement, not delivery
//
// A dead syslog collector must behave exactly as a dead webhook does today: the
// failure is recorded on the target, the dispatcher goroutine is not blocked,
// and the tool hot path never learns about it. An engagement must not stall
// because a customer's log collector went down — the whole dispatcher is a
// non-blocking subscriber for that reason, and this transport inherits it.

// syslogSchemes are the URL schemes routed to the syslog transport rather than
// to HTTP. Anything else (http/https, or no scheme) keeps today's behaviour.
var syslogSchemes = map[string]string{
	"syslog":     "udp", // bare syslog:// means UDP, per convention
	"syslog+udp": "udp",
	"syslog+tcp": "tcp",
	"syslog+tls": "tls",
}

// ValidateTargetURL checks an alert target URL before it is stored: http or
// https for webhooks, or a syslog scheme, and a host either way.
func ValidateTargetURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	_, syslog := syslogSchemes[scheme]
	if _, email := smtpPorts[scheme]; !syslog && !email && scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q: use %s", u.Scheme, strings.Join(URLSchemes, ", "))
	}
	if u.Hostname() == "" {
		return errors.New("the URL has no host")
	}
	return nil
}

// isSyslogURL reports whether a target URL should use the syslog transport.
func isSyslogURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	_, ok := syslogSchemes[strings.ToLower(u.Scheme)]
	return ok
}

// RFC 5424 facility/severity. Facility 13 (log audit) is the honest choice for
// what this is: a record of security-relevant activity, not an application log.
const syslogFacility = 13

// syslogPriority computes the PRI value: facility*8 + severity.
//
// Mapped from our vocabulary so a collector's own routing works without a
// custom rule. Note these run OPPOSITE to CEF's scale — in syslog, LOWER is
// more urgent — which is exactly the kind of inversion that gets written
// backwards, so it is spelled out rather than computed.
func syslogPriority(severity string) int {
	var sev int
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		sev = 2 // crit
	case "high":
		sev = 3 // err
	case "medium":
		sev = 4 // warning
	case "low":
		sev = 5 // notice
	default:
		sev = 6 // info
	}
	return syslogFacility*8 + sev
}

// formatSyslog5424 wraps a payload in an RFC 5424 frame.
//
//	<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
//
// Structured data is "-" (absent): the message is already CEF, and a collector
// that understands CEF reads it from MSG. Duplicating the fields into SD would
// double every record's size for no consumer.
func formatSyslog5424(severity, hostname, appName, msgID, msg string) string {
	if hostname == "" {
		hostname = "-"
	}
	if appName == "" {
		appName = "-"
	}
	if msgID == "" {
		msgID = "-"
	}
	// The MSG must not contain a newline — syslog frames one record per line,
	// and CEF rendering already guarantees this, but a transport that assumed
	// its input was clean would be one refactor away from splitting records.
	msg = cefStripNewlines(msg)
	return fmt.Sprintf("<%d>1 %s %s %s %d %s - %s",
		syslogPriority(severity),
		time.Now().UTC().Format(time.RFC3339),
		syslogToken(hostname),
		syslogToken(appName),
		os.Getpid(),
		syslogToken(msgID),
		msg,
	)
}

// syslogToken sanitises a header field. RFC 5424 header fields are
// space-delimited printable ASCII, so a space or a control character in one
// would shift every subsequent field — the same class of bug as an unescaped
// CEF pipe, in a different grammar.
func syslogToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r <= 32 || r > 126 {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" {
		return "-"
	}
	// RFC 5424 caps most header fields at 48 octets; over-long values are
	// truncated by collectors anyway, and truncating here keeps it predictable.
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// sendSyslog delivers one framed record and returns a status string in the same
// shape recordStatus already stores for webhooks.
//
// Deliberately connection-per-message rather than a pooled long-lived socket.
// A pool would be faster, but it would also hold a connection open to a
// customer's collector across an entire engagement, hide a half-dead TCP
// session behind a stale handle, and need its own reconnect logic — for a
// message rate measured in events per minute. The simple thing is the correct
// thing here.
// sendSyslog delivers one framed record to the collector a syslog URL names,
// dialling through the egress governor. roots, when set, are the only CAs a
// syslog+tls collector is verified against; nil means the system roots.
func sendSyslog(g *egress.Governor, rawURL, record string, timeout time.Duration, roots *x509.CertPool) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "error: " + err.Error()
	}
	network, ok := syslogSchemes[strings.ToLower(u.Scheme)]
	if !ok {
		return "error: unsupported syslog scheme " + u.Scheme
	}
	if u.Hostname() == "" {
		// Without a host the dial would go to this machine's own syslog port.
		return "error: syslog URL has no host"
	}

	host := u.Host
	if u.Port() == "" {
		// 514 for plain syslog, 6514 for TLS, both per IANA.
		// Hostname, not Host: Host keeps an IPv6 literal's brackets.
		if network == "tls" {
			host = net.JoinHostPort(u.Hostname(), "6514")
		} else {
			host = net.JoinHostPort(u.Hostname(), "514")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dialNetwork := network
	if network == "tls" {
		dialNetwork = "tcp"
	}
	conn, err := g.DialContext(ctx, dialNetwork, host, timeout)
	if err != nil {
		return "error: " + err.Error()
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if network == "tls" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return "error: " + err.Error()
		}
		conn = tc
	}

	payload := record
	if network != "udp" {
		// RFC 6587 octet-counting framing for stream transports. Without it a
		// collector cannot tell where one record ends when they arrive
		// back-to-back in a single TCP segment. UDP is inherently framed by the
		// datagram, so it takes the record bare.
		payload = fmt.Sprintf("%d %s", len(record), record)
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return "error: " + err.Error()
	}
	return "sent"
}

// syslogHostname reports this host for the syslog HOSTNAME field, falling back
// to "-" (the RFC's nil value) rather than guessing.
func syslogHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "-"
	}
	return h
}
