package alerting

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIsSyslogURL(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"syslog://collector:514", true},
		{"syslog+udp://collector", true},
		{"syslog+tcp://collector:601", true},
		{"syslog+tls://collector:6514", true},
		{"SYSLOG+TCP://collector", true},
		{"https://hooks.example.com/x", false},
		{"http://hooks.example.com/x", false},
		{"", false},
	} {
		if got := isSyslogURL(tc.url); got != tc.want {
			t.Errorf("isSyslogURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

// TestSyslogFrameShape pins RFC 5424's header. A collector parses positionally,
// so a stray space in a header field shifts every field after it.
func TestSyslogFrameShape(t *testing.T) {
	got := formatSyslog5424("high", "my host", "agent RED", "exploit attempted", "CEF:0|x")

	if !strings.HasPrefix(got, "<107>1 ") {
		t.Errorf("PRI/version wrong (facility 13 * 8 + err 3 = 107): %q", got)
	}
	// Header is space-delimited; the sanitised fields must not add any.
	fields := strings.SplitN(got, " ", 8)
	if len(fields) != 8 {
		t.Fatalf("frame has %d header fields, want 8: %q", len(fields), got)
	}
	if strings.Contains(fields[2], " ") || fields[2] != "my_host" {
		t.Errorf("hostname not sanitised: %q", fields[2])
	}
	if fields[3] != "agent_RED" {
		t.Errorf("app-name not sanitised: %q", fields[3])
	}
	if fields[6] != "-" {
		t.Errorf("structured-data should be nil: %q", fields[6])
	}
	if fields[7] != "CEF:0|x" {
		t.Errorf("MSG mangled: %q", fields[7])
	}
}

// TestSyslogSeverityRunsOppositeToCEF guards the inversion that gets written
// backwards: in syslog LOWER is more urgent, in CEF HIGHER is.
func TestSyslogSeverityRunsOppositeToCEF(t *testing.T) {
	if syslogPriority("critical") >= syslogPriority("low") {
		t.Error("syslog priority is not inverted — critical must be numerically LOWER than low")
	}
	if cefSeverity("critical") <= cefSeverity("low") {
		t.Error("CEF severity is not ascending — critical must be numerically HIGHER than low")
	}
}

// TestSyslogMSGCannotSplitTheRecord: an embedded newline would turn one record
// into two, the second parsing as garbage or as a forged event.
func TestSyslogMSGCannotSplitTheRecord(t *testing.T) {
	got := formatSyslog5424("info", "h", "app", "id", "line one\nline two\r\nthree")
	if strings.ContainsAny(got, "\n\r") {
		t.Errorf("frame contains a raw newline: %q", got)
	}
}

// TestSyslogTCPDeliveryAndFraming sends to a real listener and asserts RFC 6587
// octet-counting, without which a collector cannot find the record boundary
// when two arrive in one TCP segment.
func TestSyslogTCPDeliveryAndFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- "accept error: " + err.Error()
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		if line == "" {
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			line = string(buf[:n])
		}
		done <- line
	}()

	record := "<110>1 t h app 1 id - CEF:0|tester-harness|tester-harness|1.0|x|y|1|"
	status := sendSyslog(nil, "syslog+tcp://"+ln.Addr().String(), record, 2*time.Second, nil)
	if status != "sent" {
		t.Fatalf("status = %q, want sent", status)
	}

	select {
	case got := <-done:
		if want := fmt.Sprintf("%d %s", len(record), record); got != want {
			t.Errorf("framing = %q, want the octet-counted %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing arrived at the collector")
	}
}

// TestDeadSyslogTargetDegradesLikeADeadWebhook is D5's acceptance criterion.
// An engagement must not stall because a customer's collector went down.
func TestDeadSyslogTargetDegradesLikeADeadWebhook(t *testing.T) {
	// Port 1 on loopback: nothing listens, and TCP refuses fast.
	start := time.Now()
	status := sendSyslog(nil, "syslog+tcp://127.0.0.1:1", "<110>1 - - - - - - x", 2*time.Second, nil)
	elapsed := time.Since(start)

	if !strings.HasPrefix(status, "error:") {
		t.Errorf("status = %q, want an error: prefix so it lands on the target's delivery status", status)
	}
	if elapsed > 3*time.Second {
		t.Errorf("took %s — a dead collector must not hold the dispatcher goroutine", elapsed)
	}
}

// TestUnsupportedSchemeIsAnErrorNotAPanic.
func TestUnsupportedSchemeIsAnErrorNotAPanic(t *testing.T) {
	if got := sendSyslog(nil, "gopher://x", "msg", time.Second, nil); !strings.HasPrefix(got, "error:") {
		t.Errorf("status = %q, want an error", got)
	}
}

func TestIsSyslogURLRejectsUnparsable(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"://bad", "syslog://[::1"} {
		if isSyslogURL(raw) {
			t.Errorf("isSyslogURL(%q) = true for an unparsable URL", raw)
		}
	}
}

func TestSyslogPriority(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"critical", 106}, {"high", 107}, {" Medium ", 108}, {"low", 109}, {"info", 110}, {"", 110},
	} {
		if got := syslogPriority(tc.in); got != tc.want {
			t.Errorf("syslogPriority(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestSyslogNilHeaderFields(t *testing.T) {
	t.Parallel()
	f := strings.SplitN(formatSyslog5424("low", "", "", "", "m"), " ", 8)
	if len(f) != 8 {
		t.Fatalf("frame has %d fields: %q", len(f), f)
	}
	if f[2] != "-" || f[3] != "-" || f[5] != "-" {
		t.Errorf("empty header fields not nil-valued: host=%q app=%q msgid=%q", f[2], f[3], f[5])
	}
}

func TestSyslogToken(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 60)
	for _, tc := range []struct{ in, want string }{
		{"", "-"},
		{"host.example.com", "host.example.com"},
		{"a b", "a_b"},
		{"tab\there", "tab_here"},
		{"héllo", "h_llo"},
		{"del\x7f", "del_"},
		{long, long[:48]},
	} {
		if got := syslogToken(tc.in); got != tc.want {
			t.Errorf("syslogToken(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSendSyslogUDP(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	record := "<110>1 - - - - - - CEF:0|x"
	if status := sendSyslog(nil, "syslog+udp://"+pc.LocalAddr().String(), record, 2*time.Second, nil); status != "sent" {
		t.Fatalf("status = %q, want sent", status)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// UDP is datagram-framed: no octet count.
	if got := string(buf[:n]); got != record {
		t.Errorf("datagram = %q, want %q", got, record)
	}
}

func TestSendSyslogOversizeDatagramIsAnError(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	status := sendSyslog(nil, "syslog+udp://"+pc.LocalAddr().String(), strings.Repeat("x", 70_000), time.Second, nil)
	if !strings.HasPrefix(status, "error:") {
		t.Errorf("status = %q, want a write error", status)
	}
}

func TestSendSyslogBadURL(t *testing.T) {
	t.Parallel()
	if got := sendSyslog(nil, "syslog://[::1", "m", time.Second, nil); !strings.HasPrefix(got, "error:") {
		t.Errorf("status = %q, want a parse error", got)
	}
}

// TestSendSyslogDefaultPorts: no port means 514, or 6514 for TLS. Nothing
// normally listens there, so the dial error names the address that was tried.
func TestSendSyslogDefaultPorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ url, addr string }{
		{"syslog+tcp://127.0.0.1", "127.0.0.1:514"},
		{"syslog+tls://127.0.0.1", "127.0.0.1:6514"},
		{"syslog+tcp://[::1]", "[::1]:514"}, // IPv6 literal keeps one set of brackets
	} {
		t.Run(tc.url, func(t *testing.T) {
			t.Parallel()
			status := sendSyslog(nil, tc.url, "m", time.Second, nil)
			if status == "sent" {
				return // a local collector happens to be listening
			}
			if !strings.Contains(status, tc.addr) || strings.Contains(status, "missing port") {
				t.Errorf("status = %q, want a dial error for %s", status, tc.addr)
			}
		})
	}
}

func TestSendSyslogTLS(t *testing.T) {
	t.Parallel()
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSrv.Close)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certSrv.TLS.Certificates,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				b, _ := io.ReadAll(c)
				got <- string(b)
			}()
		}
	}()

	url := "syslog+tls://" + ln.Addr().String()
	record := "<107>1 - - - - - - CEF:0|x"

	// Self-signed collector: verification fails unless its CA is trusted. The
	// budget is generous because a loaded runner can take seconds to finish a
	// handshake; the certificate error returns as soon as it fails.
	const budget = 30 * time.Second
	if status := sendSyslog(nil, url, record, budget, nil); !strings.Contains(status, "certificate") {
		t.Errorf("verified dial to a self-signed collector = %q, want a certificate error", status)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certSrv.Certificate())
	if status := sendSyslog(nil, url, record, budget, roots); status != "sent" {
		t.Fatalf("dial trusting the collector's CA = %q, want sent", status)
	}
	want := strconv.Itoa(len(record)) + " " + record
	deadline := time.After(5 * time.Second)
	for {
		select {
		case b := <-got:
			if b == want {
				return
			}
		case <-deadline:
			t.Fatalf("collector never received the octet-counted record %q", want)
		}
	}
}
