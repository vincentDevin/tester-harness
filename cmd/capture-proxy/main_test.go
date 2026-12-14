package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"tester-harness/internal/capture"
)

func caPEM(t *testing.T) []byte {
	t.Helper()
	ca, err := capture.NewCA("test capture CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca.PEM()
}

// nxdomain answers every DNS query on a local UDP port with "no such name",
// at once on every platform.
func nxdomain(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// The header and the question, flagged as a response: NXDOMAIN.
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			if n < 12 || end > n {
				continue
			}
			resp := append([]byte(nil), buf[:end]...)
			resp[2], resp[3] = 0x81, 0x83
			copy(resp[6:12], make([]byte, 6))
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// serve waits for install-ca, proxies within its scope, and spools what it
// records for drain to hand out once.
func TestServeInstallAndDrain(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "from the target")
	}))
	defer target.Close()
	dir := t.TempDir()
	caFile, spool, addr := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "spool"), freeAddr(t)
	resolver := nxdomain(t)

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan int, 1)
	var serveErr syncBuffer
	go func() {
		served <- run(ctx, []string{"serve", "-listen", addr, "-ca", caFile, "-spool", spool,
			"-cidrs", "127.0.0.1/32", "-hosts", "capture.test", "-dns", resolver}, nil, io.Discard, &serveErr)
	}()
	// Run install-ca beside the serve goroutine so an early serve failure is
	// reported at once with its output instead of waiting out the timeout.
	installDone := make(chan int, 1)
	go func() {
		installDone <- run(ctx, []string{"install-ca", "-ca", caFile, "-wait", addr, "-timeout", "2m"}, bytes.NewReader(caPEM(t)), io.Discard, io.Discard)
	}()
	select {
	case code := <-installDone:
		if code != 0 {
			t.Fatalf("install-ca = %d; serve said: %s", code, serveErr.String())
		}
	case code := <-served:
		t.Fatalf("serve exited before install-ca finished (code %d): %s", code, serveErr.String())
	}
	if info, err := os.Stat(caFile); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the installed CA: %v, %v", info, err)
	}

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target.URL + "/page")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "from the target" {
		t.Fatalf("through the proxy: %q", body)
	}
	// A name resolves through -dns, which knows no names here.
	if resp, err := client.Get("http://capture.test:1/"); err != nil || resp.StatusCode != http.StatusBadGateway {
		if resp != nil {
			resp.Body.Close()
		}
		t.Errorf("a name the resolver cannot answer = %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}
	if resp, err := client.Get("http://198.51.100.7/"); err != nil || resp.StatusCode != http.StatusForbidden {
		if resp != nil {
			resp.Body.Close()
		}
		t.Errorf("an address out of scope = %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}

	var out bytes.Buffer
	if code := run(ctx, []string{"drain", "-spool", spool}, nil, &out, io.Discard); code != 0 {
		t.Fatalf("drain = %d", code)
	}
	// Both exchanges, in either order: a coarse clock can start them alike.
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	hosts := map[string]int{}
	for _, l := range lines {
		var ex capture.Exchange
		if json.Unmarshal([]byte(l), &ex) == nil {
			hosts[ex.Host] = ex.Status
		}
	}
	if len(lines) != 2 || hosts["127.0.0.1"] != 200 || len(hosts) != 2 {
		t.Fatalf("drained %d: %s", len(lines), out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"drain", "-spool", spool}, nil, &out, io.Discard); code != 0 || out.Len() != 0 {
		t.Errorf("a second drain = %d, %q", code, out.String())
	}

	// An exchange the spool cannot take is logged; the request still passes.
	if err := os.RemoveAll(spool); err != nil {
		t.Fatal(err)
	}
	if resp, err := client.Get(target.URL); err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		t.Errorf("with the spool gone = %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(serveErr.String(), "spool exchange") && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	if code := <-served; code != 0 {
		t.Errorf("serve = %d: %s", code, serveErr.String())
	}
	if log := serveErr.String(); !strings.Contains(log, "proxying on "+addr) || !strings.Contains(log, "spool exchange") {
		t.Errorf("serve logged %q", log)
	}
}

// syncBuffer is a log written from the proxy's goroutines and read by the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUsage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, args := range [][]string{nil, {"listen"}, {"serve", "-h"}, {"install-ca", "-x"}, {"drain", "-nope"}} {
		var stderr bytes.Buffer
		if code := run(ctx, args, nil, io.Discard, &stderr); code != 2 || stderr.Len() == 0 {
			t.Errorf("run(%q) = %d, %q", args, code, stderr.String())
		}
	}
}

func TestServeRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("not a CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := context.Background()
	for name, c := range map[string]struct {
		ctx  context.Context
		args []string
	}{
		"a network that is not IPv4": {ctx, []string{"-cidrs", "2001:db8::/32"}},
		"a spool under a file":       {ctx, []string{"-spool", filepath.Join(file, "spool")}},
		"a CA file that holds no CA": {ctx, []string{"-spool", dir, "-ca", file}},
		"a CA path that is a folder": {ctx, []string{"-spool", dir, "-ca", dir}},
		"stopped while waiting":      {cancelled, []string{"-spool", dir, "-ca", filepath.Join(dir, "never.pem")}},
	} {
		if code := run(c.ctx, append([]string{"serve"}, c.args...), nil, io.Discard, io.Discard); code != 1 {
			t.Errorf("%s: serve = %d", name, code)
		}
	}

	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if code := run(ctx, []string{"serve", "-spool", dir, "-ca", caFile, "-listen", busy.Addr().String()}, nil, io.Discard, io.Discard); code != 1 {
		t.Errorf("serve on a taken address = %d", code)
	}
}

func TestInstallCARefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	if code := run(ctx, []string{"install-ca", "-ca", filepath.Join(dir, "ca.pem")}, strings.NewReader("not a CA"), io.Discard, io.Discard); code != 1 {
		t.Errorf("install-ca of junk = %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err == nil {
		t.Error("junk was installed")
	}
	if code := run(ctx, []string{"install-ca", "-ca", filepath.Join(dir, "missing", "ca.pem")}, bytes.NewReader(caPEM(t)), io.Discard, io.Discard); code != 1 {
		t.Errorf("install-ca into a missing directory = %d", code)
	}
	if code := run(ctx, []string{"install-ca", "-ca", dir}, bytes.NewReader(caPEM(t)), io.Discard, io.Discard); code != 1 {
		t.Errorf("install-ca over a directory = %d", code)
	}
	// Port 0 never accepts a connection; a port freed for the purpose could be
	// taken by a parallel test's proxy before the dial.
	if code := run(ctx, []string{"install-ca", "-ca", filepath.Join(dir, "ca.pem"), "-wait", "127.0.0.1:0", "-timeout", "200ms"},
		bytes.NewReader(caPEM(t)), io.Discard, io.Discard); code != 1 {
		t.Errorf("install-ca with no proxy listening = %d", code)
	}
	if code := run(ctx, []string{"install-ca"}, iotest.ErrReader(io.ErrUnexpectedEOF), io.Discard, io.Discard); code != 1 {
		t.Errorf("install-ca with a failing stdin = %d", code)
	}
	if code := run(ctx, []string{"drain", "-spool", filepath.Join(dir, "missing")}, nil, io.Discard, io.Discard); code != 1 {
		t.Errorf("drain of a missing spool = %d", code)
	}
}
