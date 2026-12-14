//go:build browser

package main

import (
	"bytes"
	"context"
	"fmt"
	"image"
	_ "image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

// probeBrowser returns a browser context and the address the browser reaches
// this process on: a local headless Chrome on loopback, or the browser at
// HARNESS_SMOKE_CHROME (as the console smoke uses) on the local address that
// routes to it. Without either, the test is skipped.
func probeBrowser(t *testing.T) (context.Context, string) {
	t.Helper()
	parent, host := context.Background(), "127.0.0.1"
	if addr := os.Getenv("HARNESS_SMOKE_CHROME"); addr != "" {
		h, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		ips, err := net.LookupIP(h)
		if err != nil || len(ips) == 0 {
			t.Fatalf("resolve %s: %v", h, err)
		}
		// A UDP "dial" sends nothing; it only picks the local address of the
		// route to the browser.
		c, err := net.Dial("udp", net.JoinHostPort(ips[0].String(), port))
		if err != nil {
			t.Fatal(err)
		}
		host = c.LocalAddr().(*net.UDPAddr).IP.String()
		_ = c.Close()
		var cancel context.CancelFunc
		parent, cancel = remote.NewAllocator(parent, "http://"+addr)
		t.Cleanup(cancel)
	}
	ctx, cancel := chromedp.NewContext(parent)
	t.Cleanup(cancel)
	if err := chromedp.Do(ctx); err != nil {
		if strings.Contains(err.Error(), "executable file not found") {
			t.Skip("no Chromium here: " + err.Error())
		}
		t.Fatalf("start the browser: %v", err)
	}
	return ctx, host
}

// serve listens on host and serves h; it returns the server's base URL.
func serve(t *testing.T, host string, h http.Handler) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

func TestProbeCapturesOnlyAllowedHosts(t *testing.T) {
	browser, host := probeBrowser(t)
	var thirdParty, image1 atomic.Int32
	third := serve(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { thirdParty.Add(1) }))
	elsewhere := strings.Replace(third, host, "localhost", 1)
	if host == "localhost" {
		t.Fatal("the test needs the page's host to differ from localhost")
	}
	page := serve(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dot.svg":
			image1.Add(1)
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="red"/></svg>`))
		case "/tall":
			fmt.Fprint(w, `<html><body style="margin:0"><div style="height:3000px;background:#0a7"></div></body></html>`)
		case "/huge":
			fmt.Fprint(w, `<html><body style="margin:0"><div style="height:12000px;background:#07a"></div></body></html>`)
		case "/away":
			http.Redirect(w, r, elsewhere+"/", http.StatusFound)
		default:
			fmt.Fprintf(w, `<html><body style="margin:0;background:#fff"><img src="/dot.svg"><script src="%s/t.js"></script>`+
				`<img src="%s/pixel.gif"></body></html>`, elsewhere, elsewhere)
		}
	}))

	shoot := func(t *testing.T, path string, full bool, width, height int) ([]byte, []string, error) {
		t.Helper()
		tab, cancel := chromedp.NewContext(browser)
		defer cancel()
		ctx, stop := context.WithTimeout(tab, timeout)
		defer stop()
		return capture(ctx, options{url: page + path, allow: newAllowList([]string{host}), width: width, height: height,
			fullPage: full, wait: 100 * time.Millisecond})
	}
	size := func(t *testing.T, png []byte) image.Config {
		t.Helper()
		cfg, format, err := image.DecodeConfig(bytes.NewReader(png))
		if err != nil || format != "png" {
			t.Fatalf("not a PNG (%s): %v", format, err)
		}
		return cfg
	}

	png, blocked, err := shoot(t, "/", false, 640, 480)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if cfg := size(t, png); cfg.Width != 640 || cfg.Height != 480 {
		t.Errorf("viewport capture is %dx%d, want 640x480", cfg.Width, cfg.Height)
	}
	if image1.Load() == 0 {
		t.Error("the page's own image was not loaded")
	}
	if thirdParty.Load() != 0 {
		t.Errorf("a third party got %d request(s)", thirdParty.Load())
	}
	if !slices.Contains(blocked, "localhost") {
		t.Errorf("refused %v, want localhost listed", blocked)
	}

	png, _, err = shoot(t, "/tall", true, 800, 600)
	if err != nil {
		t.Fatal(err)
	}
	if cfg := size(t, png); cfg.Width != 800 || cfg.Height != 3000 {
		t.Errorf("full-page capture is %dx%d, want 800x3000", cfg.Width, cfg.Height)
	}
	png, _, err = shoot(t, "/huge", true, 400, 600)
	if err != nil {
		t.Fatal(err)
	}
	if cfg := size(t, png); cfg.Height != maxHeight {
		t.Errorf("a 12000px page captured %d high, want it cut at %d", cfg.Height, maxHeight)
	}

	if _, blocked, err := shoot(t, "/away", false, 640, 480); err == nil || !slices.Contains(blocked, "localhost") {
		t.Errorf("a redirect off the list: %v, refused %v; want a failed capture naming localhost", err, blocked)
	}
	if thirdParty.Load() != 0 {
		t.Errorf("the redirect reached the third party %d time(s)", thirdParty.Load())
	}
}
