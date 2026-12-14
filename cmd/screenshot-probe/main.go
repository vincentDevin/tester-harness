// Command screenshot-probe captures a PNG of one web page and writes it to
// stdout. It runs in an engagement's sandbox, so the page is fetched through
// the sandbox's egress like any tool; it loads only from the page's host and
// the hosts given with -allow, and refuses every other request, to keep third
// parties off the record. That list is hygiene: the egress gateway is the
// boundary. Hosts it refused are listed on stderr.
//
// Exit status: 0 with a PNG on stdout, 1 when the capture failed, 2 for
// arguments it does not take.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"tester-harness/internal/opsecprofile"
)

// Bounds on a capture.
const (
	minWidth  = 320
	maxWidth  = 3840
	maxHeight = 8192
	maxWait   = 15 * time.Second
	timeout   = 30 * time.Second
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, chrome, err := parse(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "screenshot-probe: %v\n", err)
		return 2
	}
	// A throwaway profile per capture; the browser's own sandbox is off
	// because the sandbox image runs it as root unless setpriv drops it.
	dir, err := os.MkdirTemp("", "screenshot-probe-")
	if err != nil {
		fmt.Fprintf(stderr, "screenshot-probe: %v\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.NoSandbox, chromedp.UserDataDir(dir), chromedp.WindowSize(o.width, o.height),
		chromedp.UserAgent(o.userAgent),
		chromedp.Flag("hide-scrollbars", true), chromedp.Flag("mute-audio", true))
	if chrome != "" {
		opts = append(opts, chromedp.ExecPath(chrome))
	}
	actx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	bctx, cancelBrowser := chromedp.NewContext(actx)
	defer cancelBrowser()
	tctx, cancel := context.WithTimeout(bctx, timeout)
	defer cancel()

	png, blocked, err := capture(tctx, o)
	if len(blocked) > 0 {
		fmt.Fprintf(stderr, "screenshot-probe: refused requests to %s\n", strings.Join(blocked, ", "))
	}
	if err != nil {
		fmt.Fprintf(stderr, "screenshot-probe: %v\n", err)
		return 1
	}
	if _, err := stdout.Write(png); err != nil {
		fmt.Fprintf(stderr, "screenshot-probe: %v\n", err)
		return 1
	}
	return 0
}

// parse reads the arguments into a capture's options and the browser to run.
func parse(args []string, stderr io.Writer) (options, string, error) {
	fs := flag.NewFlagSet("screenshot-probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	page := fs.String("url", "", "the page to capture (http or https)")
	allow := fs.String("allow", "", "comma-separated hosts, .suffixes, addresses or CIDRs the page may also load from")
	width := fs.Int("width", 1280, "viewport width, 320 to 3840")
	height := fs.Int("height", 800, "viewport height, up to 8192")
	full := fs.Bool("full-page", false, "capture the whole page, cut at 8192 pixels")
	wait := fs.Int("wait-ms", 1000, "wait after the page loads, up to 15000 ms")
	chrome := fs.String("chrome", "", "the browser to run (default: found on PATH)")
	userAgent := fs.String("user-agent", "", "User-Agent to send (default: a random browser identity)")
	if err := fs.Parse(args); err != nil {
		return options{}, "", err
	}
	u, err := url.Parse(*page)
	switch {
	case *page == "" || err != nil || u.Hostname() == "":
		return options{}, "", errors.New("-url must be an absolute http or https URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return options{}, "", fmt.Errorf("-url scheme %q: only http and https are captured", u.Scheme)
	case *width < minWidth || *width > maxWidth:
		return options{}, "", fmt.Errorf("-width %d: want %d to %d", *width, minWidth, maxWidth)
	case *height < 1 || *height > maxHeight:
		return options{}, "", fmt.Errorf("-height %d: want 1 to %d", *height, maxHeight)
	case *wait < 0 || time.Duration(*wait)*time.Millisecond > maxWait:
		return options{}, "", fmt.Errorf("-wait-ms %d: want 0 to %d", *wait, maxWait.Milliseconds())
	case fs.NArg() > 0:
		return options{}, "", fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	hosts := append(strings.Split(*allow, ","), u.Hostname())
	ua := strings.TrimSpace(*userAgent)
	if ua == "" {
		ua = opsecprofile.RandomIdentity().UserAgent
	}
	return options{url: *page, allow: newAllowList(hosts), width: *width, height: *height, fullPage: *full,
		wait: time.Duration(*wait) * time.Millisecond, userAgent: ua}, *chrome, nil
}
