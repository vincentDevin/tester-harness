// Command capture-proxy runs in an engagement's egress gateway and records the
// HTTP exchanges the sandbox's tools make with their targets.
//
//	capture-proxy serve [-listen addr] [-ca file] [-spool dir] [-dns addr[:port]]
//	                    [-cidrs list] [-hosts list] [-max-body bytes]
//	capture-proxy install-ca [-ca file] [-wait addr] < ca.pem
//	capture-proxy drain [-spool dir] [-max n]
//
// serve waits for its CA, then proxies within the scope and spools every
// exchange. install-ca gives serve the CA and returns once it is listening.
// drain writes the spooled exchanges to stdout as JSON lines, each once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tester-harness/internal/capture"
	"tester-harness/internal/capture/mitm"
	"tester-harness/internal/egress"
)

// errUsage is a command line the flag package has already explained.
var errUsage = errors.New("usage")

const (
	defaultListen = ":3128"
	defaultCA     = "/run/capture/ca.pem"
	defaultSpool  = "/run/capture/spool"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: capture-proxy serve | install-ca | drain | relay [flags]")
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx, args[1:], stderr)
	case "install-ca":
		err = installCA(ctx, args[1:], stdin, stderr)
	case "drain":
		err = drain(args[1:], stdout, stderr)
	case "relay":
		err = runRelay(ctx, args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "capture-proxy: unknown command %q\n", args[0])
		return 2
	}
	switch {
	case errors.Is(err, errUsage):
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "capture-proxy:", err)
		return 1
	}
	return 0
}

// serve proxies until ctx ends.
func serve(ctx context.Context, args []string, stderr io.Writer) error {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", defaultListen, "`address` to proxy on")
	caPath := fl.String("ca", defaultCA, "the CA `file` install-ca writes")
	spoolDir := fl.String("spool", defaultSpool, "`dir` exchanges wait in until drained")
	dns := fl.String("dns", "", "resolve through this `address`, port 53 unless given (the gateway's resolver)")
	cidrs := fl.String("cidrs", "", "IPv4 networks in scope, comma-separated")
	hosts := fl.String("hosts", "", "names in scope, with their subdomains, comma-separated")
	maxBody := fl.Int64("max-body", 1<<20, "`bytes` of each body to keep")
	marker := fl.String("deconfliction-marker", os.Getenv("CAPTURE_DECONFLICTION_MARKER"),
		"opt-in `marker` sent on every forwarded request as "+mitm.DeconflictionHeader+" (empty = off)")
	if err := fl.Parse(args); err != nil {
		return errUsage
	}
	scope, err := capture.ParseScope(*cidrs, *hosts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*spoolDir, 0o700); err != nil {
		return fmt.Errorf("the spool: %w", err)
	}
	ca, err := waitForCA(ctx, *caPath)
	if err != nil {
		return err
	}
	chain, err := egress.ParseEnv()
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if *dns != "" {
		resolver := *dns
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			resolver = net.JoinHostPort(resolver, "53")
		}
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, resolver)
		}}
	}
	chainDialer := &net.Dialer{Timeout: 30 * time.Second, Resolver: dialer.Resolver}
	spool := capture.Spool{Dir: *spoolDir}
	p := &mitm.Proxy{
		CA: ca, Allow: scope.Allows, MaxBody: *maxBody, DeconflictionMarker: *marker,
		// IPv4 only: the gateway forwards nothing else. With an operator
		// proxy chain, resolve the target through the gateway's resolver (so
		// signed DNS pins still hold) and CONNECT to that address through
		// every chain hop.
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if !chain.Enabled() {
				return dialer.DialContext(ctx, "tcp4", addr)
			}
			resolved, err := resolveForChain(ctx, dialer.Resolver, addr)
			if err != nil {
				return nil, err
			}
			return chain.DialContext(ctx, "tcp4", resolved, chainDialer)
		},
		Record: func(ex capture.Exchange) {
			if err := spool.Put(ex); err != nil {
				fmt.Fprintln(stderr, "capture-proxy:", err)
			}
		},
	}
	l, err := net.Listen("tcp4", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	stopServing := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stopServing()
	fmt.Fprintf(stderr, "capture-proxy: proxying on %s for %d networks and %d names\n", l.Addr(), len(scope.Nets), len(scope.Hosts))
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// waitForCA reads the CA once install-ca has put it in place.
func waitForCA(ctx context.Context, path string) (*capture.CA, error) {
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			return capture.LoadCA(data)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read the CA: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// installCA puts the CA read from stdin where serve waits for it, and returns
// once the proxy accepts connections at the -wait address.
func installCA(ctx context.Context, args []string, stdin io.Reader, stderr io.Writer) error {
	fl := flag.NewFlagSet("install-ca", flag.ContinueOnError)
	fl.SetOutput(stderr)
	caPath := fl.String("ca", defaultCA, "the CA `file` serve waits for")
	wait := fl.String("wait", "127.0.0.1:3128", "return once the proxy listens at this `address`")
	timeout := fl.Duration("timeout", 15*time.Second, "how long to wait for it")
	if err := fl.Parse(args); err != nil {
		return errUsage
	}
	data, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
	if err != nil {
		return fmt.Errorf("read the CA: %w", err)
	}
	if _, err := capture.LoadCA(data); err != nil {
		return err
	}
	// Written aside and renamed into place: serve never reads half a CA.
	tmp := *caPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write the CA: %w", err)
	}
	if err := os.Rename(tmp, *caPath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write the CA: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	var d net.Dialer
	for {
		c, err := d.DialContext(ctx, "tcp", *wait)
		if err == nil {
			return c.Close()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the proxy is not listening at %s: %w", *wait, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func drain(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("drain", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dir := fl.String("spool", defaultSpool, "the spool `dir`")
	most := fl.Int("max", 500, "the most exchanges to write")
	if err := fl.Parse(args); err != nil {
		return errUsage
	}
	_, err := capture.Spool{Dir: *dir}.Drain(stdout, *most)
	return err
}
