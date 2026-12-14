// Command grpc-probe detects whether a host:port speaks gRPC, gRPC-Web or
// cleartext HTTP/2 (h2c), by sending a gRPC-shaped HTTP/2 request and reading
// the server's fingerprint. It needs no server reflection, so it finds gRPC
// services that grpcurl cannot (reflection disabled). It never invokes a real
// method: the probe targets a nonexistent method, which a gRPC server answers
// with grpc-status 12 (unimplemented).
//
// It runs inside the harness sandbox as the `grpc-probe` tool and prints a
// single JSON object. It is recon-only and makes no changes to the target.
//
// `grpc-probe web-call` invokes a method over gRPC-Web instead: it is the
// `grpc-web-call` tool, and it may change state on the target.
// `grpc-probe fuzz` sends bounded edge cases to one method; it is the
// high-risk `grpc-fuzz` tool and requires operator approval under the RoE.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
)

type options struct {
	target    string
	userAgent string
	plaintext bool
	insecure  bool
	grpcWeb   bool
	timeout   time.Duration
	// cert and key are a client certificate for mutual TLS, and cacert the
	// CA certificates to verify the target with.
	cert, key, cacert string
	// proxy is the environment's: under HTTP capture, the sandbox's
	// capture proxy.
	proxy proxyFunc
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "web-call" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		code := webCall(ctx, os.Args[2:], http.ProxyFromEnvironment, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "fuzz" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		code := fuzz(ctx, os.Args[2:], http.ProxyFromEnvironment, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	opts := options{proxy: http.ProxyFromEnvironment}
	flag.StringVar(&opts.userAgent, "user-agent", "", "User-Agent to send (default: a random browser identity)")
	flag.BoolVar(&opts.plaintext, "plaintext", false, "probe cleartext HTTP/2 (h2c) instead of TLS")
	flag.BoolVar(&opts.insecure, "insecure", false, "skip TLS certificate verification (self-signed targets)")
	flag.BoolVar(&opts.grpcWeb, "grpc-web", true, "also probe for gRPC-Web")
	flag.DurationVar(&opts.timeout, "timeout", 10*time.Second, "per-request timeout")
	flag.StringVar(&opts.cert, "cert", "", "client certificate `file` (PEM) for mutual TLS, with -key")
	flag.StringVar(&opts.key, "key", "", "client key `file` (PEM)")
	flag.StringVar(&opts.cacert, "cacert", "", "CA certificates `file` (PEM) to verify the target with")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: grpc-probe [flags] host:port\n\n")
		fmt.Fprintf(os.Stderr, "Flags may appear after the target; value flags must use -flag=value.\n\n")
		flag.PrintDefaults()
	}
	// The harness executor emits the positional target before the flags, and
	// Go's flag package stops at the first non-flag argument. Reorder so flags
	// are parsed regardless of position; value-bearing flags must use the
	// -flag=value form (documented) since a bare operand can't be told from a
	// flag value here.
	_ = flag.CommandLine.Parse(reorder(os.Args[1:]))
	if strings.TrimSpace(opts.userAgent) == "" {
		opts.userAgent = randomUserAgent()
	}

	opts.target = flag.Arg(0)
	if opts.target == "" || !strings.Contains(opts.target, ":") {
		fmt.Fprintf(os.Stderr, "grpc-probe: target must be host:port (got %q)\n\n", opts.target)
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout+2*time.Second)
	res := run(ctx, opts)
	cancel()

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "grpc-probe: encode result: %v\n", err)
		os.Exit(1)
	}
}

// reorder moves flag-like tokens ahead of operands so Go's flag parser, which
// stops at the first non-flag argument, still sees flags the executor emits
// after the positional target. Value-bearing flags must use the -flag=value
// form, since a bare value token is indistinguishable from the target here.
func reorder(args []string) []string {
	flags := make([]string, 0, len(args))
	operands := make([]string, 0, len(args))
	for _, a := range args {
		if a != "-" && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
		} else {
			operands = append(operands, a)
		}
	}
	return append(flags, operands...)
}
