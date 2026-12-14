// Command h2-probe runs the bounded HTTP/2 request tools. The default mode is
// a fixed HEAD / probe; the request subcommand exposes the separately gated,
// arbitrary h2-request surface; the resilience subcommand runs bounded,
// approval-gated resource-exhaustion probes (h2-resilience); the smuggle
// subcommand detects HTTP/2 downgrade/desync (h2-smuggle).
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"tester-harness/internal/h2engine"
	"tester-harness/internal/h2transport"
)

func main() {
	args := os.Args[1:]
	var code int
	switch {
	case len(args) > 0 && args[0] == "request":
		code = runRequest(args[1:], os.Stdout, os.Stderr)
	case len(args) > 0 && args[0] == "resilience":
		code = runResilience(args[1:], os.Stdout, os.Stderr)
	case len(args) > 0 && args[0] == "smuggle":
		code = runSmuggle(args[1:], os.Stdout, os.Stderr)
	default:
		code = runProbe(args, os.Stdout, os.Stderr)
	}
	os.Exit(code)
}

type repeatedFlag []string

func (r *repeatedFlag) String() string { return strings.Join(*r, "\n") }

func (r *repeatedFlag) Set(value string) error {
	*r = append(*r, value)
	return nil
}

type commonFlags struct {
	plaintext bool
	insecure  bool
	cert      string
	key       string
	cacert    string
	timeout   int
}

func (f *commonFlags) bind(fs *flag.FlagSet) {
	fs.BoolVar(&f.plaintext, "plaintext", false, "use cleartext HTTP/2 prior knowledge (h2c)")
	fs.BoolVar(&f.insecure, "insecure", false, "skip target TLS certificate verification")
	fs.StringVar(&f.cert, "cert", "", "workspace client certificate for mutual TLS")
	fs.StringVar(&f.key, "key", "", "workspace private key for mutual TLS")
	fs.StringVar(&f.cacert, "cacert", "", "workspace CA certificate file")
	fs.IntVar(&f.timeout, "timeout", 30, "whole-call timeout in seconds (1..300)")
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("h2-probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var common commonFlags
	common.bind(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: h2-probe [flags] host:port")
		return 2
	}
	return run(fs.Arg(0), "HEAD", "/", nil, nil, nil, 1, common, stdout)
}

func runRequest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("h2-probe request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var common commonFlags
	common.bind(fs)
	method := fs.String("method", "", "HTTP method")
	path := fs.String("path", "", "origin-form request path")
	bodyText := fs.String("body-base64", "", "request body as standard base64")
	bodyFile := fs.String("body-file", "", "request body file inside the sandbox workspace (at most 1 MiB)")
	streams := fs.Int("streams", 1, "identical concurrent requests (1..10)")
	var headers, trailers repeatedFlag
	fs.Var(&headers, "header", "regular request header, repeat for multiple fields (key: value)")
	fs.Var(&trailers, "trailer", "request trailer, repeat for multiple fields (key: value)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: h2-probe request [flags] host:port")
		return 2
	}
	body, err := decodeBody(*bodyText, *bodyFile)
	if err != nil {
		return writeError(fs.Arg(0), err, stdout)
	}
	parsedHeaders, err := parseHeaders(headers)
	if err != nil {
		return writeError(fs.Arg(0), fmt.Errorf("headers: %w", err), stdout)
	}
	parsedTrailers, err := parseHeaders(trailers)
	if err != nil {
		return writeError(fs.Arg(0), fmt.Errorf("trailers: %w", err), stdout)
	}
	return run(fs.Arg(0), *method, *path, parsedHeaders, parsedTrailers, body, *streams, common, stdout)
}

func run(target, method, path string, headers, trailers []h2engine.Header, body []byte, streams int, common commonFlags, stdout io.Writer) int {
	result := h2engine.Result{Target: target, Protocol: "h2"}
	if common.plaintext {
		result.Protocol = "h2c"
	}
	if common.timeout < 1 || common.timeout > 300 {
		return writeError(target, fmt.Errorf("timeout must be between 1 and 300 seconds"), stdout)
	}
	tlsConfig, err := h2transport.ClientTLS(common.insecure, common.cert, common.key, common.cacert)
	if err != nil {
		return writeError(target, err, stdout)
	}
	call, err := h2engine.Call(context.Background(), h2engine.Request{
		Target: target, Method: method, Path: path, Headers: headers, Trailers: trailers,
		Body: body, Streams: streams, Timeout: time.Duration(common.timeout) * time.Second,
		Plaintext: common.plaintext, TLSConfig: tlsConfig, Proxy: http.ProxyFromEnvironment,
	})
	if err != nil {
		result.Error = err.Error()
	} else {
		result = call
	}
	return encode(stdout, result)
}

func runResilience(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("h2-probe resilience", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var common commonFlags
	common.bind(fs)
	class := fs.String("class", "", "resilience class: rapid-reset, continuation-flood, or hpack-abuse")
	count := fs.Int("count", 0, "bounded intensity (streams or frames); clamped to the per-class maximum")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: h2-probe resilience [flags] host:port")
		return 2
	}
	if common.timeout < 1 || common.timeout > 300 {
		return writeResilienceError(fs.Arg(0), *class, fmt.Errorf("timeout must be between 1 and 300 seconds"), stdout)
	}
	tlsConfig, err := h2transport.ClientTLS(common.insecure, common.cert, common.key, common.cacert)
	if err != nil {
		return writeResilienceError(fs.Arg(0), *class, err, stdout)
	}
	res, err := h2engine.Resilience(context.Background(), h2engine.ResilienceRequest{
		Target: fs.Arg(0), Class: h2engine.ResilienceClass(*class), Count: *count,
		Timeout: time.Duration(common.timeout) * time.Second, Plaintext: common.plaintext,
		TLSConfig: tlsConfig, Proxy: http.ProxyFromEnvironment,
	})
	if err != nil {
		return writeResilienceError(fs.Arg(0), *class, err, stdout)
	}
	return encodeResilience(stdout, res)
}

func encodeResilience(w io.Writer, res h2engine.ResilienceResult) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, "h2-probe: encode result:", err)
		return 1
	}
	return 0
}

func writeResilienceError(target, class string, err error, stdout io.Writer) int {
	return encodeResilience(stdout, h2engine.ResilienceResult{Target: target, Class: class, Error: err.Error()})
}

func runSmuggle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("h2-probe smuggle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var common commonFlags
	common.bind(fs)
	technique := fs.String("technique", "", "desync technique: h2-crlf-injection, te-cl-conflict, or h2-pseudo-abuse")
	path := fs.String("path", "/", "origin-form base path for the control and probe requests")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: h2-probe smuggle [flags] host:port")
		return 2
	}
	if common.timeout < 1 || common.timeout > 300 {
		return writeSmuggleError(fs.Arg(0), *technique, fmt.Errorf("timeout must be between 1 and 300 seconds"), stdout)
	}
	tlsConfig, err := h2transport.ClientTLS(common.insecure, common.cert, common.key, common.cacert)
	if err != nil {
		return writeSmuggleError(fs.Arg(0), *technique, err, stdout)
	}
	res, err := h2engine.Smuggle(context.Background(), h2engine.SmuggleRequest{
		Target: fs.Arg(0), Technique: h2engine.SmuggleTechnique(*technique), Path: *path,
		Timeout: time.Duration(common.timeout) * time.Second, Plaintext: common.plaintext,
		TLSConfig: tlsConfig, Proxy: http.ProxyFromEnvironment,
	})
	if err != nil {
		return writeSmuggleError(fs.Arg(0), *technique, err, stdout)
	}
	return encodeSmuggle(stdout, res)
}

func encodeSmuggle(w io.Writer, res h2engine.SmuggleResult) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, "h2-probe: encode result:", err)
		return 1
	}
	return 0
}

func writeSmuggleError(target, technique string, err error, stdout io.Writer) int {
	return encodeSmuggle(stdout, h2engine.SmuggleResult{Target: target, Technique: technique, Error: err.Error()})
}

func parseHeaders(lines []string) ([]h2engine.Header, error) {
	result := make([]h2engine.Header, 0, len(lines))
	for i, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("field %d must be written as key: value", i+1)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" {
			return nil, fmt.Errorf("field %d has no name", i+1)
		}
		result = append(result, h2engine.Header{Name: name, Value: value})
	}
	return result, nil
}

func decodeBody(encoded, path string) ([]byte, error) {
	if encoded != "" && path != "" {
		return nil, fmt.Errorf("set body-base64 or body-file, not both")
	}
	if path != "" {
		f, err := os.Open(path) //nolint:gosec // the executor resolves workspace-path parameters inside the workspace
		if err != nil {
			return nil, fmt.Errorf("body-file: %w", err)
		}
		defer f.Close()
		body, err := io.ReadAll(io.LimitReader(f, h2engine.MaxRequestBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read body-file: %w", err)
		}
		if len(body) > h2engine.MaxRequestBodyBytes {
			return nil, fmt.Errorf("request body file exceeds %d bytes", h2engine.MaxRequestBodyBytes)
		}
		return body, nil
	}
	if len(encoded) > 120<<10 {
		return nil, fmt.Errorf("base64 argument exceeds 120 KiB; use body-file for larger payloads")
	}
	body, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("body-base64: %w", err)
	}
	if len(body) > h2engine.MaxRequestBodyBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", h2engine.MaxRequestBodyBytes)
	}
	return body, nil
}

func writeError(target string, err error, stdout io.Writer) int {
	return encode(stdout, h2engine.Result{Target: target, Error: err.Error()})
}

func encode(w io.Writer, result h2engine.Result) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, "h2-probe: encode result:", err)
		return 1
	}
	return 0
}
