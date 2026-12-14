package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/grpcschema"
	"tester-harness/internal/grpcwire"
	"tester-harness/internal/h2transport"
)

// Content types of a gRPC-Web call.
const (
	grpcWebProto = "application/grpc-web+proto"
	grpcWebText  = "application/grpc-web-text"
)

// WebResult is the JSON a gRPC-Web call prints: what came back, at every
// layer a gateway can get wrong — the HTTP status and headers (CORS among
// them), each message, and the status the trailers carry.
type WebResult struct {
	Target      string       `json:"target"`
	Method      string       `json:"method"`
	HTTPStatus  int          `json:"http_status,omitempty"`
	ContentType string       `json:"content_type,omitempty"`
	Headers     http.Header  `json:"headers,omitempty"`
	Messages    []WebMessage `json:"messages,omitempty"`
	GRPCStatus  *int         `json:"grpc_status,omitempty"`
	StatusName  string       `json:"grpc_status_name,omitempty"`
	GRPCMessage string       `json:"grpc_message,omitempty"`
	Trailers    http.Header  `json:"trailers,omitempty"`
	Notes       []string     `json:"notes,omitempty"`
	Error       string       `json:"error,omitempty"`
	Sent        *WebMessage  `json:"sent,omitempty"`
	ElapsedMS   int64        `json:"elapsed_ms,omitempty"`
}

// WebMessage is one message: as the schema reads it, or field by field
// without one, and as the bytes that crossed the wire.
type WebMessage struct {
	Bytes      int              `json:"bytes"`
	Compressed bool             `json:"compressed,omitempty"`
	JSON       json.RawMessage  `json:"json,omitempty"`
	Fields     []grpcwire.Field `json:"fields,omitempty"`
	Base64     string           `json:"base64"`
	Undecoded  string           `json:"undecoded,omitempty"`
}

// webOptions are a gRPC-Web call's flags.
type webOptions struct {
	target, method      string
	userAgent           string
	plaintext, insecure bool
	text                bool
	data, dataBase64    string
	protoset            string
	cert, key, cacert   string
	headers             headerFlags
	timeout             time.Duration
	maxMessages         int
	maxBytes            int64
}

// headerFlags collects repeated -header "key: value" flags.
type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, "\n") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

// webCall runs `grpc-probe web-call` and returns its exit code: 0 when the
// call got an answer (whatever its status), 1 when it did not, 2 on usage.
func webCall(ctx context.Context, args []string, proxy proxyFunc, stdout, stderr io.Writer) int {
	o, err := parseWebCall(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "grpc-probe web-call:", err)
		return 2
	}
	res := o.call(ctx, proxy)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(stderr, "grpc-probe web-call:", err)
		return 1
	}
	if res.HTTPStatus == 0 {
		return 1
	}
	return 0
}

func parseWebCall(args []string, stderr io.Writer) (*webOptions, error) {
	o := &webOptions{}
	fs := flag.NewFlagSet("web-call", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&o.plaintext, "plaintext", false, "call over cleartext HTTP instead of TLS")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS certificate verification")
	fs.BoolVar(&o.text, "text", false, "send and expect "+grpcWebText+" (base64) rather than "+grpcWebProto)
	fs.StringVar(&o.data, "data", "", "the request message as protobuf JSON; needs -protoset")
	fs.StringVar(&o.dataBase64, "data-base64", "", "the request message as base64 protobuf bytes")
	fs.StringVar(&o.protoset, "protoset", "", "descriptor set `file` to encode the request and read the reply by")
	fs.StringVar(&o.cert, "cert", "", "client certificate `file` (PEM), with -key")
	fs.StringVar(&o.key, "key", "", "client key `file` (PEM)")
	fs.StringVar(&o.cacert, "cacert", "", "CA certificates `file` (PEM) to verify the target with")
	fs.StringVar(&o.userAgent, "user-agent", "", "User-Agent to send (default: a random browser identity)")
	fs.Var(&o.headers, "header", "request metadata, `key: value`; repeatable")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "how long the call may take")
	fs.IntVar(&o.maxMessages, "max-messages", 100, "how many reply messages to read")
	fs.Int64Var(&o.maxBytes, "max-bytes", 4<<20, "how many reply bytes to read")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: grpc-probe web-call [flags] host:port pkg.Service/Method")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 2 {
		return nil, fmt.Errorf("want host:port and pkg.Service/Method, got %q", fs.Args())
	}
	o.target, o.method = fs.Arg(0), "/"+strings.TrimPrefix(fs.Arg(1), "/")
	if strings.TrimSpace(o.userAgent) == "" {
		o.userAgent = randomUserAgent()
	}
	switch {
	case !strings.Contains(o.target, ":"):
		return nil, fmt.Errorf("target must be host:port (got %q)", o.target)
	case strings.Count(o.method, "/") != 2 || strings.HasSuffix(o.method, "/"):
		return nil, fmt.Errorf("method must be pkg.Service/Method (got %q)", fs.Arg(1))
	case o.data != "" && o.dataBase64 != "":
		return nil, errors.New("give the request as -data or as -data-base64, not both")
	case o.data != "" && o.protoset == "":
		return nil, errors.New("-data is JSON, which needs the schema: give -protoset, or the bytes as -data-base64")
	case o.plaintext && (o.insecure || o.cert != "" || o.cacert != ""):
		return nil, errors.New("-insecure, -cert and -cacert are for TLS, not -plaintext")
	case (o.cert == "") != (o.key == ""):
		return nil, errors.New("-cert and -key go together")
	case o.maxMessages < 1 || o.maxBytes < 1:
		return nil, errors.New("-max-messages and -max-bytes must be positive")
	}
	return o, nil
}

// call makes the call and reports what came back.
func (o *webOptions) call(ctx context.Context, proxy proxyFunc) WebResult {
	res := WebResult{Target: o.target, Method: strings.TrimPrefix(o.method, "/")}
	fail := func(err error) WebResult {
		res.Error = err.Error()
		return res
	}
	var method *grpcschema.Method
	if o.protoset != "" {
		set, err := grpcschema.Load(o.protoset)
		if err != nil {
			return fail(err)
		}
		if method, err = set.Method(o.method); err != nil {
			return fail(err)
		}
		if method.ClientStreaming() {
			return fail(errors.New("gRPC-Web cannot stream a request: this method takes a client stream"))
		}
	}
	msg, err := o.request(method)
	if err != nil {
		return fail(err)
	}
	res.Sent = &WebMessage{Bytes: len(msg), Base64: base64.StdEncoding.EncodeToString(msg)}
	body := grpcwire.Append(nil, grpcwire.Frame{Data: msg})
	contentType := grpcWebProto
	if o.text {
		body, contentType = grpcwire.EncodeText(body), grpcWebText
	}
	cfg, err := o.tlsConfig()
	if err != nil {
		return fail(err)
	}
	scheme := "https"
	if o.plaintext {
		scheme = "http"
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+o.target+o.method, bytes.NewReader(body)) //nolint:gosec // G704: the probe calls the target it was given; the harness scope-gates that target before running it
	if err != nil {
		return fail(err)
	}
	for _, h := range o.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return fail(fmt.Errorf("a header is key: value, not %q", h))
		}
		req.Header.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", o.userAgent)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", contentType)
	req.Header.Set("X-Grpc-Web", "1")
	start := time.Now()
	resp, err := webClient(o.timeout, cfg, proxy).Do(req) //nolint:gosec // G704: the probe calls the target it was given; the harness scope-gates that target before running it
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	res.ElapsedMS = time.Since(start).Milliseconds()
	res.HTTPStatus, res.ContentType, res.Headers = resp.StatusCode, resp.Header.Get("Content-Type"), shownHeaders(resp.Header)
	o.read(&res, resp, method)
	return res
}

// request is the message to send: the operator's bytes, the operator's JSON
// encoded by the schema, or an empty message.
func (o *webOptions) request(method *grpcschema.Method) ([]byte, error) {
	switch {
	case o.dataBase64 != "":
		msg, err := base64.StdEncoding.DecodeString(o.dataBase64)
		if err != nil {
			return nil, fmt.Errorf("-data-base64: %w", err)
		}
		return msg, nil
	case method != nil:
		data := o.data
		if data == "" {
			data = "{}"
		}
		return method.Encode([]byte(data))
	}
	return nil, nil
}

// tlsConfig is the call's TLS.
func (o *webOptions) tlsConfig() (*tls.Config, error) {
	return clientTLS(o.insecure, o.cert, o.key, o.cacert)
}

// clientTLS is a client's TLS: the target verified by the system roots, or
// by the CA certificates in cacert, unless insecure; and the client's
// certificate, if cert and key name one.
func clientTLS(insecure bool, cert, key, cacert string) (*tls.Config, error) {
	return h2transport.ClientTLS(insecure, cert, key, cacert)
}

// read fills res from the reply: its messages, its trailer frame and the
// status they carry.
func (o *webOptions) read(res *WebResult, resp *http.Response, method *grpcschema.Method) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, o.maxBytes+1))
	if err != nil {
		res.Notes = append(res.Notes, "the reply stopped: "+err.Error())
	}
	if int64(len(body)) > o.maxBytes {
		body = body[:o.maxBytes]
		res.Notes = append(res.Notes, fmt.Sprintf("the reply is longer than %d bytes; the rest is not read", o.maxBytes))
	}
	if strings.HasPrefix(res.ContentType, grpcWebText) {
		decoded, err := grpcwire.DecodeText(body[:len(body)-len(body)%4])
		if err != nil {
			res.Notes = append(res.Notes, "the reply is not gRPC-Web text: "+err.Error())
		}
		body = decoded
	}
	frames, err := grpcwire.Split(body)
	if err != nil {
		res.Notes = append(res.Notes, "the reply's last frame is cut short")
	}
	for _, f := range frames {
		if f.Trailer {
			res.Trailers = grpcwire.ParseTrailers(f.Data)
			continue
		}
		if len(res.Messages) == o.maxMessages {
			res.Notes = append(res.Notes, fmt.Sprintf("more than %d messages came back; the rest are not shown", o.maxMessages))
			break
		}
		res.Messages = append(res.Messages, readMessage(f, method))
	}
	if method != nil && !method.ServerStreaming() && len(res.Messages) > 1 {
		res.Notes = append(res.Notes, fmt.Sprintf("the method is unary, but %d messages came back", len(res.Messages)))
	}
	if code, message, ok := grpcwire.Status(res.Trailers, resp.Header); ok {
		res.GRPCStatus, res.StatusName, res.GRPCMessage = &code, grpcwire.CodeName(code), message
	}
}

// readMessage reads one message by the schema, or without one.
func readMessage(f grpcwire.Frame, method *grpcschema.Method) WebMessage {
	m := WebMessage{Bytes: len(f.Data), Compressed: f.Compressed, Base64: base64.StdEncoding.EncodeToString(f.Data)}
	switch {
	case f.Compressed:
		m.Undecoded = "compressed"
	case method != nil:
		js, err := method.Decode(f.Data)
		if err == nil {
			m.JSON = js
			return m
		}
		m.Undecoded = err.Error()
		fallthrough
	default:
		if fields, err := grpcwire.Decode(f.Data); err == nil {
			m.Fields = fields
		} else if m.Undecoded == "" {
			m.Undecoded = err.Error()
		}
	}
	return m
}

// shownHeaders are the reply headers a gateway review looks at: CORS, gRPC
// and the server's name.
func shownHeaders(h http.Header) http.Header {
	out := http.Header{}
	for k, vs := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "access-control-") || strings.HasPrefix(lk, "grpc-") || lk == "server" || lk == "vary" {
			out[k] = vs
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
