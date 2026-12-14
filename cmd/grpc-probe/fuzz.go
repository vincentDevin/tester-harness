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
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tester-harness/internal/grpcschema"
	"tester-harness/internal/grpcwire"
)

const (
	fuzzMaxTime             = 5 * time.Minute
	fuzzMaxReplyBytes       = 4 << 20
	fuzzMaxConsecutiveError = 5
)

type fuzzOptions struct {
	target, method, protoset string
	data, dataBase64         string
	userAgent                string
	plaintext, insecure      bool
	web, text                bool
	cert, key, cacert        string
	headers                  headerFlags
	timeout, maxTime         time.Duration
	delayMS, iterations      int
	seed                     int64
}

// FuzzResult is one bounded grpc-fuzz run.
type FuzzResult struct {
	Target                string          `json:"target"`
	Method                string          `json:"method"`
	Transport             string          `json:"transport"`
	Iterations            int             `json:"iterations"`
	CasesAvailable        int             `json:"cases_available"`
	CasesRun              int             `json:"cases_run"`
	CaseGenerationLimited bool            `json:"case_generation_limited,omitempty"`
	Baseline              FuzzObservation `json:"baseline"`
	Anomalies             []FuzzAnomaly   `json:"anomalies,omitempty"`
	TransportErrors       int             `json:"transport_errors,omitempty"`
	LastTransportError    string          `json:"last_transport_error,omitempty"`
	StoppedEarly          bool            `json:"stopped_early,omitempty"`
	StopReason            string          `json:"stop_reason,omitempty"`
	ElapsedMS             float64         `json:"elapsed_ms"`
	Error                 string          `json:"error,omitempty"`
}

// FuzzObservation is the status and latency of one request.
type FuzzObservation struct {
	HTTPStatus int     `json:"http_status"`
	GRPCStatus *int    `json:"grpc_status,omitempty"`
	StatusName string  `json:"grpc_status_name,omitempty"`
	Message    string  `json:"grpc_message,omitempty"`
	LatencyMS  float64 `json:"latency_ms"`
}

// FuzzAnomaly is a deduplicated response that differed in a notable way.
type FuzzAnomaly struct {
	Kind        string  `json:"kind"`
	Status      string  `json:"status"`
	Message     string  `json:"message,omitempty"`
	Case        string  `json:"case"`
	BytesBase64 string  `json:"bytes_base64"`
	LatencyMS   float64 `json:"latency_ms,omitempty"`
	Count       int     `json:"count"`
}

type fuzzCase struct {
	name      string
	body      []byte
	malformed bool
}

// fuzz runs grpc-probe's bounded fuzz subcommand. Exit 1 means the baseline
// could not be obtained; usage errors return 2 and completed runs return 0.
func fuzz(ctx context.Context, args []string, proxy proxyFunc, stdout, stderr io.Writer) int {
	o, err := parseFuzz(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "grpc-probe fuzz:", err)
		return 2
	}

	runCtx, cancel := context.WithTimeout(ctx, o.maxTime)
	defer cancel()
	res := o.run(runCtx, proxy)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(stderr, "grpc-probe fuzz: encode result:", err)
		return 1
	}
	if res.Error != "" {
		return 1
	}
	return 0
}

func parseFuzz(args []string, stderr io.Writer) (*fuzzOptions, error) {
	o := &fuzzOptions{}
	fs := flag.NewFlagSet("fuzz", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&o.plaintext, "plaintext", false, "call over cleartext HTTP/2 instead of TLS")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS certificate verification")
	fs.BoolVar(&o.web, "web", false, "send gRPC-Web requests instead of native gRPC")
	fs.BoolVar(&o.text, "text", false, "send gRPC-Web text (base64); needs -web")
	fs.StringVar(&o.protoset, "protoset", "", "descriptor set `file` for schema-aware cases")
	fs.StringVar(&o.data, "data", "", "seed request as protobuf JSON; needs -protoset")
	fs.StringVar(&o.dataBase64, "data-base64", "", "seed request as base64 protobuf bytes")
	fs.StringVar(&o.cert, "cert", "", "client certificate `file` (PEM), with -key")
	fs.StringVar(&o.key, "key", "", "client key `file` (PEM)")
	fs.StringVar(&o.cacert, "cacert", "", "CA certificates `file` (PEM) to verify the target with")
	fs.StringVar(&o.userAgent, "user-agent", "", "User-Agent to send (default: a random browser identity)")
	fs.Var(&o.headers, "header", "request metadata, `key: value`; repeatable")
	fs.IntVar(&o.iterations, "iterations", 50, "maximum cases to send (1 to 500)")
	fs.IntVar(&o.delayMS, "delay-ms", 100, "milliseconds between cases (0 to 300000)")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "per-request timeout")
	fs.DurationVar(&o.maxTime, "max-time", fuzzMaxTime, "maximum run time (1s to 300s)")
	fs.Int64Var(&o.seed, "seed", 1, "seed for deterministic case ordering")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: grpc-probe fuzz [flags] host:port pkg.Service/Method")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 2 {
		return nil, fmt.Errorf("want host:port and pkg.Service/Method, got %q", fs.Args())
	}
	o.target = fs.Arg(0)
	host, port, err := net.SplitHostPort(o.target)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("target must be host:port (got %q)", o.target)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, fmt.Errorf("target port must be between 1 and 65535 (got %q)", port)
	}
	o.method = "/" + strings.TrimPrefix(fs.Arg(1), "/")
	if strings.TrimSpace(o.userAgent) == "" {
		o.userAgent = randomUserAgent()
	}
	switch {
	case strings.Count(o.method, "/") != 2 || strings.HasSuffix(o.method, "/"):
		return nil, fmt.Errorf("method must be pkg.Service/Method (got %q)", fs.Arg(1))
	case o.data != "" && o.dataBase64 != "":
		return nil, errors.New("give the seed as -data or as -data-base64, not both")
	case o.data != "" && o.protoset == "":
		return nil, errors.New("-data is JSON, which needs -protoset; otherwise give -data-base64")
	case o.text && !o.web:
		return nil, errors.New("-text needs -web")
	case o.plaintext && (o.insecure || o.cert != "" || o.cacert != ""):
		return nil, errors.New("-insecure, -cert and -cacert are for TLS, not -plaintext")
	case (o.cert == "") != (o.key == ""):
		return nil, errors.New("-cert and -key go together")
	case o.iterations < 1 || o.iterations > grpcwire.MaxCases:
		return nil, fmt.Errorf("-iterations must be between 1 and %d", grpcwire.MaxCases)
	case o.delayMS < 0 || o.delayMS > int(fuzzMaxTime/time.Millisecond):
		return nil, fmt.Errorf("-delay-ms must be between 0 and %d", int(fuzzMaxTime/time.Millisecond))
	case o.timeout <= 0 || o.timeout > fuzzMaxTime:
		return nil, fmt.Errorf("-timeout must be between 0 and %s", fuzzMaxTime)
	case o.maxTime <= 0 || o.maxTime > fuzzMaxTime:
		return nil, fmt.Errorf("-max-time must be between 0 and %s", fuzzMaxTime)
	case !validFuzzHeaders(o.headers):
		return nil, errors.New("each -header must be a valid key: value without a newline")
	}
	return o, nil
}

func validFuzzHeaders(headers []string) bool {
	for _, raw := range headers {
		key, value, ok := strings.Cut(raw, ":")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || strings.ContainsAny(value, "\r\n") {
			return false
		}
		for _, r := range key {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
				return false
			}
		}
	}
	return true
}

func (o *fuzzOptions) run(ctx context.Context, proxy proxyFunc) FuzzResult {
	started := time.Now()
	res := FuzzResult{Target: o.target, Method: strings.TrimPrefix(o.method, "/"), Iterations: o.iterations}
	switch {
	case o.web:
		res.Transport = "grpc-web"
		if o.text {
			res.Transport = "grpc-web-text"
		}
	case o.plaintext:
		res.Transport = "grpc-h2c"
	default:
		res.Transport = "grpc-h2"
	}
	finish := func() FuzzResult {
		res.ElapsedMS = float64(time.Since(started)) / float64(time.Millisecond)
		return res
	}

	seed, method, err := o.seedMessage()
	if err != nil {
		res.Error = err.Error()
		return finish()
	}
	cases, limited, err := o.cases(seed, method)
	if err != nil {
		res.Error = err.Error()
		return finish()
	}
	res.CaseGenerationLimited = limited
	res.CasesAvailable = len(cases)
	rng := rand.New(rand.NewSource(o.seed)) //nolint:gosec // G404: seeded on purpose, so a fuzz run is reproducible
	rng.Shuffle(len(cases), func(i, j int) { cases[i], cases[j] = cases[j], cases[i] })
	if len(cases) > o.iterations {
		cases = cases[:o.iterations]
	}

	cfg, err := clientTLS(o.insecure, o.cert, o.key, o.cacert)
	if err != nil {
		res.Error = err.Error()
		return finish()
	}
	client := o.client(cfg, proxy)
	defer client.CloseIdleConnections()

	baselineBody := o.httpBody(grpcwire.Append(nil, grpcwire.Frame{Data: seed}))
	baseline, err := o.request(ctx, client, baselineBody)
	if err != nil {
		res.Error = "baseline: " + err.Error()
		return finish()
	}
	res.Baseline = baseline

	seen := make(map[string]int)
	consecutiveErrors := 0
	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			res.StoppedEarly = true
			res.StopReason = "max_time reached"
			if !errors.Is(err, context.DeadlineExceeded) {
				res.StopReason = "run cancelled"
			}
			break
		}
		obs, callErr := o.request(ctx, client, c.body)
		res.CasesRun++
		if callErr != nil {
			res.TransportErrors++
			res.LastTransportError = callErr.Error()
			consecutiveErrors++
			if resetError(callErr) {
				res.addAnomaly(seen, FuzzAnomaly{Kind: "stream-or-connection-reset", Status: "transport_error",
					Message: messagePrefix(callErr.Error()), Case: c.name, BytesBase64: base64.StdEncoding.EncodeToString(c.body), Count: 1})
			}
			if consecutiveErrors >= fuzzMaxConsecutiveError {
				res.StoppedEarly = true
				res.StopReason = "5 consecutive transport errors; target may be unreachable or down"
				break
			}
		} else {
			consecutiveErrors = 0
			res.classify(seen, baseline, obs, c)
		}
		if !pause(ctx, time.Duration(o.delayMS)*time.Millisecond) {
			res.StoppedEarly = true
			res.StopReason = "max_time reached"
			if ctx.Err() != context.DeadlineExceeded {
				res.StopReason = "run cancelled"
			}
			break
		}
	}
	return finish()
}

func (o *fuzzOptions) seedMessage() ([]byte, *grpcschema.Method, error) {
	var method *grpcschema.Method
	if o.protoset != "" {
		set, err := grpcschema.Load(o.protoset)
		if err != nil {
			return nil, nil, err
		}
		if method, err = set.Method(o.method); err != nil {
			return nil, nil, err
		}
		if o.web && method.ClientStreaming() {
			return nil, nil, errors.New("gRPC-Web cannot stream a request: this method takes a client stream")
		}
	}
	switch {
	case o.dataBase64 != "":
		seed, err := base64.StdEncoding.DecodeString(o.dataBase64)
		if err != nil {
			return nil, nil, fmt.Errorf("-data-base64: %w", err)
		}
		if len(seed) > grpcwire.MaxSeedBytes {
			return nil, nil, fmt.Errorf("seed is %d bytes; maximum is %d", len(seed), grpcwire.MaxSeedBytes)
		}
		if method != nil {
			if _, err := method.Decode(seed); err != nil {
				return nil, nil, fmt.Errorf("the seed does not match the descriptor: %w", err)
			}
		}
		return seed, method, nil
	case method != nil:
		data := o.data
		if data == "" {
			data = "{}"
		}
		seed, err := method.Encode([]byte(data))
		return seed, method, err
	default:
		return nil, nil, nil
	}
}

func (o *fuzzOptions) cases(seed []byte, method *grpcschema.Method) ([]fuzzCase, bool, error) {
	var messages []grpcwire.Case
	limited := false
	var err error
	if method != nil {
		schemaSeed := []byte("{}")
		if o.data != "" {
			schemaSeed = []byte(o.data)
		} else if o.dataBase64 != "" {
			schemaSeed, err = method.Decode(seed)
			if err != nil {
				return nil, false, fmt.Errorf("the seed does not match the descriptor: %w", err)
			}
		}
		messages, limited, err = method.Cases(schemaSeed)
	} else {
		messages, err = grpcwire.WireCases(seed)
		limited = len(messages) == grpcwire.MaxCases
	}
	if err != nil {
		return nil, false, err
	}
	out := make([]fuzzCase, 0, len(messages)+len(grpcwire.FrameCases(seed)))
	for _, c := range messages {
		body := grpcwire.Append(nil, grpcwire.Frame{Data: c.Message})
		out = append(out, fuzzCase{name: c.Name, body: o.httpBody(body), malformed: c.Malformed})
	}
	for _, c := range grpcwire.FrameCases(seed) {
		out = append(out, fuzzCase{name: c.Name, body: o.httpBody(c.Body), malformed: c.Malformed})
	}
	return out, limited, nil
}

func (o *fuzzOptions) httpBody(body []byte) []byte {
	if o.web && o.text {
		return grpcwire.EncodeText(body)
	}
	return body
}

func (o *fuzzOptions) client(cfg *tls.Config, proxy proxyFunc) *http.Client {
	if o.web {
		return webClient(o.timeout, cfg, proxy)
	}
	if o.plaintext {
		return h2cClient(o.timeout, proxy)
	}
	return h2TLSClient(o.timeout, cfg, proxy)
}

func (o *fuzzOptions) request(parent context.Context, client *http.Client, body []byte) (FuzzObservation, error) {
	ctx, cancel := context.WithTimeout(parent, o.timeout)
	defer cancel()
	scheme := "https"
	if o.plaintext {
		scheme = "http"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+o.target+o.method, bytes.NewReader(body)) //nolint:gosec // G704: the probe calls the target it was given; the harness scope-gates that target before running it
	if err != nil {
		return FuzzObservation{}, err
	}
	for _, h := range o.headers {
		key, value, _ := strings.Cut(h, ":")
		req.Header.Add(strings.TrimSpace(key), strings.TrimSpace(value))
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", o.userAgent)
	}
	if o.web {
		contentType := grpcWebProto
		if o.text {
			contentType = grpcWebText
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", contentType)
		req.Header.Set("X-Grpc-Web", "1")
	} else {
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
	}
	start := time.Now()
	resp, err := client.Do(req) //nolint:gosec // G704: the probe calls the target it was given; the harness scope-gates that target before running it
	if err != nil {
		return FuzzObservation{}, err
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, fuzzMaxReplyBytes+1))
	if err != nil {
		return FuzzObservation{}, err
	}
	if len(bodyBytes) > fuzzMaxReplyBytes {
		return FuzzObservation{}, fmt.Errorf("response exceeds the %d-byte read limit", fuzzMaxReplyBytes)
	}
	obs := FuzzObservation{HTTPStatus: resp.StatusCode}
	trailers := resp.Trailer
	if o.web {
		if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), grpcWebText) {
			bodyBytes, err = grpcwire.DecodeText(bodyBytes)
			if err != nil {
				bodyBytes = nil
			}
		}
		if frames, splitErr := grpcwire.Split(bodyBytes); splitErr == nil {
			for _, frame := range frames {
				if frame.Trailer {
					trailers = grpcwire.ParseTrailers(frame.Data)
				}
			}
		}
	}
	if code, message, ok := grpcwire.Status(trailers, resp.Header); ok {
		obs.GRPCStatus = &code
		obs.StatusName = grpcwire.CodeName(code)
		obs.Message = messagePrefix(message)
	}
	obs.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
	return obs, nil
}

func (r *FuzzResult) classify(seen map[string]int, baseline, obs FuzzObservation, c fuzzCase) {
	status := statusLabel(obs)
	message := messagePrefix(obs.Message)
	if obs.GRPCStatus != nil {
		baseCodeDifferent := baseline.GRPCStatus == nil || *baseline.GRPCStatus != *obs.GRPCStatus
		if baseCodeDifferent && (*obs.GRPCStatus == 2 || *obs.GRPCStatus == 13 || *obs.GRPCStatus == 14 || *obs.GRPCStatus == 15) {
			r.addAnomaly(seen, FuzzAnomaly{Kind: "grpc-error-status", Status: status, Message: message,
				Case: c.name, BytesBase64: base64.StdEncoding.EncodeToString(c.body), LatencyMS: obs.LatencyMS, Count: 1})
		}
		if c.malformed && *obs.GRPCStatus == 0 {
			r.addAnomaly(seen, FuzzAnomaly{Kind: "schema-violating-accept", Status: status, Message: message,
				Case: c.name, BytesBase64: base64.StdEncoding.EncodeToString(c.body), LatencyMS: obs.LatencyMS, Count: 1})
		}
	}
	// A latency anomaly needs a replayable request: a slow response to an
	// empty-body case (e.g. "frame: no frame") has nothing to replay and is
	// indistinguishable from timing noise, so it is not worth reporting.
	if len(c.body) > 0 && baseline.LatencyMS > 0 && obs.LatencyMS > baseline.LatencyMS*5 {
		r.addAnomaly(seen, FuzzAnomaly{Kind: "latency-over-5x-baseline", Status: status, Message: message,
			Case: c.name, BytesBase64: base64.StdEncoding.EncodeToString(c.body), LatencyMS: obs.LatencyMS, Count: 1})
	}
}

func (r *FuzzResult) addAnomaly(seen map[string]int, anomaly FuzzAnomaly) {
	key := anomaly.Kind + "\x00" + anomaly.Status + "\x00" + messagePrefix(anomaly.Message)
	if i, ok := seen[key]; ok {
		r.Anomalies[i].Count++
		return
	}
	anomaly.Message = messagePrefix(anomaly.Message)
	seen[key] = len(r.Anomalies)
	r.Anomalies = append(r.Anomalies, anomaly)
}

func statusLabel(obs FuzzObservation) string {
	if obs.GRPCStatus != nil {
		if obs.StatusName != "" {
			return obs.StatusName
		}
		return fmt.Sprintf("grpc-status-%d", *obs.GRPCStatus)
	}
	if obs.HTTPStatus != 0 {
		return fmt.Sprintf("http-%d", obs.HTTPStatus)
	}
	return "no-status"
}

func messagePrefix(message string) string {
	message = strings.TrimSpace(strings.ToValidUTF8(message, "�"))
	const maxRunes = 120
	runes := []rune(message)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return message
}

func resetError(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "rst_stream") || strings.Contains(s, "stream reset") ||
		strings.Contains(s, "stream error") || strings.Contains(s, "connection reset") ||
		strings.Contains(s, "reset by peer")
}

func pause(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}
