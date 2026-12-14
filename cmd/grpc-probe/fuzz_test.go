package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"tester-harness/internal/grpcwire"
)

func runFuzz(t *testing.T, args ...string) (FuzzResult, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := fuzz(context.Background(), args, nil, &out, &errOut)
	var result FuzzResult
	if code != 2 {
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("output %q: %v", out.String(), err)
		}
	}
	return result, code
}

func TestFuzzNativeH2C(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		code := "0"
		if bytes.Equal(body, []byte{0, 0, 0}) {
			code = "14"
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set("Grpc-Status", code)
		w.Header().Set("Grpc-Message", "from test server")
	})
	srv := newH2CServer(handler)
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runFuzz(t, "-plaintext", "-iterations=500", "-delay-ms=0", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.Transport != "grpc-h2c" {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if res.Baseline.GRPCStatus == nil || *res.Baseline.GRPCStatus != 0 || res.CasesRun != 8 || requests.Load() != 9 {
		t.Errorf("baseline=%+v cases=%d requests=%d", res.Baseline, res.CasesRun, requests.Load())
	}
	if !hasFuzzAnomaly(res.Anomalies, "grpc-error-status") || !hasFuzzAnomaly(res.Anomalies, "schema-violating-accept") {
		t.Errorf("anomalies = %+v", res.Anomalies)
	}
	for _, a := range res.Anomalies {
		if a.BytesBase64 == "" || a.Case == "" || a.Count < 1 {
			t.Errorf("anomaly lacks replay data: %+v", a)
		}
	}
}

func TestFuzzNativeTLSh2(t *testing.T) {
	t.Parallel()
	var requests, h2Requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.ProtoMajor == 2 {
			h2Requests.Add(1)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set("Grpc-Status", "0")
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")

	res, code := runFuzz(t, "-insecure", "-iterations=500", "-delay-ms=0", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.Transport != "grpc-h2" || res.Baseline.GRPCStatus == nil || *res.Baseline.GRPCStatus != 0 {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if requests.Load() != int32(res.CasesRun+1) || h2Requests.Load() != requests.Load() {
		t.Errorf("requests=%d h2=%d cases=%d", requests.Load(), h2Requests.Load(), res.CasesRun)
	}
}

func TestFuzzGRPCWebText(t *testing.T) {
	t.Parallel()
	requests := make(chan http.Header, 32)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") == grpcWebText {
			body, _ = grpcwire.DecodeText(body)
		}
		requests <- r.Header.Clone()
		_ = body
		out := grpcwire.Append(nil, grpcwire.Frame{Trailer: true, Data: []byte("grpc-status: 0\r\n")})
		if r.Header.Get("Content-Type") == grpcWebText {
			out = grpcwire.EncodeText(out)
		}
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runFuzz(t, "-plaintext", "-web", "-text", "-iterations=3", "-delay-ms=0", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.Transport != "grpc-web-text" || res.Baseline.GRPCStatus == nil || *res.Baseline.GRPCStatus != 0 {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if res.CasesRun != 3 {
		t.Errorf("cases run = %d, want 3", res.CasesRun)
	}
	for i := 0; i < 4; i++ {
		h := <-requests
		if h.Get("Content-Type") != grpcWebText || h.Get("X-Grpc-Web") != "1" {
			t.Errorf("request headers = %v", h)
		}
	}
}

func TestFuzzGRPCWebBinary(t *testing.T) {
	t.Parallel()
	requests := make(chan http.Header, 16)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests <- r.Header.Clone()
		out := grpcwire.Append(nil, grpcwire.Frame{Trailer: true, Data: []byte("grpc-status: 0\r\n")})
		w.Header().Set("Content-Type", grpcWebProto)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runFuzz(t, "-plaintext", "-web", "-iterations=2", "-delay-ms=0", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.Transport != "grpc-web" || res.Baseline.GRPCStatus == nil || *res.Baseline.GRPCStatus != 0 {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if res.CasesRun != 2 {
		t.Errorf("cases run = %d, want 2", res.CasesRun)
	}
	for i := 0; i < 3; i++ {
		h := <-requests
		if h.Get("Content-Type") != grpcWebProto || h.Get("X-Grpc-Web") != "1" {
			t.Errorf("request headers = %v", h)
		}
	}
}

func TestParseFuzzRejectsUnboundedOrInvalidInput(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"no operands":         {"-plaintext"},
		"not a method":        {"-plaintext", "127.0.0.1:80", "Method"},
		"no host port":        {"-plaintext", "127.0.0.1", "a.B/C"},
		"bad port":            {"-plaintext", "127.0.0.1:70000", "a.B/C"},
		"too many iterations": {"-iterations=501", "127.0.0.1:80", "a.B/C"},
		"negative delay":      {"-delay-ms=-1", "127.0.0.1:80", "a.B/C"},
		"too long":            {"-max-time=301s", "127.0.0.1:80", "a.B/C"},
		"json without schema": {"-data={}", "127.0.0.1:80", "a.B/C"},
		"text without web":    {"-text", "127.0.0.1:80", "a.B/C"},
		"cert without key":    {"-cert=c.pem", "127.0.0.1:80", "a.B/C"},
		"bad header":          {"-header=nocolon", "127.0.0.1:80", "a.B/C"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code := runFuzz(t, args...)
			if code != 2 {
				t.Fatalf("exit %d, want usage error", code)
			}
		})
	}
}

func TestFuzzBaselineFailureIsJSONError(t *testing.T) {
	t.Parallel()
	res, code := runFuzz(t, "-plaintext", "-timeout=200ms", "-max-time=1s", "127.0.0.1:1", "test.v1.Svc/Get")
	if code != 1 || !strings.Contains(res.Error, "baseline:") {
		t.Fatalf("result = %+v, exit %d", res, code)
	}
}

func TestFuzzStopsAfterFiveConsecutiveTransportErrors(t *testing.T) {
	t.Parallel()
	// The server answers the baseline and the first fuzz case, then goes down.
	// A request count decides that, not a timer: the first request past the
	// limit closes the server, and it and every later request fail however
	// soon they arrive, even one that reaches the kept-alive connection before
	// the close lands. The close can't come any earlier: the h2 server reports
	// a stream's connection idle before flushing the stream's last frames, so a
	// Close already under way would cut the last served response short.
	const serve = 2
	var arrived, requests atomic.Int32
	var server atomic.Pointer[httptest.Server]
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := arrived.Add(1); n > serve {
			if n == serve+1 {
				// Close waits for running handlers, this one included.
				go server.Load().Close()
			}
			panic(http.ErrAbortHandler)
		}
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0, 0, 0, 0, 0})
		w.Header().Set("Grpc-Status", "0")
	})
	srv := newH2CServer(handler)
	server.Store(srv)
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runFuzz(t, "-plaintext", "-iterations=500", "-delay-ms=0", "-timeout=500ms", "-max-time=5s", target, "test.v1.Svc/Get")
	if code != 0 || res.Error != "" || res.CasesRun != 6 || res.TransportErrors != 5 || !res.StoppedEarly ||
		!strings.Contains(res.StopReason, "5 consecutive transport errors") {
		t.Fatalf("fuzz = %+v, exit %d", res, code)
	}
	if requests.Load() != serve {
		t.Errorf("server served %d requests, want %d", requests.Load(), serve)
	}
}

func TestFuzzAnomaliesAreClassifiedAndDeduplicated(t *testing.T) {
	t.Parallel()
	baselineCode := 0
	res := FuzzResult{}
	seen := make(map[string]int)
	baseline := FuzzObservation{GRPCStatus: &baselineCode, StatusName: "OK", LatencyMS: 10}
	code := 13
	obs := FuzzObservation{GRPCStatus: &code, StatusName: "INTERNAL", Message: strings.Repeat("x", 140), LatencyMS: 60}
	res.classify(seen, baseline, obs, fuzzCase{name: "first", body: []byte{1}})
	res.classify(seen, baseline, obs, fuzzCase{name: "second", body: []byte{2}})
	if len(res.Anomalies) != 2 {
		t.Fatalf("anomalies = %+v, want one status and one latency anomaly", res.Anomalies)
	}
	for _, a := range res.Anomalies {
		if a.Count != 2 || a.Case != "first" || len([]rune(a.Message)) != 120 || a.BytesBase64 == "" {
			t.Errorf("deduplicated anomaly = %+v", a)
		}
	}
}

func TestFuzzLatencyAnomalyNeedsAReplayableBody(t *testing.T) {
	t.Parallel()
	ok := 0
	baseline := FuzzObservation{GRPCStatus: &ok, StatusName: "OK", LatencyMS: 2}
	slow := FuzzObservation{GRPCStatus: &ok, StatusName: "OK", LatencyMS: 100}
	var res FuzzResult
	seen := make(map[string]int)
	// An empty-body case ("frame: no frame") has no replayable input, so a
	// latency blip on it is noise and must not be recorded as an anomaly.
	res.classify(seen, baseline, slow, fuzzCase{name: "frame: no frame", body: nil})
	if len(res.Anomalies) != 0 {
		t.Fatalf("empty-body latency anomaly recorded: %+v", res.Anomalies)
	}
	// The same blip on a real body is a legitimate, replayable anomaly.
	res.classify(seen, baseline, slow, fuzzCase{name: "with body", body: []byte{1}})
	if len(res.Anomalies) != 1 || res.Anomalies[0].Kind != "latency-over-5x-baseline" || res.Anomalies[0].BytesBase64 == "" {
		t.Fatalf("bodied latency anomaly = %+v", res.Anomalies)
	}
}

func TestResetErrorClassification(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"stream error: stream ID 3; PROTOCOL_ERROR", "read: connection reset by peer", "RST_STREAM",
	} {
		if !resetError(errors.New(raw)) {
			t.Errorf("resetError(%q) = false", raw)
		}
	}
	if resetError(errors.New("certificate verify failed")) {
		t.Error("a certificate error was called a reset")
	}
}

func hasFuzzAnomaly(anomalies []FuzzAnomaly, kind string) bool {
	for _, a := range anomalies {
		if a.Kind == kind {
			return true
		}
	}
	return false
}
