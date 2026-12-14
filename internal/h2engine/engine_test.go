package h2engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCallH2CRequestTrailersAndConcurrentStreams(t *testing.T) {
	var active, maxActive atomic.Int32
	server := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := maxActive.Load()
			if n <= old || maxActive.CompareAndSwap(old, n) {
				break
			}
		}
		defer time.Sleep(20 * time.Millisecond)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/item?q=1" || r.Header.Get("X-Request") != "yes" ||
			r.Trailer.Get("X-Request-Trailer") != "sent" || string(body) != "hello" {
			t.Logf("received method=%q uri=%q headers=%#v trailers=%#v body=%q", r.Method, r.URL.RequestURI(), r.Header, r.Trailer, body)
			http.Error(w, "request did not arrive intact", http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Reply", "ok")
		w.Header().Add("Trailer", "X-Reply-Trailer")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(strings.ToUpper(string(body))))
		w.Header().Set("X-Reply-Trailer", "done")
	}))
	defer server.Close()

	result, err := Call(context.Background(), Request{
		Target: server.target, Method: "POST", Path: "/item?q=1",
		Headers:  []Header{{Name: "X-Request", Value: "yes"}},
		Trailers: []Header{{Name: "X-Request-Trailer", Value: "sent"}},
		Body:     []byte("hello"), Streams: 2, Timeout: 5 * time.Second, Plaintext: true,
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if result.Error != "" || result.Protocol != "h2c" || len(result.Streams) != 2 {
		t.Fatalf("result = %+v", result)
	}
	if maxActive.Load() < 2 {
		t.Errorf("peak concurrent handlers = %d, want at least 2", maxActive.Load())
	}
	for _, got := range result.Streams {
		body, err := base64.StdEncoding.DecodeString(got.BodyBase64)
		if err != nil {
			t.Fatalf("decode response body: %v", err)
		}
		if got.Status != http.StatusCreated || got.Headers["x-reply"][0] != "ok" || string(body) != "HELLO" ||
			got.Trailers["x-reply-trailer"][0] != "done" || got.Error != "" {
			t.Errorf("stream result = %+v, body %q", got, body)
		}
	}
}

func TestCallH2CRequestAndResponseFlowControl(t *testing.T) {
	server := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()

	want := bytesOf(180 << 10)
	result, err := Call(context.Background(), Request{
		Target: server.target, Method: "POST", Path: "/flow", Body: want,
		Streams: 1, Timeout: 5 * time.Second, Plaintext: true,
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if result.Error != "" || len(result.Streams) != 1 {
		t.Fatalf("result = %+v", result)
	}
	got, err := base64.StdEncoding.DecodeString(result.Streams[0].BodyBase64)
	if err != nil || !bytesEqual(got, want) {
		t.Fatalf("response body length = %d, decode error %v; want %d", len(got), err, len(want))
	}
}

func TestCallTLSNegotiatesHTTP2(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "tls-h2")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	result, err := Call(context.Background(), Request{
		Target: strings.TrimPrefix(server.URL, "https://"), Method: "HEAD", Path: "/",
		Streams: 1, Timeout: 5 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the test uses httptest's self-signed certificate
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if result.Error != "" || result.Protocol != "h2" || len(result.Streams) != 1 || result.Streams[0].Status != http.StatusOK {
		t.Fatalf("result = %+v", result)
	}
}

func TestCallRequiresVerifiedTLSAndH2ALPN(t *testing.T) {
	t.Run("default certificate verification", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()
		result, err := Call(context.Background(), Request{
			Target: strings.TrimPrefix(server.URL, "https://"), Method: "GET", Path: "/", Timeout: 5 * time.Second,
		})
		if err != nil || !strings.Contains(result.Error, "TLS handshake") {
			t.Fatalf("untrusted target result = %+v, %v", result, err)
		}
	})

	t.Run("no HTTP/1 fallback", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()
		server.TLS.NextProtos = nil
		result, err := Call(context.Background(), Request{
			Target: strings.TrimPrefix(server.URL, "https://"), Method: "GET", Path: "/", Timeout: 5 * time.Second,
			TLSConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the test server uses a generated certificate
		})
		if err != nil || !strings.Contains(result.Error, "negotiated ALPN") {
			t.Fatalf("HTTP/1-only target result = %+v, %v", result, err)
		}
	})
}

func TestCallCapsAggregateResponseBody(t *testing.T) {
	server := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytesOf(MaxAggregateBodySize + 1))
	}))
	defer server.Close()

	result, err := Call(context.Background(), Request{
		Target: server.target, Method: "GET", Path: "/large", Streams: 1,
		Timeout: 10 * time.Second, Plaintext: true,
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !result.Truncated || !strings.Contains(result.Error, "aggregate response body exceeded") || len(result.Streams) != 1 ||
		!result.Streams[0].BodyTruncated {
		t.Fatalf("result = %+v", result)
	}
	got, err := base64.StdEncoding.DecodeString(result.Streams[0].BodyBase64)
	if err != nil || len(got) != MaxAggregateBodySize {
		t.Fatalf("bounded body length = %d, err %v; want %d", len(got), err, MaxAggregateBodySize)
	}
}

func TestValidateRejectsBeforeProxyDial(t *testing.T) {
	var proxyCalls atomic.Int32
	proxy := func(*http.Request) (*url.URL, error) {
		proxyCalls.Add(1)
		return nil, nil
	}
	_, err := Call(context.Background(), Request{Target: "example.test:443", Method: "GET", Path: "https://other.test/", Proxy: proxy})
	if err == nil || proxyCalls.Load() != 0 {
		t.Fatalf("Call error = %v, proxy calls = %d; invalid input must fail before dialing", err, proxyCalls.Load())
	}
}

func TestValidateBoundsAndReservedHeaders(t *testing.T) {
	base := Request{Target: "api.example.test:443", Method: "GET", Path: "/"}
	for name, req := range map[string]Request{
		"bad target":       {Target: "https://api.example.test/", Method: "GET", Path: "/"},
		"bad method":       {Target: base.Target, Method: "GET\nPOST", Path: "/"},
		"absolute path":    {Target: base.Target, Method: "GET", Path: "https://other.example/"},
		"authority path":   {Target: base.Target, Method: "GET", Path: "//other.example/"},
		"fragment":         {Target: base.Target, Method: "GET", Path: "/#frag"},
		"invalid URI path": {Target: base.Target, Method: "GET", Path: "/%zz"},
		"host header":      {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: "Host", Value: "other.example"}}},
		"content length":   {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: "content-length", Value: "0"}}},
		"pseudo header":    {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: ":authority", Value: "other.example"}}},
		"hop by hop":       {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: "connection", Value: "close"}}},
		"bad value":        {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: "x-test", Value: "bad\r\nvalue"}}},
		"too many streams": {Target: base.Target, Method: "GET", Path: "/", Streams: MaxStreams + 1},
		"too much body":    {Target: base.Target, Method: "POST", Path: "/", Body: bytesOf(MaxRequestBodyBytes + 1)},
		"too many fields":  {Target: base.Target, Method: "GET", Path: "/", Headers: manyHeaders(MaxHeaderFields)},
		"too many bytes":   {Target: base.Target, Method: "GET", Path: "/", Headers: []Header{{Name: "x-large", Value: strings.Repeat("a", MaxHeaderListBytes)}}},
		"timeout":          {Target: base.Target, Method: "GET", Path: "/", Timeout: MaxTimeout + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(req); err == nil {
				t.Fatal("Validate returned nil")
			}
		})
	}
	if err := Validate(base); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
}

type h2cTestServer struct {
	*httptest.Server
	target string
}

func newH2CServer(t *testing.T, handler http.Handler) h2cTestServer {
	t.Helper()
	// Unencrypted HTTP/2 with prior knowledge, served by the standard library.
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	target := strings.TrimPrefix(server.URL, "http://")
	return h2cTestServer{Server: server, target: target}
}

func bytesOf(size int) []byte {
	return bytes.Repeat([]byte("x"), size)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func manyHeaders(n int) []Header {
	result := make([]Header, n)
	for i := range result {
		result[i] = Header{Name: fmt.Sprintf("x-%d", i), Value: "v"}
	}
	return result
}
