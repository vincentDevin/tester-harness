package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newH2CServer starts a cleartext HTTP/2 (h2c) test server using the standard
// library's native unencrypted-HTTP/2 support.
func newH2CServer(handler http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(handler)
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = p
	srv.Start()
	return srv
}

func TestIsGRPC(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		obs  observation
		want bool
	}{
		{"not reached", observation{reached: false, contentType: "application/grpc"}, false},
		{"grpc content-type", observation{reached: true, contentType: "application/grpc"}, true},
		{"grpc+proto content-type", observation{reached: true, contentType: "application/grpc+proto"}, true},
		{"grpc-status only", observation{reached: true, contentType: "application/octet-stream", grpcStatus: "12"}, true},
		{"grpc-web is not grpc", observation{reached: true, contentType: "application/grpc-web+proto"}, false},
		{"plain http", observation{reached: true, contentType: "text/html", status: 404}, false},
		{"json api", observation{reached: true, contentType: "application/json", status: 200}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isGRPC(tc.obs); got != tc.want {
				t.Fatalf("isGRPC(%+v) = %v, want %v", tc.obs, got, tc.want)
			}
		})
	}
}

func TestIsGRPCWeb(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		obs  observation
		want bool
	}{
		{"not reached", observation{reached: false, contentType: "application/grpc-web"}, false},
		{"grpc-web", observation{reached: true, contentType: "application/grpc-web"}, true},
		{"grpc-web+proto", observation{reached: true, contentType: "application/grpc-web+proto"}, true},
		{"plain grpc is not grpc-web", observation{reached: true, contentType: "application/grpc"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isGRPCWeb(tc.obs); got != tc.want {
				t.Fatalf("isGRPCWeb(%+v) = %v, want %v", tc.obs, got, tc.want)
			}
		})
	}
}

// TestProbeH2CDetectsGRPC stands up a cleartext HTTP/2 (h2c) server that answers
// like a gRPC endpoint for an unknown method, and asserts the h2c probe detects
// it end to end — the reflection-independent path grpcurl cannot take.
func TestProbeH2CDetectsGRPC(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
		w.Header().Set("Grpc-Message", "unknown method")
		w.Header().Set("Server", "fake-grpc")
		w.WriteHeader(http.StatusOK)
	})
	srv := newH2CServer(handler)
	defer srv.Close()

	target := strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := probe(ctx, h2cClient(5*time.Second, nil), "http", target, "application/grpc", "test-agent")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !isGRPC(obs) {
		t.Fatalf("expected gRPC detected, got %+v", obs)
	}
	if obs.grpcStatus != "12" {
		t.Errorf("grpc-status = %q, want 12", obs.grpcStatus)
	}
	if obs.server != "fake-grpc" {
		t.Errorf("server = %q, want fake-grpc", obs.server)
	}
}

// TestProbeH2CPlainServerNotGRPC confirms an ordinary h2c server (no gRPC
// fingerprint) is not misreported as gRPC.
func TestProbeH2CPlainServerNotGRPC(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
	})
	srv := newH2CServer(handler)
	defer srv.Close()

	target := strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := probe(ctx, h2cClient(5*time.Second, nil), "http", target, "application/grpc", "test-agent")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if isGRPC(obs) {
		t.Fatalf("plain h2c server misreported as gRPC: %+v", obs)
	}
}

// TestRunH2CResult drives run() end to end over an h2c gRPC endpoint.
func TestRunH2CResult(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
		w.WriteHeader(http.StatusOK)
	})
	srv := newH2CServer(handler)
	defer srv.Close()

	target := strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res := run(ctx, options{target: target, plaintext: true, grpcWeb: false, timeout: 5 * time.Second})
	if !res.GRPC || !res.H2C {
		t.Fatalf("expected grpc+h2c, got %+v", res)
	}
	if res.Error != "" {
		t.Errorf("unexpected error: %s", res.Error)
	}
}
