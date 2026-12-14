package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/grpcwire"
)

// seen is what a gRPC-Web test server received.
type seen struct {
	header  http.Header
	message []byte
}

// webServer answers gRPC-Web as a gateway would. Get replies with one
// message, Watch and Get2 with two, Denied with a trailers-only PERMISSION_DENIED,
// Zipped with a compressed message, Odd with a varint where Resp has a
// string, Junk with bytes no message reads as; each ends with a trailer
// frame.
func webServer(t *testing.T, got chan<- seen) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		if ct == grpcWebText {
			body, _ = grpcwire.DecodeText(body)
		}
		frames, _ := grpcwire.Split(body)
		var msg []byte
		if len(frames) == 1 {
			msg = frames[0].Data
		}
		got <- seen{header: r.Header.Clone(), message: msg}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", ct)
		if strings.HasSuffix(r.URL.Path, "/Denied") {
			w.Header().Set("Grpc-Status", "7")
			w.Header().Set("Grpc-Message", "no%20access")
			return
		}
		hello := []byte{0x0a, 5, 'h', 'e', 'l', 'l', 'o'}
		var out []byte
		switch {
		case strings.HasSuffix(r.URL.Path, "/Watch"), strings.HasSuffix(r.URL.Path, "/Get2"):
			out = grpcwire.Append(grpcwire.Append(out, grpcwire.Frame{Data: hello}), grpcwire.Frame{Data: hello})
		case strings.HasSuffix(r.URL.Path, "/Zipped"):
			out = grpcwire.Append(out, grpcwire.Frame{Compressed: true, Data: []byte("zz")})
		case strings.HasSuffix(r.URL.Path, "/Odd"):
			out = grpcwire.Append(out, grpcwire.Frame{Data: []byte{0x08, 0x01}})
		case strings.HasSuffix(r.URL.Path, "/Junk"):
			out = grpcwire.Append(out, grpcwire.Frame{Data: []byte{0x0b}})
		default:
			out = grpcwire.Append(out, grpcwire.Frame{Data: hello})
		}
		out = grpcwire.Append(out, grpcwire.Frame{Trailer: true, Data: []byte("grpc-status: 0\r\ngrpc-message: \r\n")})
		if ct == grpcWebText {
			out = grpcwire.EncodeText(out)
		}
		_, _ = w.Write(out)
	})
}

// runWebCall runs web-call with args and decodes what it printed.
func runWebCall(t *testing.T, args ...string) (WebResult, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := webCall(context.Background(), args, nil, &out, &errOut)
	var res WebResult
	if code != 2 {
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("output %q: %v", out.String(), err)
		}
	}
	return res, code
}

func TestWebCallRaw(t *testing.T) {
	t.Parallel()
	got := make(chan seen, 1)
	srv := httptest.NewServer(webServer(t, got))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runWebCall(t, "-plaintext", "-data-base64=CgNib2I=", "-header", "authorization: Bearer x",
		"-header", "x-tenant: a", target, "test.v1.Svc/Get")
	req := <-got
	switch {
	case code != 0 || res.Error != "" || res.HTTPStatus != 200 || res.Method != "test.v1.Svc/Get":
		t.Fatalf("result = %+v, exit %d", res, code)
	case !bytes.Equal(req.message, []byte{0x0a, 3, 'b', 'o', 'b'}) || req.header.Get("X-Grpc-Web") != "1" ||
		req.header.Get("Authorization") != "Bearer x" || req.header.Get("Content-Type") != grpcWebProto:
		t.Errorf("the server got %x, %v", req.message, req.header)
	case len(res.Messages) != 1 || *res.Messages[0].Fields[0].Text != "hello" || res.Messages[0].Base64 != "CgVoZWxsbw==":
		t.Errorf("messages = %+v", res.Messages)
	case res.GRPCStatus == nil || *res.GRPCStatus != 0 || res.StatusName != "OK" || res.Trailers.Get("Grpc-Status") != "0":
		t.Errorf("status = %+v", res)
	case res.Headers.Get("Access-Control-Allow-Origin") != "*" || res.Sent == nil || res.Sent.Bytes != 5:
		t.Errorf("headers %v, sent %+v", res.Headers, res.Sent)
	}
}

func TestWebCallTextStreamAndStatus(t *testing.T) {
	t.Parallel()
	got := make(chan seen, 8)
	srv := httptest.NewServer(webServer(t, got))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")

	res, code := runWebCall(t, "-plaintext", "-text", target, "test.v1.Svc/Watch")
	if req := <-got; code != 0 || req.header.Get("Content-Type") != grpcWebText || len(req.message) != 0 || len(res.Messages) != 2 {
		t.Errorf("a text stream = %+v, exit %d; the server got %v", res, code, req.header)
	}
	res, _ = runWebCall(t, "-plaintext", "-max-messages=1", target, "test.v1.Svc/Watch")
	<-got
	if len(res.Messages) != 1 || len(res.Notes) != 1 {
		t.Errorf("past max-messages = %+v", res)
	}
	res, _ = runWebCall(t, "-plaintext", target, "test.v1.Svc/Denied")
	<-got
	if res.GRPCStatus == nil || *res.GRPCStatus != 7 || res.StatusName != "PERMISSION_DENIED" || res.GRPCMessage != "no access" {
		t.Errorf("trailers only = %+v", res)
	}
	res, _ = runWebCall(t, "-plaintext", target, "test.v1.Svc/Zipped")
	<-got
	if len(res.Messages) != 1 || res.Messages[0].Undecoded != "compressed" {
		t.Errorf("a compressed reply = %+v", res.Messages)
	}
	res, _ = runWebCall(t, "-plaintext", target, "test.v1.Svc/Junk")
	<-got
	if len(res.Messages) != 1 || res.Messages[0].Undecoded == "" || res.Messages[0].Fields != nil {
		t.Errorf("an unreadable reply = %+v", res.Messages)
	}
	res, _ = runWebCall(t, "-plaintext", "-max-bytes=8", target, "test.v1.Svc/Get")
	<-got
	if len(res.Notes) != 2 {
		t.Errorf("a reply past max-bytes = %+v", res)
	}
}

func TestWebCallFailures(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"no method":           {"198.51.100.10:443"},
		"no port":             {"198.51.100.10", "a.B/C"},
		"not a method":        {"198.51.100.10:443", "Method"},
		"both bodies":         {"-data={}", "-data-base64=AA==", "-protoset=x", "198.51.100.10:443", "a.B/C"},
		"json without schema": {"-data={}", "198.51.100.10:443", "a.B/C"},
		"tls flags on h2c":    {"-plaintext", "-insecure", "198.51.100.10:443", "a.B/C"},
		"cert without key":    {"-cert=c.pem", "198.51.100.10:443", "a.B/C"},
		"no messages":         {"-max-messages=0", "198.51.100.10:443", "a.B/C"},
		"an unknown flag":     {"-nope", "198.51.100.10:443", "a.B/C"},
	} {
		if _, code := runWebCall(t, args...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"bad base64":      {"-plaintext", "-data-base64=!!", "127.0.0.1:1", "a.B/C"},
		"bad header":      {"-plaintext", "-header", "nocolon", "127.0.0.1:1", "a.B/C"},
		"nothing there":   {"-plaintext", "-timeout=2s", "127.0.0.1:1", "a.B/C"},
		"no protoset":     {"-plaintext", "-protoset=" + filepath.Join(dir, "absent"), "127.0.0.1:1", "a.B/C"},
		"no client cert":  {"-cert=" + filepath.Join(dir, "c"), "-key=" + filepath.Join(dir, "k"), "127.0.0.1:1", "a.B/C"},
		"no ca":           {"-cacert=" + filepath.Join(dir, "ca"), "127.0.0.1:1", "a.B/C"},
		"a ca of nothing": {"-cacert=" + writeFile(t, dir, "empty.pem", []byte("not pem")), "127.0.0.1:1", "a.B/C"},
	} {
		if res, code := runWebCall(t, args...); code != 1 || res.Error == "" {
			t.Errorf("%s: exit %d, %+v", name, code, res)
		}
	}
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A target that requires mutual TLS answers a call made with the client's
// certificate, verified against the CA given.
func TestWebCallMutualTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath, keyPath, clientCA := clientCertFiles(t, dir)

	got := make(chan seen, 2)
	srv := httptest.NewUnstartedServer(webServer(t, got))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA}
	srv.StartTLS()
	defer srv.Close()
	caPath := writeFile(t, dir, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	target := strings.TrimPrefix(srv.URL, "https://")

	res, code := runWebCall(t, "-cert="+certPath, "-key="+keyPath, "-cacert="+caPath, target, "test.v1.Svc/Get")
	<-got
	if code != 0 || res.HTTPStatus != 200 || res.GRPCStatus == nil {
		t.Errorf("mutual TLS = %+v, exit %d", res, code)
	}
	if res, code := runWebCall(t, "-cacert="+caPath, target, "test.v1.Svc/Get"); code != 1 || res.Error == "" {
		t.Errorf("without the client's certificate = %+v, exit %d", res, code)
	}
}
