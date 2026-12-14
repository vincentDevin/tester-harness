package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/h2engine"
)

func TestRunProbeSendsOnlyFixedHeadRoot(t *testing.T) {
	noProxy(t)
	type request struct{ method, path string }
	observedCh := make(chan request, 1)
	server := newProbeH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedCh <- request{method: r.Method, path: r.URL.RequestURI()}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	var out, stderr strings.Builder
	if code := runProbe([]string{"-plaintext", "-timeout", "2", server.target}, &out, &stderr); code != 0 {
		t.Fatalf("runProbe exit=%d stderr=%s", code, stderr.String())
	}
	var result h2engine.Result
	if err := json.Unmarshal([]byte(out.String()), &result); err != nil {
		t.Fatalf("decode output %q: %v", out.String(), err)
	}
	received := <-observedCh
	if received.method != http.MethodHead || received.path != "/" {
		t.Fatalf("request = %s %s; want HEAD /", received.method, received.path)
	}
	if result.Protocol != "h2c" || result.Error != "" || len(result.Streams) != 1 || result.Streams[0].Status != http.StatusNoContent {
		t.Fatalf("result = %+v", result)
	}
}

func TestRunRequestReadsBoundedWorkspaceBodyFile(t *testing.T) {
	noProxy(t)
	wantBody := []byte{0, 1, 2, 255, 'h', '2'}
	type request struct{ method, path, body string }
	observedCh := make(chan request, 1)
	server := newProbeH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyData, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		requestBody := string(bodyData)
		observed := request{method: r.Method, path: r.URL.RequestURI(), body: requestBody}
		observedCh <- observed
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "body.bin")
	if err := os.WriteFile(file, wantBody, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, stderr strings.Builder
	args := []string{"-plaintext", "-method", "PATCH", "-path", "/change?q=1", "-body-file", file, "-header", "X-Test: yes", server.target}
	if code := runRequest(args, &out, &stderr); code != 0 {
		t.Fatalf("runRequest exit=%d stderr=%s", code, stderr.String())
	}
	var result h2engine.Result
	if err := json.Unmarshal([]byte(out.String()), &result); err != nil {
		t.Fatalf("decode output %q: %v", out.String(), err)
	}
	received := <-observedCh
	if received.method != "PATCH" || received.path != "/change?q=1" || received.body != string(wantBody) {
		t.Fatalf("request = %s %s body=%v; want PATCH /change?q=1 body=%v", received.method, received.path, []byte(received.body), wantBody)
	}
	if result.Error != "" || len(result.Streams) != 1 || result.Streams[0].Status != http.StatusOK {
		t.Fatalf("result = %+v", result)
	}
}

func TestDecodeBodyRejectsOversizedArgAndConflictingSources(t *testing.T) {
	if _, err := decodeBody(strings.Repeat("A", 120<<10+1), ""); err == nil {
		t.Fatal("oversized body argument was accepted")
	}
	if _, err := decodeBody(base64.StdEncoding.EncodeToString([]byte("x")), "body.bin"); err == nil {
		t.Fatal("two body sources were accepted")
	}
}

type probeTestServer struct {
	*httptest.Server
	target string
}

func newProbeH2C(t *testing.T, handler http.Handler) probeTestServer {
	t.Helper()
	// Unencrypted HTTP/2 with prior knowledge, served by the standard library.
	server := httptest.NewUnstartedServer(handler)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	return probeTestServer{Server: server, target: strings.TrimPrefix(server.URL, "http://")}
}

func noProxy(t *testing.T) {
	t.Helper()
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(key, "")
	}
	for _, key := range []string{"NO_PROXY", "no_proxy"} {
		t.Setenv(key, "*")
	}
}
