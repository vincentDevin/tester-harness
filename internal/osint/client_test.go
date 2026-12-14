package osint

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// rewriteTransport sends every request to the test server regardless of host.
type rewriteTransport struct{ target *url.URL }

func (r rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func fixtureClient(t *testing.T, h http.HandlerFunc) *http.Client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	return &http.Client{Transport: rewriteTransport{target: u}}
}

func TestShodanSearch(t *testing.T) {
	t.Parallel()
	var got *http.Request
	c := fixtureClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r
		_, _ = io.WriteString(w, `{"matches":[]}`)
	})

	code, body, err := ShodanSearch(context.Background(), c, "k1", "org:example", 1)
	if err != nil || code != 200 || string(body) != `{"matches":[]}` {
		t.Fatalf("got %d %q %v", code, body, err)
	}
	if got.URL.Path != "/shodan/host/search" || got.URL.Query().Get("key") != "k1" ||
		got.URL.Query().Get("query") != "org:example" || got.URL.Query().Has("page") {
		t.Errorf("request = %s", got.URL)
	}
	if got.Header.Get("User-Agent") == "" || got.Header.Get("Accept") != "application/json" {
		t.Errorf("headers = %v", got.Header)
	}
	if _, _, ok := got.BasicAuth(); ok {
		t.Error("shodan must not send basic auth")
	}

	if _, _, err := ShodanSearch(context.Background(), c, "k1", "q", 3); err != nil || got.URL.Query().Get("page") != "3" {
		t.Errorf("page param = %q err %v", got.URL.Query().Get("page"), err)
	}
}

func TestHTTPGetErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if _, _, err := httpGet(ctx, http.DefaultClient, "http://bad host/"); err == nil {
		t.Error("invalid URL must fail request construction")
	}
	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}
	if _, _, err := httpGet(ctx, failing, "https://example.com/"); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("transport error = %v", err)
	}
}

func TestHTTPGetCapsBody(t *testing.T) {
	t.Parallel()
	c := fixtureClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBytes+1024)))
	})
	_, body, err := httpGet(context.Background(), c, "https://example.com/")
	if err != nil || len(body) != maxResponseBytes {
		t.Errorf("body len %d err %v; want %d", len(body), err, maxResponseBytes)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
