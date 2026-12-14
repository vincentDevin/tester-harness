package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/egress"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
)

// osintToolsTransport answers every request in-process. The tools are
// registered over a client that uses the default transport (osintToolsServer),
// so swapping it keeps these tests off the network. Callers must not be
// parallel.
func osintToolsTransport(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = osintToolsRT(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h(rec, r)
		return rec.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = prev })
}

type osintToolsRT func(*http.Request) (*http.Response, error)

func (f osintToolsRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func osintToolsServer(t *testing.T) *mcp.Server {
	t.Helper()
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTToolsWith(srv, osint.NewSecrets(), nil, &http.Client{}, zap.NewNop())
	return srv
}

func osintToolsBigHits(n, size int) []any {
	blob := strings.Repeat("a", size)
	hits := make([]any, n)
	for i := range hits {
		hits[i] = map[string]any{"ip_str": fmt.Sprintf("198.51.100.%d", i%250), "data": blob}
	}
	return hits
}

func TestShodanSearchTool(t *testing.T) {
	ctx := context.Background()
	srv := osintToolsServer(t)

	if text, isErr := covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "  "}); !isErr || !strings.Contains(text, "Missing `query`") {
		t.Errorf("blank query = %v %q", isErr, text)
	}
	t.Setenv("SHODAN_API_KEY", "")
	if text, isErr := covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"}); !isErr || !strings.Contains(text, "Shodan API key not configured") {
		t.Errorf("no key = %v %q", isErr, text)
	}

	t.Setenv("SHODAN_API_KEY", "test-key")
	var gotQuery url.Values
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.Query()
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}

	osintToolsTransport(t, reply(http.StatusUnauthorized, `{"error":"Invalid API key"}`))
	if text, isErr := covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"}); !isErr || !strings.Contains(text, "Shodan returned HTTP 401") || !strings.Contains(text, "Invalid API key") {
		t.Errorf("HTTP error = %v %q", isErr, text)
	}
	osintToolsTransport(t, reply(http.StatusOK, `not json`))
	if text, isErr := covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"}); !isErr || !strings.Contains(text, "unparseable JSON") {
		t.Errorf("bad JSON = %v %q", isErr, text)
	}
	prev := http.DefaultTransport
	http.DefaultTransport = osintToolsRT(func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	if text, isErr := covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"}); !isErr || !strings.Contains(text, "Shodan request failed") {
		t.Errorf("transport error = %v %q", isErr, text)
	}
	http.DefaultTransport = prev

	body, _ := json.Marshal(map[string]any{"total": 3, "facets": map[string]any{"org": []any{"Example"}}, "matches": osintToolsBigHits(2, 10)})
	osintToolsTransport(t, reply(http.StatusOK, string(body)))
	out := covAOK(t, srv, ctx, "shodan_search", map[string]any{"query": "apache", "page": 500})
	if out["provider"] != "shodan" || out["page"] != float64(100) || out["total"] != float64(3) || out["returned"] != float64(2) || out["result_truncated"] != false || out["facets"] == nil {
		t.Errorf("shodan result = %v", out)
	}
	if gotQuery.Get("query") != "apache" || gotQuery.Get("page") != "100" {
		t.Errorf("request query = %v, want the clamped page", gotQuery)
	}

	// More hits than the cap, and more bytes than the output budget: trimmed and flagged.
	body, _ = json.Marshal(map[string]any{"total": 900, "matches": osintToolsBigHits(80, 4096)})
	osintToolsTransport(t, reply(http.StatusOK, string(body)))
	out = covAOK(t, srv, ctx, "shodan_search", map[string]any{"query": "apache"})
	returned := int(out["returned"].(float64))
	if out["result_truncated"] != true || returned < 1 || returned >= osintResultCap || len(out["results"].([]any)) != returned {
		t.Errorf("trimmed result: returned %d, truncated %v", returned, out["result_truncated"])
	}
}

// censys_search answers with the decommission notice, with or without
// credentials, and never makes a request.
func TestCensysSearchIsDisabled(t *testing.T) {
	ctx := context.Background()
	srv := osintToolsServer(t)
	osintToolsTransport(t, func(http.ResponseWriter, *http.Request) {
		t.Error("censys_search made an outbound request")
	})
	t.Setenv("CENSYS_API_ID", "id")
	t.Setenv("CENSYS_API_SECRET", "secret")
	for _, args := range []map[string]any{{}, {"query": "services.port: 443", "per_page": 10}} {
		text, isErr := covACall(t, srv, ctx, "censys_search", args)
		if !isErr || !strings.Contains(text, "decommissioned on 2026-09-30") {
			t.Errorf("censys_search(%v) = %v %q, want the decommission notice", args, isErr, text)
		}
	}
}

func TestOSINTResultTextAndSnippets(t *testing.T) {
	t.Parallel()
	res := osintResultText(map[string]any{"provider": "x"}, nil, osintMaxOutputBytes)
	var out map[string]any
	if res.IsError || json.Unmarshal([]byte(res.Content[0].Text), &out) != nil || out["returned"] != float64(0) {
		t.Errorf("empty results = %+v", res)
	}
	// One oversized entry is still returned rather than dropped.
	res = osintResultText(map[string]any{}, []any{strings.Repeat("z", 500)}, 10)
	if res.IsError || !strings.Contains(res.Content[0].Text, `"returned": 1`) {
		t.Errorf("single oversized entry = %+v", res)
	}
	res = osintResultText(map[string]any{"bad": make(chan int)}, nil, osintMaxOutputBytes)
	if !res.IsError || !strings.Contains(res.Content[0].Text, "marshal osint result") {
		t.Errorf("unmarshalable summary = %+v", res)
	}

	if got := bodySnippet([]byte("  short  ")); got != "short" {
		t.Errorf("bodySnippet(short) = %q", got)
	}
	if got := bodySnippet([]byte(strings.Repeat("a", 500))); len(got) != 400+len("…") || !strings.HasSuffix(got, "…") {
		t.Errorf("bodySnippet(long) len = %d", len(got))
	}
	observeOSINTHealth(context.Background(), nil, osint.ProviderShodan, 200, nil) // nil store is a no-op
}

// The production registration builds its client through the egress
// governor (the Feed policy is tested in internal/egress).
func TestRegisterOSINTToolsThroughEgress(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTTools(srv, osint.NewSecrets(), nil, egress.New(egress.Config{}), zap.NewNop())
	var names []string
	for _, tool := range srv.GetAllTools() {
		names = append(names, tool.Name)
	}
	if !slices.Contains(names, "shodan_search") || !slices.Contains(names, "censys_search") {
		t.Errorf("registered tools = %v", names)
	}
}
