package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/toolapi"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/zap"
)

// The inbound transport is streamable HTTP (MCP 2025-03-26+). These tests drive
// the real wire with a real client, because the thing that broke when the
// legacy SSE handler was replaced would not be a compile error — it would be a
// session that silently carries no Connection, and therefore no engagement
// binding, no scope gate and no tool ACL.

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	s := NewServer(zap.NewNop())
	s.RegisterTool(
		toolapi.Tool{Name: "echo", Description: "echoes", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
			// Report whether the handler can see the caller's Connection. That
			// is the property the whole migration had to preserve.
			text := "no-connection"
			if c := ConnectionFromContext(ctx); c != nil {
				text = "connection:" + c.ID
			}
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: text}}}, nil
		})

	httpSrv := httptest.NewServer(http.HandlerFunc(s.HandleHTTP))
	t.Cleanup(httpSrv.Close)
	return s, httpSrv
}

func connectClient(t *testing.T, url string) *sdk.ClientSession {
	t.Helper()
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	session, err := client.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: url}, nil)
	if err != nil {
		t.Fatalf("connect over streamable HTTP: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// TestStreamableSessionCarriesConnection is the load-bearing assertion: a tool
// call made on the second request of a session still resolves to the Connection
// minted on the first.
//
// On the legacy SSE wire this was free — every call ran under the hanging GET's
// context. Streamable HTTP makes each request independent, so it only works
// because the session id is indexed back to the Connection.
func TestStreamableSessionCarriesConnection(t *testing.T) {
	s, httpSrv := newTestServer(t)
	session := connectClient(t, httpSrv.URL)

	ctx := context.Background()
	res, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "echo"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	got := ""
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			got += tc.Text
		}
	}
	if !strings.HasPrefix(got, "connection:") {
		t.Fatalf("the tool handler saw %q — the session carries no Connection, so it has no engagement "+
			"binding, no scope gate and no tool ACL", got)
	}

	conns := s.ListConnections()
	if len(conns) != 1 {
		t.Fatalf("live connections = %d, want 1", len(conns))
	}
	if conns[0].SessionID == "" {
		t.Error("the connection was never indexed under its session id")
	}
	if conns[0].Transport != transportStreamableHTTP {
		t.Errorf("transport = %q, want %q", conns[0].Transport, transportStreamableHTTP)
	}
	if conns[0].ClientName != "test-client" {
		t.Errorf("client info from the initialize handshake was lost: %+v", conns[0])
	}
}

// Connect and disconnect must both fire exactly once. The disconnect side is
// the one that regressed most plausibly: SSE fired it when the hanging GET
// returned, and streamable has no equivalent moment.
func TestStreamableConnectDisconnectObservers(t *testing.T) {
	s, httpSrv := newTestServer(t)

	var mu sync.Mutex
	var connected, disconnected int
	s.SetConnObserver(
		func(*Connection) { mu.Lock(); connected++; mu.Unlock() },
		func(*Connection) { mu.Lock(); disconnected++; mu.Unlock() },
	)

	session := connectClient(t, httpSrv.URL)
	if _, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "echo"}); err != nil {
		t.Fatalf("CallTool: %v", err)
	}

	mu.Lock()
	c, d := connected, disconnected
	mu.Unlock()
	if c != 1 || d != 0 {
		t.Fatalf("after connect: connected=%d disconnected=%d, want 1 and 0", c, d)
	}

	// Closing the client session issues the DELETE that terminates it.
	if err := session.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		d = disconnected
		mu.Unlock()
		if d == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d != 1 {
		t.Errorf("disconnected = %d after DELETE, want 1 — a session that ends without firing the "+
			"observer leaves a live scope boundary nobody is watching", d)
	}
	if got := len(s.ListConnections()); got != 0 {
		t.Errorf("live connections = %d after the session ended, want 0", got)
	}
}

// TestStreamableRejectsCrossOriginBrowserPost is the protection this migration
// was done to gain (GO-2026-4773). A browser on another origin must not be able
// to drive the tool surface — which now includes run_exploit.
func TestStreamableRejectsCrossOriginBrowserPost(t *testing.T) {
	_, httpSrv := newTestServer(t)

	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	req, err := http.NewRequest(http.MethodPost, httpSrv.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	// What a browser on an attacker's page sends.
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	resp, err := httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin POST got %d, want 403 — the legacy SSE wire had no such check, and "+
			"gaining it is why this transport was migrated", resp.StatusCode)
	}
}

// The other half of that claim: non-browser clients send neither Origin nor
// Sec-Fetch-Site, and must be unaffected. If this fails, every CLI MCP client
// in the lab just broke.
func TestStreamableAllowsNonBrowserPost(t *testing.T) {
	_, httpSrv := newTestServer(t)

	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize",` +
		`"params":{"protocolVersion":"2025-06-18","capabilities":{},` +
		`"clientInfo":{"name":"curl","version":"8"}}}`)
	req, err := http.NewRequest(http.MethodPost, httpSrv.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("a client sending neither Origin nor Sec-Fetch-Site was rejected — every CLI MCP client " +
			"speaks like this")
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("initialize got %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get(sessionIDHeader) == "" {
		t.Error("no session id was returned; the client cannot continue the session")
	}
}

// An unrecognised session id must not be handed a fresh identity. Minting one
// would let any caller invent a session and receive an unbound Connection —
// an authorization decision the transport layer has no business making.
func TestStreamableUnknownSessionGetsNoConnection(t *testing.T) {
	s, httpSrv := newTestServer(t)

	req, err := http.NewRequest(http.MethodPost, httpSrv.URL,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(sessionIDHeader, "not-a-real-session")

	resp, err := httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Errorf("an invented session id was accepted (%d)", resp.StatusCode)
	}
	if got := len(s.ListConnections()); got != 0 {
		t.Errorf("live connections = %d, want 0 — an unknown session must not mint an identity", got)
	}
}

// A malformed request that never becomes a session must not leak a Connection
// into the registry, or the connections view fills with identities that never
// existed.
func TestStreamableFailedHandshakeLeaksNoConnection(t *testing.T) {
	s, httpSrv := newTestServer(t)

	req, err := http.NewRequest(http.MethodPost, httpSrv.URL, strings.NewReader(`{"not":"jsonrpc"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if got := len(s.ListConnections()); got != 0 {
		t.Errorf("live connections = %d after a failed handshake, want 0", got)
	}
}

// TestCallResultCarriesExecutionID checks that a tool result names its
// execution in _meta, so the stored output can be queried later.
func TestCallResultCarriesExecutionID(t *testing.T) {
	_, httpSrv := newTestServer(t)
	session := connectClient(t, httpSrv.URL)

	res, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "echo"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	id, _ := res.Meta["execution_id"].(string)
	if len(id) != 36 {
		t.Fatalf("_meta = %v, want an execution_id", res.Meta)
	}
}
