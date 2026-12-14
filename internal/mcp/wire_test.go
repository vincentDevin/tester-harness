package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type rpcReply struct {
	status int
	header http.Header
	msg    map[string]any
}

func (r rpcReply) errCode() float64 {
	e, _ := r.msg["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func (r rpcReply) result() map[string]any {
	m, _ := r.msg["result"].(map[string]any)
	return m
}

// parseRPC decodes a JSON or single-event SSE body into one message.
func parseRPC(body string) map[string]any {
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "event:") || strings.Contains(body, "\ndata:") || strings.HasPrefix(body, "data:") {
		for _, line := range strings.Split(body, "\n") {
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				body = strings.TrimSpace(rest)
				break
			}
		}
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	return m
}

func rpc(t *testing.T, ts *httptest.Server, method, session, body string) rpcReply {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		req.Header.Set(sessionIDHeader, session)
		req.Header.Set("Mcp-Protocol-Version", "2025-03-26")
	}
	// Closing a parallel httptest server drains the default transport's idle connections.
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return rpcReply{status: resp.StatusCode, header: resp.Header, msg: parseRPC(string(raw))}
}

const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"wire-test","version":"9.9"}}}`

func openSession(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	r := rpc(t, ts, http.MethodPost, "", initBody)
	if r.status != http.StatusOK {
		t.Fatalf("initialize status = %d", r.status)
	}
	sid := r.header.Get(sessionIDHeader)
	if sid == "" {
		t.Fatal("initialize returned no session id")
	}
	if n := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); n.status != http.StatusAccepted {
		t.Fatalf("initialized notification status = %d", n.status)
	}
	return sid
}

func toolNames(r rpcReply) []string {
	var out []string
	tools, _ := r.result()["tools"].([]any)
	for _, x := range tools {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	return out
}

func TestWireSessionLifecycle(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)

	r := rpc(t, ts, http.MethodPost, "", initBody)
	if r.msg["id"] != float64(1) || r.result()["protocolVersion"] == nil {
		t.Fatalf("initialize reply = %v", r.msg)
	}
	sid := r.header.Get(sessionIDHeader)
	if sid == "" {
		t.Fatal("no session id header")
	}
	if rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`).status != http.StatusAccepted {
		t.Fatal("initialized notification not accepted")
	}

	conns := s.ListConnections()
	if len(conns) != 1 || conns[0].SessionID != sid || conns[0].Transport != transportStreamableHTTP {
		t.Fatalf("connections = %+v", conns)
	}

	l := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l.msg["id"] != float64(2) || strings.Join(toolNames(l), ",") != "echo" {
		t.Errorf("tools/list = %v", l.msg)
	}

	c := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	res := c.result()
	content, _ := res["content"].([]any)
	if c.msg["id"] != float64(3) || len(content) != 1 ||
		!strings.HasPrefix(content[0].(map[string]any)["text"].(string), "connection:") {
		t.Errorf("tools/call = %v", c.msg)
	}
	meta, _ := res["_meta"].(map[string]any)
	if meta["execution_id"] == "" || meta["execution_id"] == nil {
		t.Errorf("result _meta = %v; want execution_id", meta)
	}
	if got := s.ListConnections(); got[0].ToolCalls != 1 {
		t.Errorf("tool calls on connection = %d", got[0].ToolCalls)
	}

	// Ping is a valid method with an empty result.
	if p := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":4,"method":"ping"}`); p.msg["id"] != float64(4) || p.msg["error"] != nil {
		t.Errorf("ping = %v", p.msg)
	}

	d := rpc(t, ts, http.MethodDelete, sid, "")
	if d.status != http.StatusNoContent && d.status != http.StatusOK {
		t.Errorf("DELETE status = %d", d.status)
	}
	if got := len(s.ListConnections()); got != 0 {
		t.Errorf("connections after DELETE = %d", got)
	}
	if after := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`); after.status != http.StatusNotFound {
		t.Errorf("request on a deleted session = %d, want 404", after.status)
	}
}

func TestWireProtocolErrors(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	sid := openSession(t, ts)

	t.Run("unknown method", func(t *testing.T) {
		r := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":7,"method":"does/not/exist"}`)
		if r.status != http.StatusBadRequest && r.errCode() != -32601 {
			t.Errorf("reply = %d %v", r.status, r.msg)
		}
	})
	t.Run("unknown tool", func(t *testing.T) {
		r := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
		if r.msg["error"] == nil && r.result()["isError"] != true {
			t.Errorf("unknown tool must fail: %v", r.msg)
		}
	})
	t.Run("malformed json", func(t *testing.T) {
		r := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":9,"method":`)
		if r.status < 400 {
			t.Errorf("status = %d, want a client error", r.status)
		}
	})
	t.Run("not json-rpc", func(t *testing.T) {
		r := rpc(t, ts, http.MethodPost, sid, `{"not":"jsonrpc"}`)
		if r.status < 400 && r.msg["error"] == nil {
			t.Errorf("reply = %d %v", r.status, r.msg)
		}
	})
	t.Run("tools/call before initialize", func(t *testing.T) {
		r := rpc(t, ts, http.MethodPost, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
		if r.status < 400 && r.msg["error"] == nil {
			t.Errorf("reply = %d %v", r.status, r.msg)
		}
	})
	if got := len(s.ListConnections()); got != 1 {
		t.Errorf("connections = %d; failed requests must not leave extra connections", got)
	}
}

func TestWireDefaultToolACL(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	for _, name := range []string{"echo", "secret"} {
		s.RegisterTool(toolapi.Tool{Name: name}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ran"}}}, nil
		})
	}
	var mu sync.Mutex
	var rejected []string
	s.SetToolACLObserver(func(_ context.Context, tool, _ string) {
		mu.Lock()
		rejected = append(rejected, tool)
		mu.Unlock()
	})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.HandleHTTP(w, r.WithContext(WithDefaultToolACL(r.Context(), []string{"echo"})))
	}))
	t.Cleanup(ts.Close)
	sid := openSession(t, ts)

	if names := toolNames(rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)); strings.Join(names, ",") != "echo" {
		t.Errorf("filtered tools/list = %v", names)
	}
	if r := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"}}`); r.msg["error"] != nil {
		t.Errorf("permitted tool rejected: %v", r.msg)
	}
	r := rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"secret"}}`)
	if r.errCode() != -32601 || !strings.Contains(r.msg["error"].(map[string]any)["message"].(string), "not permitted") {
		t.Errorf("ACL rejection = %v", r.msg)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rejected) != 1 || rejected[0] != "secret" {
		t.Errorf("observer saw %v", rejected)
	}
}

func TestWireClearToolsEmptiesList(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	sid := openSession(t, ts)
	s.ClearTools()
	if got := toolNames(rpc(t, ts, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)); len(got) != 0 {
		t.Errorf("tools after ClearTools = %v", got)
	}
	if len(s.GetAllTools()) != 0 {
		t.Error("GetAllTools not empty after ClearTools")
	}
	s.ClearTools() // already empty
}

// HandleStdio serves the process's stdin/stdout, so the test swaps them for pipes.
func TestHandleStdioSession(t *testing.T) {
	s, _ := newTestServer(t)

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origIn, origOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW

	done := make(chan error, 1)
	go func() { done <- s.HandleStdio() }()
	t.Cleanup(func() {
		os.Stdin, os.Stdout = origIn, origOut
		_ = inW.Close()
		_ = outR.Close()
	})

	out := bufio.NewReader(outR)
	send := func(line string) {
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() map[string]any {
		type res struct {
			line string
			err  error
		}
		ch := make(chan res, 1)
		go func() {
			l, err := out.ReadString('\n')
			ch <- res{l, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("read stdout: %v", r.err)
			}
			return parseRPC(r.line)
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for a stdio reply")
			return nil
		}
	}

	// reply returns the response to request id, skipping anything else the
	// server writes first (notifications or its own requests).
	reply := func(id float64) map[string]any {
		for {
			m := recv()
			if m["id"] == id && m["method"] == nil {
				return m
			}
			t.Logf("skipped stdio message: %v", m)
		}
	}

	send(initBody)
	if m := reply(1); m["result"] == nil {
		t.Fatalf("initialize = %v", m)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`)
	m := reply(2)
	result, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("tools/call reply = %v", m)
	}
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("tools/call result = %v", result)
	}
	if text, _ := content[0].(map[string]any)["text"].(string); !strings.HasPrefix(text, "connection:") {
		t.Errorf("stdio tool call text = %q; handler must see the stdio Connection", text)
	}
	conns := s.ListConnections()
	if len(conns) != 1 || conns[0].Transport != transportStdio {
		t.Errorf("connections = %+v", conns)
	}

	_ = inW.Close() // EOF ends the session
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("HandleStdio did not return after stdin closed")
	}
	if got := len(s.ListConnections()); got != 0 {
		t.Errorf("connections after stdio exit = %d", got)
	}
}
