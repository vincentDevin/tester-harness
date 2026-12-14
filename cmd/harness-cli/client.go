package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const defaultURL = "http://127.0.0.1:8081"

// apiHTTPClient bounds admin REST calls; the CLI context carries the overall
// command deadline, while this keeps a single stalled request from hanging it.
var apiHTTPClient = &http.Client{Timeout: 2 * time.Minute}

type app struct {
	baseURL  string
	token    string
	client   string
	root     string
	operator string
	jsonOut  bool
	yes      bool
	ui       *ui

	sess              *mcp.ClientSession
	currentEngagement int64
	localDoctor       bool
	tokenFlag         string
	clientFlag        string
	keyPath           string
}

func newApp() *app {
	root, _ := os.Getwd()
	a := &app{
		baseURL:  envOr("HARNESS_URL", defaultURL),
		token:    os.Getenv("HARNESS_HTTP_TOKEN"),
		client:   os.Getenv("HARNESS_CLIENT_KEY"),
		root:     root,
		operator: envOr("USER", "operator"),
		keyPath:  envOr("HARNESS_OPERATOR_KEY", "operator.key"),
		ui:       newUI(os.Stdout, os.Stdin),
	}
	if a.token == "" {
		a.token = dotEnvValue(root, "HARNESS_HTTP_TOKEN")
	}
	if a.client == "" {
		a.client = dotEnvValue(root, "HARNESS_CLIENT_KEY")
	}
	if a.keyPath == "operator.key" {
		if k := dotEnvValue(root, "HARNESS_OPERATOR_KEY"); k != "" {
			a.keyPath = k
		}
	}
	if u := dotEnvValue(root, "HARNESS_URL"); u != "" && os.Getenv("HARNESS_URL") == "" {
		a.baseURL = u
	}
	return a
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// dotEnvValue reads one key from .env without exporting anything.
func dotEnvValue(dir, key string) string {
	raw, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+"="))
		}
	}
	return ""
}

func (a *app) apiURL(path string) string { return strings.TrimRight(a.baseURL, "/") + path }

// --- admin API -------------------------------------------------------------

func (a *app) request(ctx context.Context, method, path string, body any) (int, []byte, error) {
	return a.requestWithToken(ctx, method, path, body, a.token)
}

func (a *app) requestWithToken(ctx context.Context, method, path string, body any, token string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.apiURL(path), rdr) //nolint:gosec // G704: the base URL is --url/HARNESS_URL, not request data
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apiHTTPClient.Do(req) //nolint:gosec // G704: the URL is the operator's --url/HARNESS_URL
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, err
}

// ensureClientKey returns the th_ client key used on agent endpoints. When it
// is absent (or a legacy install passed the admin token as --token), it mints
// one through the admin API and stores HARNESS_CLIENT_KEY in .env (0600).
func (a *app) ensureClientKey(ctx context.Context) (string, error) {
	if a.client != "" {
		return a.client, nil
	}
	if strings.HasPrefix(a.token, "th_") {
		a.client = a.token
		return a.client, nil
	}
	if a.token == "" {
		return "", fmt.Errorf("no admin token: set HARNESS_HTTP_TOKEN, add it to .env, or pass --token")
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := a.postJSON(ctx, "/api/api-keys", map[string]any{"name": "harness-cli", "role": "", "ttl_hours": 0}, &out); err != nil {
		return "", fmt.Errorf("mint client key: %w", err)
	}
	if out.Key == "" {
		return "", fmt.Errorf("mint client key: server returned no key")
	}
	a.client = out.Key
	if err := setDotEnvValue(a.root, "HARNESS_CLIENT_KEY", a.client); err != nil {
		a.ui.warn("could not save HARNESS_CLIENT_KEY to .env: %v", err)
	}
	return a.client, nil
}

// setDotEnvValue updates one key in dir/.env atomically, keeping mode 0600.
func setDotEnvValue(dir, key, value string) error {
	path := filepath.Join(dir, ".env")
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var lines []string
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}
	found := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			lines[i] = key + "=" + value
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, key+"="+value)
	}
	tmp, err := os.CreateTemp(dir, ".env.tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (a *app) getJSON(ctx context.Context, path string, out any) error {
	status, raw, err := a.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if status >= 300 {
		return apiError(status, raw)
	}
	return json.Unmarshal(raw, out)
}

func (a *app) postJSON(ctx context.Context, path string, body any, out any) error {
	status, raw, err := a.request(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if status >= 300 {
		return apiError(status, raw)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (a *app) putJSON(ctx context.Context, path string, body any, out any) error {
	status, raw, err := a.request(ctx, http.MethodPut, path, body)
	if err != nil {
		return err
	}
	if status >= 300 {
		return apiError(status, raw)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (a *app) delete(ctx context.Context, path string) error {
	status, raw, err := a.request(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	if status >= 300 {
		return apiError(status, raw)
	}
	return nil
}

func apiError(status int, raw []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	msg := strings.TrimSpace(e.Error)
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return fmt.Errorf("HTTP %d: %s", status, msg)
}

// upload posts a multipart form with one file field.
func (a *app) upload(ctx context.Context, path string, fields map[string]string, fileField, filename string, content []byte) (int, []byte, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return 0, nil, err
		}
	}
	part, err := w.CreateFormFile(fileField, filename)
	if err != nil {
		return 0, nil, err
	}
	if _, err := part.Write(content); err != nil {
		return 0, nil, err
	}
	if err := w.Close(); err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.apiURL(path), &buf) //nolint:gosec // G704: the base URL is --url/HARNESS_URL, not request data
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := apiHTTPClient.Do(req) //nolint:gosec // G704: the URL is the operator's --url/HARNESS_URL
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, err
}

// --- MCP session -----------------------------------------------------------

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.token == "" {
		return b.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// session dials the MCP endpoint once and keeps it for the process.
func (a *app) session(ctx context.Context) (*mcp.ClientSession, error) {
	if a.sess != nil {
		return a.sess, nil
	}
	ck, err := a.ensureClientKey(ctx)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Transport: bearerTransport{token: ck, base: http.DefaultTransport}}
	client := mcp.NewClient(&mcp.Implementation{Name: "harness-cli", Version: version}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   a.apiURL("/mcp"),
		HTTPClient: hc,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w (is the server running? try `harness-cli up`)", a.apiURL("/mcp"), err)
	}
	a.sess = sess
	return sess, nil
}

func (a *app) close() {
	if a.sess != nil {
		_ = a.sess.Close()
		a.sess = nil
	}
}

type approval struct {
	ID           int64  `json:"id"`
	Tool         string `json:"tool_name"`
	Status       string `json:"status"`
	Reason       string `json:"reason"`
	EngagementID int64  `json:"engagement_id"`
	DecidedBy    string `json:"decided_by"`
}

func (a *app) pendingApprovals(ctx context.Context, engagementID int64) []approval {
	if a.token == "" {
		return nil
	}
	var body struct {
		Items []approval `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/approvals", &body); err != nil {
		return nil
	}
	var out []approval
	for _, it := range body.Items {
		if it.Status == "pending" && (engagementID == 0 || it.EngagementID == engagementID) {
			out = append(out, it)
		}
	}
	return out
}

func (a *app) decideApproval(ctx context.Context, id int64, approved bool, note, keyPath string) error {
	env, err := a.signPreparedSignoff(ctx, fmt.Sprintf("/api/approvals/%d/decision/prepare", id),
		map[string]any{"approved": approved, "note": note}, keyPath)
	if err != nil {
		return err
	}
	return a.postJSON(ctx, fmt.Sprintf("/api/approvals/%d/decision", id), map[string]any{"envelope": env}, nil)
}

// callTool runs a control-plane tool over MCP.
func (a *app) callTool(ctx context.Context, name string, args map[string]any, engagementID int64) (*mcp.CallToolResult, error) {
	sess, err := a.session(ctx)
	if err != nil {
		return nil, err
	}
	var res *mcp.CallToolResult
	err = a.watch(ctx, engagementID, func() error {
		var e error
		res, e = sess.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		return e
	})
	return res, err
}

// callToolREST runs a tool through /tools/v1/call so a one-shot command can
// bind an engagement without holding an MCP session open.
func (a *app) callToolREST(ctx context.Context, name string, args map[string]any, engagementID int64) (string, bool, error) {
	ck, err := a.ensureClientKey(ctx)
	if err != nil {
		return "", false, err
	}
	var text string
	var isErr bool
	err = a.watch(ctx, engagementID, func() error {
		body := map[string]any{"name": name, "arguments": args}
		if engagementID > 0 {
			body["engagement_id"] = engagementID
		}
		status, raw, err := a.requestWithToken(ctx, http.MethodPost, "/tools/v1/call", body, ck)
		if err != nil {
			return err
		}
		if status >= 300 {
			return apiError(status, raw)
		}
		var resp struct {
			Result struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
			IsError bool `json:"is_error"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return err
		}
		var b strings.Builder
		for _, c := range resp.Result.Content {
			if c.Type == "text" {
				b.WriteString(c.Text)
			}
		}
		text, isErr = b.String(), resp.IsError || resp.Result.IsError
		return nil
	})
	return text, isErr, err
}

// watch runs fn and, while it is in flight, offers any approval it is held on.
func (a *app) watch(ctx context.Context, engagementID int64, fn func() error) error {
	ch := make(chan error, 1)
	go func() { ch <- fn() }()

	seen := map[int64]bool{}
	slow := false
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	hint := time.NewTimer(3 * time.Second)
	defer hint.Stop()
	for {
		select {
		case err := <-ch:
			return err
		case <-hint.C:
			if !slow {
				slow = true
				a.ui.note("still running — if it needs approval, check the Inbox")
			}
		case <-ticker.C:
			for _, it := range a.pendingApprovals(ctx, engagementID) {
				if seen[it.ID] {
					continue
				}
				seen[it.ID] = true
				a.ui.printf("\n  %s approval #%d: %s\n", a.ui.yellow("held"), it.ID, a.ui.bold(it.Tool))
				if it.Reason != "" {
					a.ui.printf("  %s\n", a.ui.dim(truncate(it.Reason, 160)))
				}
				if !a.ui.interact {
					a.ui.note("approve in the dashboard, or: harness-cli approvals approve %d", it.ID)
					continue
				}
				approve := a.yes || a.ui.askYes("approve this action?", false)
				if err := a.decideApproval(ctx, it.ID, approve, "decided from harness-cli", a.keyPath); err != nil {
					a.ui.warn("could not record the decision: %v", err)
				} else if approve {
					a.ui.ok("approved #%d", it.ID)
				} else {
					a.ui.warn("denied #%d", it.ID)
				}
			}
		}
	}
}

func resultText(r *mcp.CallToolResult) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

func (a *app) callToolJSON(ctx context.Context, name string, args map[string]any, engagementID int64) (map[string]any, error) {
	res, err := a.callTool(ctx, name, args, engagementID)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(resultText(res))
	start := strings.Index(text, "{")
	if start < 0 {
		return nil, fmt.Errorf("%s: %s", name, truncate(text, 200))
	}
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(text[start:]))
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%s: unexpected result: %s", name, truncate(text, 200))
	}
	return out, nil
}
