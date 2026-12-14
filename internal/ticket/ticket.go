// Package ticket files findings as tickets in an operator's issue tracker:
// GitLab issues, or a generic JSON webhook for anything else. Each tracker's
// requests go through the egress governor, pinned to its own endpoint, and
// its token is read from its environment variable when a ticket is filed:
// never stored, and never in an error.
package ticket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"tester-harness/internal/egress"
)

// Tracker kinds.
const (
	KindGitLab  = "gitlab"
	KindWebhook = "webhook"
)

// Config is one tracker as the operator configures it.
type Config struct {
	Name    string `yaml:"name" json:"name"`
	Kind    string `yaml:"kind" json:"kind"`
	BaseURL string `yaml:"base_url" json:"base_url"`
	// Project is a GitLab project's id or path; a webhook has none.
	Project string `yaml:"project,omitempty" json:"project,omitempty"`
	// TokenEnv names the environment variable that holds the token.
	TokenEnv string   `yaml:"token_env,omitempty" json:"token_env,omitempty"`
	Labels   []string `yaml:"labels,omitempty" json:"labels,omitempty"`
}

// Ticket is what is filed.
type Ticket struct {
	Title    string
	Body     string
	Labels   []string
	Priority string
	DueDate  *time.Time
}

// Ref is the tracker's reference to a filed ticket.
type Ref struct {
	ID  string `json:"id"`
	URL string `json:"url,omitempty"`
}

// Tracker files tickets.
type Tracker interface {
	Name() string
	Kind() string
	// Host is where the tracker's tickets go: its scheme and host, never the
	// full URL, whose path can carry a webhook's secret.
	Host() string
	// Payload is the request body Create sends for t.
	Payload(t Ticket) map[string]any
	Create(ctx context.Context, t Ticket) (Ref, error)
}

var (
	// ErrConfig is a tracker configuration that cannot be used.
	ErrConfig = errors.New("ticket: tracker configuration")
	// ErrTracker is a ticket the tracker did not file, or filed without a
	// reference that can be kept.
	ErrTracker = errors.New("ticket: tracker")
)

const requestTimeout = 30 * time.Second

// New builds the configured trackers, by name.
func New(cfgs []Config, gov *egress.Governor) (map[string]Tracker, error) {
	out := map[string]Tracker{}
	for _, c := range cfgs {
		t, err := build(c, gov)
		if err != nil {
			return nil, err
		}
		if _, dup := out[c.Name]; dup {
			return nil, fmt.Errorf("%w: two trackers are named %q", ErrConfig, c.Name)
		}
		out[c.Name] = t
	}
	return out, nil
}

func build(c Config, gov *egress.Governor) (Tracker, error) {
	if strings.TrimSpace(c.Name) == "" {
		return nil, fmt.Errorf("%w: a tracker needs a name", ErrConfig)
	}
	client, err := gov.InfraClient(c.BaseURL, egress.Timeout(requestTimeout), egress.Purpose("tickets"))
	if err != nil {
		return nil, fmt.Errorf("%w: tracker %q: %w", ErrConfig, c.Name, err)
	}
	u, _ := url.Parse(c.BaseURL) // the infra client has parsed it
	e := endpoint{cfg: c, client: client, host: u.Scheme + "://" + u.Host}
	switch c.Kind {
	case KindGitLab:
		if strings.TrimSpace(c.Project) == "" || strings.TrimSpace(c.TokenEnv) == "" {
			return nil, fmt.Errorf("%w: GitLab tracker %q needs a project and a token_env", ErrConfig, c.Name)
		}
		return gitLab{e}, nil
	case KindWebhook:
		return webhook{e}, nil
	}
	return nil, fmt.Errorf("%w: tracker %q: kind %q is not %s or %s", ErrConfig, c.Name, c.Kind, KindGitLab, KindWebhook)
}

// endpoint is what every kind of tracker shares: its configuration, its
// pinned client, and how it reads its token and posts.
type endpoint struct {
	cfg    Config
	client *http.Client
	host   string
}

func (e endpoint) Name() string { return e.cfg.Name }
func (e endpoint) Kind() string { return e.cfg.Kind }

func (e endpoint) Host() string { return e.host }

// token reads the tracker's token now; it is empty when the tracker has none.
func (e endpoint) token() (string, error) {
	if e.cfg.TokenEnv == "" {
		return "", nil
	}
	tok := strings.TrimSpace(os.Getenv(e.cfg.TokenEnv))
	if tok == "" {
		return "", fmt.Errorf("%w %q: its token variable %s is not set", ErrTracker, e.cfg.Name, e.cfg.TokenEnv)
	}
	return tok, nil
}

// post sends body as JSON, with header set, and reads a 2xx answer into out.
func (e endpoint) post(ctx context.Context, rawURL, token string, header http.Header, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return e.fail(token, "encode the ticket: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return e.fail(token, "build the request: %v", err)
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return e.fail(token, "%v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return e.fail(token, "answered %s: %s", resp.Status, snippet(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return e.fail(token, "answered with nothing it could read: %v", err)
	}
	return nil
}

// fail is an ErrTracker error naming the tracker, with the token masked
// wherever the tracker or the transport echoed it.
func (e endpoint) fail(token, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[masked]")
	}
	return fmt.Errorf("%w %q: %s", ErrTracker, e.cfg.Name, msg)
}

// snippet is the start of an answer's body, on one line.
func snippet(raw []byte) string {
	s := strings.Join(strings.Fields(string(raw)), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// labels are the tracker's default labels then the ticket's own, each once.
func labels(defaults, own []string) []string {
	out := []string{}
	for _, l := range slices.Concat(defaults, own) {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}
