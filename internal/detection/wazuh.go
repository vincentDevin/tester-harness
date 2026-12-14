package detection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/egress"
)

// Wazuh is the Wazuh manager and indexer detection source.
type Wazuh struct {
	secrets credsResolver

	doer   httpDoer
	egress *egress.Governor
}

type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type credsResolver interface {
	Resolve(ctx context.Context) (WazuhCreds, error)
}

const wazuhSourceVersion = "wazuh-indexer"

const alertsSearchIndex = "wazuh-alerts-*"

// NewWazuh returns the Wazuh source over the given secrets and HTTP client.
func NewWazuh(secrets *Secrets, doer httpDoer) *Wazuh {
	return &Wazuh{secrets: secrets, doer: doer}
}

// WithEgress makes the SIEM client through g; nil applies the egress
// defaults.
func (w *Wazuh) WithEgress(g *egress.Governor) *Wazuh {
	w.egress = g
	return w
}

// Name returns the source name.
func (*Wazuh) Name() string { return SourceWazuh }

// Query searches Wazuh alerts for the attempt’s window and asset.
func (w *Wazuh) Query(ctx context.Context, q Query) (Answer, error) {
	creds, err := w.secrets.Resolve(ctx)
	if err != nil {

		return unreachable("wazuh credentials unavailable: %v", err), nil
	}

	doer, err := w.clientFor(creds)
	if err != nil {
		return unreachable("wazuh tls setup failed: %v", err), nil
	}

	token, err := w.authenticate(ctx, doer, creds)
	if err != nil {
		return unreachable("wazuh manager unreachable: %v", err), nil
	}

	agent, err := w.resolveAgent(ctx, doer, creds, token, q.Asset)
	if err != nil {
		return unreachable("wazuh agent resolution failed: %v", err), nil
	}
	if agent == nil {

		return unreachable("no wazuh agent on %s", hostFromAsset(q.Asset)), nil
	}

	alerts, err := w.searchAlerts(ctx, doer, creds, agent.ID, q)
	if err != nil {
		return unreachable("wazuh indexer search failed: %v", err), nil
	}

	answered := Answer{
		Status:        QueryAnswered,
		CoveredFrom:   q.From,
		CoveredTo:     q.To,
		Alerts:        alerts,
		SourceVersion: wazuhSourceVersion,
	}

	if len(alerts) > 0 {
		return answered, nil
	}

	if reason, ok := agentAliveAcrossWindow(agent, q.From, q.To); !ok {
		return unreachable("wazuh agent %s on %s %s, so its silence over the window is uninformative",
			agent.ID, hostFromAsset(q.Asset), reason), nil
	}
	return answered, nil
}

func agentAliveAcrossWindow(agent *wazuhAgent, windowStart, windowEnd time.Time) (reason string, ok bool) {
	if agent.Status != "active" {
		return fmt.Sprintf("is %s, not active", agent.Status), false
	}
	lastKeepAlive := parseWazuhTime(agent.LastKeepAlive)
	if lastKeepAlive.IsZero() {
		return fmt.Sprintf("has an unparseable lastKeepAlive %q", agent.LastKeepAlive), false
	}
	if lastKeepAlive.Before(windowEnd) {
		return fmt.Sprintf("last reported %s, before the window end %s",
			lastKeepAlive.UTC().Format(time.RFC3339), windowEnd.UTC().Format(time.RFC3339)), false
	}
	if dt := parseWazuhTime(agent.DisconnectionTime); !dt.IsZero() && !dt.Before(windowStart) && !dt.After(windowEnd) {
		return fmt.Sprintf("disconnected at %s, inside the window %s–%s, so it was not reporting throughout it",
			dt.UTC().Format(time.RFC3339), windowStart.UTC().Format(time.RFC3339), windowEnd.UTC().Format(time.RFC3339)), false
	}
	return "", true
}

func unreachable(format string, args ...any) Answer {
	return Answer{Status: QueryUnreachable, Err: fmt.Sprintf(format, args...)}
}

func (w *Wazuh) clientFor(creds WazuhCreds) (httpDoer, error) {
	if w.doer != nil {
		return w.doer, nil
	}
	// One client, pinned to the manager and the indexer. The operator's
	// WAZUH_TLS_INSECURE wins over a CA bundle, as it always has: Wazuh ships
	// with a self-signed certificate.
	opts := []egress.Option{egress.Timeout(30 * time.Second), egress.Purpose("siem"), egress.SkipVerify(creds.TLSInsecure)}
	if !creds.TLSInsecure && strings.TrimSpace(creds.CACert) != "" {
		opts = append(opts, egress.TrustPEM(creds.CACert))
	}
	if idx := strings.TrimSpace(creds.IndexerURL); idx != "" {
		opts = append(opts, egress.AlsoPinned(idx))
	}
	c, err := w.egress.InfraClient(creds.ManagerURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("wazuh client: %w", err)
	}
	return c, nil
}

func (w *Wazuh) authenticate(ctx context.Context, doer httpDoer, creds WazuhCreds) (string, error) {
	u := strings.TrimRight(creds.ManagerURL, "/") + "/security/user/authenticate?raw=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(creds.ManagerUser, creds.ManagerPassword)

	status, body, err := doRequest(doer, req)
	if err != nil {
		return "", err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return "", fmt.Errorf("manager auth rejected (status %d)", status)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("manager auth returned status %d", status)
	}
	tok := strings.TrimSpace(string(body))
	if tok == "" {
		return "", errors.New("manager auth returned an empty token")
	}
	if strings.HasPrefix(tok, "{") {

		var env struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(tok), &env); err != nil || strings.TrimSpace(env.Data.Token) == "" {
			return "", errors.New("manager auth returned an unrecognised token body")
		}
		tok = strings.TrimSpace(env.Data.Token)
	}
	return tok, nil
}

type wazuhAgent struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	IP            string `json:"ip"`
	Status        string `json:"status"`
	LastKeepAlive string `json:"lastKeepAlive"`

	DisconnectionTime string `json:"disconnection_time"`
}

func (w *Wazuh) resolveAgent(ctx context.Context, doer httpDoer, creds WazuhCreds, token, asset string) (*wazuhAgent, error) {
	host := hostFromAsset(asset)
	if host == "" {
		return nil, errors.New("attempt asset carried no resolvable host")
	}
	q := url.Values{}
	q.Set("ip", host)
	q.Set("select", "id,name,ip,status,lastKeepAlive,disconnection_time")
	u := strings.TrimRight(creds.ManagerURL, "/") + "/agents?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	status, body, err := doRequest(doer, req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agents query returned status %d", status)
	}
	var out struct {
		Data struct {
			AffectedItems      []wazuhAgent `json:"affected_items"`
			TotalAffectedItems int          `json:"total_affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode agents response: %w", err)
	}
	if out.Data.TotalAffectedItems == 0 || len(out.Data.AffectedItems) == 0 {
		return nil, nil
	}
	agent := out.Data.AffectedItems[0]
	return &agent, nil
}

func (w *Wazuh) searchAlerts(ctx context.Context, doer httpDoer, creds WazuhCreds, agentID string, q Query) ([]Alert, error) {
	body := map[string]any{

		"size": 100,
		"sort": []any{map[string]any{"@timestamp": map[string]any{"order": "asc"}}},
		"query": map[string]any{
			"bool": map[string]any{
				"filter": []any{
					map[string]any{"term": map[string]any{"agent.id": agentID}},
					map[string]any{"range": map[string]any{"@timestamp": map[string]any{
						"gte": q.From.UTC().Format(time.RFC3339),
						"lte": q.To.UTC().Format(time.RFC3339),
					}}},
				},
			},
		},
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	u := strings.TrimRight(creds.IndexerURL, "/") + "/" + alertsSearchIndex + "/_search"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(creds.IndexerUser, creds.IndexerPassword)

	status, respBody, err := doRequest(doer, req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("indexer search returned status %d", status)
	}

	var out struct {
		TimedOut bool `json:"timed_out"`
		Shards   struct {
			Total      int `json:"total"`
			Successful int `json:"successful"`
			Failed     int `json:"failed"`
		} `json:"_shards"`
		Hits struct {
			Hits []struct {
				ID     string          `json:"_id"`
				Source json.RawMessage `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode search response: %w", err)
	}

	if len(out.Hits.Hits) == 0 {
		if out.TimedOut || out.Shards.Failed > 0 || out.Shards.Successful < out.Shards.Total || out.Shards.Successful == 0 {
			return nil, fmt.Errorf("indexer search did not fully answer (timed_out=%v, %d/%d shards successful, %d failed); an empty result cannot be read as a miss",
				out.TimedOut, out.Shards.Successful, out.Shards.Total, out.Shards.Failed)
		}
	}

	saltUsable := q.SaltPlanted && strings.TrimSpace(q.CorrelationSalt) != ""

	// Every alert in the window is returned, each carrying its rule id, name
	// and ATT&CK techniques and whether it carried the attempt's marker.
	// Adjudicate chooses the basis (marker, technique or time and host).
	alerts := make([]Alert, 0, len(out.Hits.Hits))
	for _, h := range out.Hits.Hits {
		a := Alert{Ref: h.ID}
		var src struct {
			Timestamp string `json:"@timestamp"`
			Rule      struct {
				ID          string `json:"id"`
				Level       int    `json:"level"`
				Description string `json:"description"`
				Mitre       struct {
					ID []string `json:"id"`
				} `json:"mitre"`
			} `json:"rule"`
		}
		_ = json.Unmarshal(h.Source, &src)
		a.ObservedAt = parseWazuhTime(src.Timestamp)
		a.Severity = strconv.Itoa(src.Rule.Level)
		a.RuleID = src.Rule.ID
		a.RuleName = src.Rule.Description
		a.Techniques = src.Rule.Mitre.ID

		if saltUsable && bytes.Contains(h.Source, []byte(q.CorrelationSalt)) {
			a.Exact = true
		}
		alerts = append(alerts, a)
	}
	return alerts, nil
}

func doRequest(doer httpDoer, req *http.Request) (int, []byte, error) {
	resp, err := doer.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response body: %w", err)
	}
	return resp.StatusCode, body, nil
}

func hostFromAsset(asset string) string {
	asset = strings.TrimSpace(asset)
	if asset == "" {
		return ""
	}

	if strings.Contains(asset, "://") {
		if u, err := url.Parse(asset); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}

	if h, _, err := splitHostPort(asset); err == nil && h != "" {
		return h
	}
	return asset
}

func splitHostPort(s string) (host, port string, err error) {

	if strings.HasPrefix(s, "[") {
		end := strings.LastIndex(s, "]")
		if end < 0 {
			return "", "", errors.New("unbalanced brackets")
		}
		host = s[1:end]
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		}
		return host, port, nil
	}

	if strings.Count(s, ":") > 1 {
		return "", "", errors.New("bare ipv6, no port")
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[:i], s[i+1:], nil
	}
	return "", "", errors.New("no port")
}

func parseWazuhTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
