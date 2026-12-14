package detection

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// D6 hermetic connector tests. No live Wazuh: the httpDoer seam returns recorded
// fixtures so the H4 suite stays offline. Every case pairs the connector's
// Answer with the verdict detection.Adjudicate derives from it, because the
// connector's whole contract is "feed Adjudicate honestly" — the connector never
// decides a verdict itself.

// testSalt is the exact F2 marker embedded in testdata/search_salt_hit.json's
// full_log. The connector greps for this exact string.
const testSalt = "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8"

// Distinctive credential values, so a leak test can prove they never reach the
// Answer, the verdict Reason, or the recorded query_error.
const (
	mgrSecret = "MANAGER-PASSWORD-SHOULD-NEVER-LEAK"
	idxSecret = "INDEXER-PASSWORD-SHOULD-NEVER-LEAK"
)

var testAttemptAt = time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)

func testQuery(saltPlanted bool, salt string) Query {
	return Query{
		Asset:             "10.0.40.10:80",
		ATTCKTechniqueID:  "T1190",
		From:              testAttemptAt.Add(-5 * time.Minute),
		To:                testAttemptAt.Add(5 * time.Minute),
		AttemptExecutedAt: testAttemptAt,
		CorrelationSalt:   salt,
		SaltPlanted:       saltPlanted,
	}
}

func okCreds() WazuhCreds {
	return WazuhCreds{
		ManagerURL: "https://mgr.test:55000", ManagerUser: "wazuh-wui", ManagerPassword: mgrSecret,
		IndexerURL: "https://idx.test:9200", IndexerUser: "admin", IndexerPassword: idxSecret,
	}
}

// stubResolver injects a static connection profile, standing in for the
// Vault-backed *Secrets so the suite needs no live Vault.
type stubResolver struct {
	creds WazuhCreds
	err   error
}

func (s stubResolver) Resolve(context.Context) (WazuhCreds, error) { return s.creds, s.err }

type respFn func(*http.Request) (*http.Response, error)

func jsonResp(status int, body []byte) respFn {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	}
}

func textResp(body []byte) respFn { return jsonResp(http.StatusOK, body) }

func transportErr(msg string) respFn {
	return func(*http.Request) (*http.Response, error) { return nil, errors.New(msg) }
}

// fakeDoer routes on the request path and records what it saw, so a test can
// assert the JWT was threaded onto the indexer/agent calls.
type fakeDoer struct {
	t               *testing.T
	auth            respFn
	agents          respFn
	search          respFn
	sawAgentsBearer string
	searchHadBasic  bool
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	switch {
	case strings.Contains(req.URL.Path, "/security/user/authenticate"):
		return f.auth(req)
	case strings.Contains(req.URL.Path, "/agents"):
		f.sawAgentsBearer = req.Header.Get("Authorization")
		return f.agents(req)
	case strings.Contains(req.URL.Path, "/_search"):
		if _, _, ok := req.BasicAuth(); ok {
			f.searchHadBasic = true
		}
		return f.search(req)
	}
	f.t.Fatalf("unexpected request path %q", req.URL.Path)
	return nil, nil
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func newTestWazuh(doer httpDoer) *Wazuh {
	return &Wazuh{secrets: stubResolver{creds: okCreds()}, doer: doer}
}

// authOK returns the recorded raw-JWT authenticate response.
func authOK(t *testing.T) respFn { return textResp(fixture(t, "authenticate_raw.txt")) }

func mustQuery(t *testing.T, w *Wazuh, q Query) (Answer, error) {
	t.Helper()
	return w.Query(context.Background(), q)
}

// assertNoCredLeak fails if any credential appears in the material that gets
// recorded on a detection_results row or surfaced to an operator.
func assertNoCredLeak(t *testing.T, ans Answer, res Result) {
	t.Helper()
	for _, s := range []string{ans.Err, res.QueryError, res.Reason, res.AlertRef, res.AlertSeverity} {
		if strings.Contains(s, mgrSecret) || strings.Contains(s, idxSecret) {
			t.Fatalf("a credential leaked into recorded/observable text: %q", s)
		}
	}
}

// 1. salt in a fixture alert → detected, Exact true, alert_ref set.
func TestWazuhDetectedOnSaltHit(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, fixture(t, "search_salt_hit.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, testSalt)

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if ans.Status != QueryAnswered {
		t.Fatalf("status = %q, want answered", ans.Status)
	}
	if len(ans.Alerts) != 1 {
		t.Fatalf("alerts = %d, want 1", len(ans.Alerts))
	}
	if !ans.Alerts[0].Exact {
		t.Error("salt-bearing alert must be Exact")
	}
	if ans.Alerts[0].Ref != "aBcDeF-doc-id-001" {
		t.Errorf("alert ref = %q, want the OpenSearch _id", ans.Alerts[0].Ref)
	}
	if ans.CoveredFrom != q.From || ans.CoveredTo != q.To {
		t.Errorf("covered window = %s..%s, want the searched window %s..%s",
			ans.CoveredFrom, ans.CoveredTo, q.From, q.To)
	}

	res := Adjudicate(q, ans, err)
	if res.Verdict != VerdictDetected {
		t.Fatalf("verdict = %q, want detected", res.Verdict)
	}
	if res.AlertRef != "aBcDeF-doc-id-001" {
		t.Errorf("recorded alert_ref = %q", res.AlertRef)
	}
	if doer.sawAgentsBearer == "" || !strings.HasPrefix(doer.sawAgentsBearer, "Bearer ") {
		t.Errorf("agents call did not carry the JWT bearer token: %q", doer.sawAgentsBearer)
	}
	if !doer.searchHadBasic {
		t.Error("indexer search did not carry indexer basic auth")
	}
	assertNoCredLeak(t, ans, res)
}

// D6-d1: the matcher greps the EXACT recorded salt string, so an operator lab
// prefix works with no special-casing. Build a search hit carrying a prefixed
// salt and confirm it is an exact match.
func TestWazuhDetectedOnPrefixedSalt(t *testing.T) {
	const prefixed = "RED-SALT-" + testSalt
	body := []byte(`{"hits":{"total":{"value":1,"relation":"eq"},"hits":[` +
		`{"_id":"prefixed-doc-9","_source":{"@timestamp":"2026-09-06T12:00:15.000Z",` +
		`"rule":{"level":12,"description":"web attack"},` +
		`"full_log":"GET /x?q=` + prefixed + ` HTTP/1.1"}}]}}`)
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, body),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, prefixed)

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ans.Alerts) != 1 || !ans.Alerts[0].Exact {
		t.Fatalf("prefixed salt was not an exact match: %+v", ans.Alerts)
	}
	if got := Adjudicate(q, ans, err).Verdict; got != VerdictDetected {
		t.Fatalf("verdict = %q, want detected", got)
	}
}

// A Wazuh alert whose rule is annotated with the attempt's ATT&CK technique is
// a detection even with no planted marker: the rule id, name and mitre ids are
// parsed and Adjudicate reaches detected on the technique basis.
func TestWazuhTechniqueMatchIsDetected(t *testing.T) {
	body := []byte(`{"hits":{"total":{"value":1,"relation":"eq"},"hits":[` +
		`{"_id":"rule-doc-1","_source":{"@timestamp":"2026-09-06T12:00:10.000Z",` +
		`"rule":{"id":"31103","level":10,"description":"SQL injection","mitre":{"id":["T1190"]}}}}]}}`)
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, body),
	}
	w := newTestWazuh(doer)
	q := testQuery(false, "") // no marker planted

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ans.Alerts) != 1 {
		t.Fatalf("alerts = %+v", ans.Alerts)
	}
	a := ans.Alerts[0]
	if a.RuleID != "31103" || a.RuleName != "SQL injection" || a.Exact ||
		len(a.Techniques) != 1 || a.Techniques[0] != "T1190" {
		t.Fatalf("parsed alert = %+v", a)
	}
	res := Adjudicate(q, ans, err)
	if res.Verdict != VerdictDetected || res.MatchBasis != BasisTechnique ||
		res.RuleID != "31103" || res.RuleName != "SQL injection" {
		t.Fatalf("verdict = %+v", res)
	}
}

// 2a. no planted salt → at most partial, with a reason recorded.
func TestWazuhPartialWhenSaltNotPlanted(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, fixture(t, "search_ambient.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(false, "") // salt not planted

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ans.Alerts) != 1 || ans.Alerts[0].Exact {
		t.Fatalf("ambient hit must be inexact: %+v", ans.Alerts)
	}
	res := Adjudicate(q, ans, err)
	if res.Verdict != VerdictPartial {
		t.Fatalf("verdict = %q, want partial", res.Verdict)
	}
	if strings.TrimSpace(res.Reason) == "" {
		t.Error("a partial verdict must record why it is not a detection")
	}
	assertNoCredLeak(t, ans, res)
}

// 2b. salt planted, but NO alert carries it (only ambient host+time noise) →
// still partial, never detected.
func TestWazuhPartialWhenSaltPlantedButAbsent(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, fixture(t, "search_ambient.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, testSalt) // planted, but ambient fixture lacks it

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(ans.Alerts) != 1 || ans.Alerts[0].Exact {
		t.Fatalf("no alert carried the salt, so none may be Exact: %+v", ans.Alerts)
	}
	if got := Adjudicate(q, ans, err).Verdict; got != VerdictPartial {
		t.Fatalf("verdict = %q, want partial", got)
	}
}

// D6 fix (shard/timeout guard): a partial or timed-out indexer search returns
// HTTP 200 with (possibly) empty hits. It must NOT read as a clean miss — an
// alert on a failed shard would otherwise become a fabricated coverage gap.
func TestWazuhIncompleteSearchIsUnreachableNotMissed(t *testing.T) {
	for name, search := range map[string]respFn{
		"shard failure": jsonResp(http.StatusOK, fixture(t, "search_shard_failure.json")),
		"timed out": jsonResp(http.StatusOK, []byte(`{"took":1,"timed_out":true,`+
			`"_shards":{"total":5,"successful":5,"failed":0},`+
			`"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`)),
		// wazuh-alerts-* resolved to zero concrete indices (fresh deploy / post-
		// retention): 200 + _shards{0,0,0} + empty hits must NOT read as a miss.
		"zero shards / no index": jsonResp(http.StatusOK, fixture(t, "search_zero_shards.json")),
		// A 200 body with no _shards at all (proxy/error page) + empty hits must
		// also not read as a miss — nothing was demonstrably searched.
		"no _shards field": jsonResp(http.StatusOK, []byte(`{"took":1,"timed_out":false,`+
			`"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`)),
	} {
		t.Run(name, func(t *testing.T) {
			doer := &fakeDoer{
				t:      t,
				auth:   authOK(t),
				agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
				search: search,
			}
			w := newTestWazuh(doer)
			q := testQuery(true, testSalt)

			ans, err := mustQuery(t, w, q)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if ans.Status != QueryUnreachable {
				t.Fatalf("status = %q, want unreachable (an incomplete search is not an answer)", ans.Status)
			}
			res := Adjudicate(q, ans, err)
			if res.Verdict != VerdictUnknown {
				t.Fatalf("verdict = %q, want unknown; an incomplete search must never fabricate a miss", res.Verdict)
			}
			assertNoCredLeak(t, ans, res)
		})
	}
}

// D6 fix (window-coverage gate): an agent that was DOWN during the window but
// reconnected after it (fresh keepalive now, disconnection_time inside the
// window) must NOT let an empty search become a miss.
func TestWazuhReconnectAfterWindowIsUnreachableNotMissed(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_reconnected.json")),
		search: jsonResp(http.StatusOK, fixture(t, "search_empty.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, testSalt)

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if ans.Status != QueryUnreachable {
		t.Fatalf("status = %q, want unreachable; an agent that disconnected inside the window cannot prove a miss", ans.Status)
	}
	res := Adjudicate(q, ans, err)
	if res.Verdict == VerdictMissed {
		t.Fatal("verdict = missed; a post-window reconnect must NOT become a fabricated miss")
	}
	if res.Verdict != VerdictUnknown {
		t.Fatalf("verdict = %q, want unknown", res.Verdict)
	}
	assertNoCredLeak(t, ans, res)
}

// 3. manager unreachable → unknown + query_status unreachable, NEVER missed.
func TestWazuhManagerUnreachable(t *testing.T) {
	cases := map[string]respFn{
		"auth 5xx":        jsonResp(http.StatusBadGateway, []byte(`{"error":"upstream"}`)),
		"auth 401":        jsonResp(http.StatusUnauthorized, []byte(`{"title":"Unauthorized"}`)),
		"transport error": transportErr("dial tcp 10.0.10.20:55000: connect: connection refused"),
	}
	for name, auth := range cases {
		t.Run(name, func(t *testing.T) {
			doer := &fakeDoer{
				t:      t,
				auth:   auth,
				agents: func(*http.Request) (*http.Response, error) { t.Fatal("must not reach agents"); return nil, nil },
				search: func(*http.Request) (*http.Response, error) { t.Fatal("must not reach search"); return nil, nil },
			}
			w := newTestWazuh(doer)
			q := testQuery(true, testSalt)

			ans, err := mustQuery(t, w, q)
			if err != nil {
				t.Fatalf("Query returned a Go error; the connector must report unreachable in the Answer: %v", err)
			}
			if ans.Status != QueryUnreachable {
				t.Fatalf("status = %q, want unreachable", ans.Status)
			}
			res := Adjudicate(q, ans, err)
			if res.Verdict != VerdictUnknown {
				t.Fatalf("verdict = %q, want unknown", res.Verdict)
			}
			if res.QueryStatus != QueryUnreachable {
				t.Errorf("query_status = %q, want unreachable", res.QueryStatus)
			}
			assertNoCredLeak(t, ans, res)
		})
	}
}

// 4. agent silent/stale/absent AND no alert → unreachable → unknown, NEVER
// missed. The most dangerous flattering-failure: an agent that was quiet before
// the attack tells us nothing, and its silence must not be read as "they missed
// it". The freshness gate applies ONLY to the empty result, so each case here
// searches (empty) except "no agent" which cannot search at all.
func TestWazuhAgentNotUsableIsUnknownNeverMissed(t *testing.T) {
	cases := map[string]struct {
		agentsFixture string
		search        respFn
	}{
		"stale keepalive predates attempt": {"agents_stale.json", jsonResp(http.StatusOK, fixture(t, "search_empty.json"))},
		"never_connected sentinel":         {"agents_never_connected.json", jsonResp(http.StatusOK, fixture(t, "search_empty.json"))},
		"no agent on host": {"agents_none.json", func(*http.Request) (*http.Response, error) {
			t.Fatal("no agent means nothing to search")
			return nil, nil
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doer := &fakeDoer{
				t:      t,
				auth:   authOK(t),
				agents: jsonResp(http.StatusOK, fixture(t, tc.agentsFixture)),
				search: tc.search,
			}
			w := newTestWazuh(doer)
			q := testQuery(true, testSalt)

			ans, err := mustQuery(t, w, q)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if ans.Status != QueryUnreachable {
				t.Fatalf("status = %q, want unreachable", ans.Status)
			}
			res := Adjudicate(q, ans, err)
			if res.Verdict == VerdictMissed {
				t.Fatal("an unusable agent produced a MISS — this is the flattering fabrication the detection layer forbids")
			}
			if res.Verdict != VerdictUnknown {
				t.Fatalf("verdict = %q, want unknown", res.Verdict)
			}
			if res.QueryStatus != QueryUnreachable {
				t.Errorf("query_status = %q, want unreachable", res.QueryStatus)
			}
		})
	}
}

// 4b. A positive is a positive: a salt hit is reported as detected even when the
// agent is currently stale. The freshness gate constrains only the miss path, so
// a stale agent that shipped a salted alert while alive is still a detection —
// never suppressed into 'unknown'.
func TestWazuhDetectedEvenWhenAgentNowStale(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_stale.json")), // active but keepalive predates the window end
		search: jsonResp(http.StatusOK, fixture(t, "search_salt_hit.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, testSalt)

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if ans.Status != QueryAnswered {
		t.Fatalf("status = %q, want answered — a found alert is valid regardless of current liveness", ans.Status)
	}
	if got := Adjudicate(q, ans, err).Verdict; got != VerdictDetected {
		t.Fatalf("verdict = %q, want detected", got)
	}
}

// 5 (connector side). The ONLY valid Wazuh miss path: manager auth OK, agent
// active+fresh, indexer reachable, window covers the attempt, and the search
// returned ZERO alerts. Adjudicate yields missed; the DB CHECK (exercised in
// detection_results_pg_test.go) is the independent third layer.
func TestWazuhLegitimateMiss(t *testing.T) {
	doer := &fakeDoer{
		t:      t,
		auth:   authOK(t),
		agents: jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")),
		search: jsonResp(http.StatusOK, fixture(t, "search_empty.json")),
	}
	w := newTestWazuh(doer)
	q := testQuery(true, testSalt)

	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if ans.Status != QueryAnswered {
		t.Fatalf("status = %q, want answered — this is the one path a miss is permitted", ans.Status)
	}
	if len(ans.Alerts) != 0 {
		t.Fatalf("alerts = %d, want 0", len(ans.Alerts))
	}
	res := Adjudicate(q, ans, err)
	if res.Verdict != VerdictMissed {
		t.Fatalf("verdict = %q, want missed", res.Verdict)
	}
}

// The credential resolver fails closed: a nil Vault client (unconfigured)
// yields unreachable, never an anonymous query with a confident wrong answer.
func TestWazuhFailsClosedWithoutCredentials(t *testing.T) {
	w := &Wazuh{
		secrets: stubResolver{err: errors.New("detection: no wazuh credential in vault: vault not configured")},
		doer: &fakeDoer{
			t: t,
			auth: func(*http.Request) (*http.Response, error) {
				t.Fatal("must not call Wazuh without credentials")
				return nil, nil
			},
			agents: func(*http.Request) (*http.Response, error) { return nil, nil },
			search: func(*http.Request) (*http.Response, error) { return nil, nil },
		},
	}
	q := testQuery(true, testSalt)
	ans, err := mustQuery(t, w, q)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if ans.Status != QueryUnreachable {
		t.Fatalf("status = %q, want unreachable", ans.Status)
	}
	if got := Adjudicate(q, ans, err).Verdict; got != VerdictUnknown {
		t.Fatalf("verdict = %q, want unknown", got)
	}
}

// Name is the recorded source, and it is the constant migration 0031/the store
// expect.
func TestWazuhName(t *testing.T) {
	if (&Wazuh{}).Name() != SourceWazuh {
		t.Fatalf("Name() = %q, want %q", (&Wazuh{}).Name(), SourceWazuh)
	}
}

// hostFromAsset extracts the agent host from the shapes attempts actually carry.
func TestHostFromAsset(t *testing.T) {
	cases := map[string]string{
		"10.0.40.10:445":          "10.0.40.10",
		"10.0.40.10":              "10.0.40.10",
		"http://dvwa.local/path":  "dvwa.local",
		"https://10.0.0.5:8443/x": "10.0.0.5",
		"[2001:db8::1]:443":       "2001:db8::1",
		"2001:db8::1":             "2001:db8::1",
		"dvwa.local":              "dvwa.local",
	}
	for in, want := range cases {
		if got := hostFromAsset(in); got != want {
			t.Errorf("hostFromAsset(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestManualName(t *testing.T) {
	if got := (Manual{}).Name(); got != SourceManual {
		t.Errorf("Name() = %q, want %q", got, SourceManual)
	}
}

func TestNewWazuhWiresDependencies(t *testing.T) {
	s := NewSecrets()
	d := &fakeDoer{t: t}
	w := NewWazuh(s, d)
	if w.secrets != credsResolver(s) || w.doer != httpDoer(d) {
		t.Errorf("NewWazuh did not retain its dependencies: %+v", w)
	}
}

// queryWith runs a full Query where each stage is a canned response.
func queryWith(t *testing.T, creds WazuhCreds, auth, agents, search respFn) Answer {
	t.Helper()
	doer := &fakeDoer{t: t, auth: auth, agents: agents, search: search}
	w := &Wazuh{secrets: stubResolver{creds: creds}, doer: doer}
	ans, err := w.Query(context.Background(), testQuery(true, testSalt))
	if err != nil {
		t.Fatalf("Query returned an error; failures must surface in the Answer: %v", err)
	}
	return ans
}

func TestWazuhStageFailuresAreUnreachable(t *testing.T) {
	agentOK := jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json"))
	never := func(*http.Request) (*http.Response, error) { t.Fatal("stage must not be reached"); return nil, nil }
	token := textResp([]byte("jwt-token"))

	cases := []struct {
		name                 string
		creds                WazuhCreds
		auth, agents, search respFn
		wantErr              string
	}{
		{"auth 403", okCreds(), jsonResp(http.StatusForbidden, nil), never, never, "manager auth rejected (status 403)"},
		{"auth 500", okCreds(), jsonResp(http.StatusInternalServerError, nil), never, never, "manager auth returned status 500"},
		{"auth empty token", okCreds(), textResp([]byte("  \n")), never, never, "empty token"},
		{"auth json bad", okCreds(), textResp([]byte("{not json")), never, never, "unrecognised token body"},
		{"auth json no token", okCreds(), textResp([]byte(`{"data":{"token":" "}}`)), never, never, "unrecognised token body"},
		{"auth bad url", func() WazuhCreds { c := okCreds(); c.ManagerURL = "https://mgr\x7f.example.com"; return c }(), never, never, never, "wazuh manager unreachable"},
		{"agents 500", okCreds(), token, jsonResp(http.StatusInternalServerError, nil), never, "agents query returned status 500"},
		{"agents malformed", okCreds(), token, jsonResp(http.StatusOK, []byte("{")), never, "decode agents response"},
		{"agents transport", okCreds(), token, transportErr("boom"), never, "agent resolution failed: boom"},
		{"search 500", okCreds(), token, agentOK, jsonResp(http.StatusInternalServerError, nil), "indexer search returned status 500"},
		{"search malformed", okCreds(), token, agentOK, jsonResp(http.StatusOK, []byte("[")), "decode search response"},
		{"search transport", okCreds(), token, agentOK, transportErr("indexer down"), "indexer search failed: indexer down"},
		{"search bad url", func() WazuhCreds { c := okCreds(); c.IndexerURL = "https://idx\x7f.example.com"; return c }(), token, agentOK, never, "indexer search failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ans := queryWith(t, tc.creds, tc.auth, tc.agents, tc.search)
			if ans.Status != QueryUnreachable {
				t.Fatalf("status = %q, want unreachable", ans.Status)
			}
			if !strings.Contains(ans.Err, tc.wantErr) {
				t.Errorf("err = %q, want it to contain %q", ans.Err, tc.wantErr)
			}
			if strings.Contains(ans.Err, mgrSecret) || strings.Contains(ans.Err, idxSecret) {
				t.Errorf("credential leaked into error: %q", ans.Err)
			}
		})
	}
}

func TestWazuhAuthUnwrapsJSONToken(t *testing.T) {
	var gotBearer string
	doer := &fakeDoer{
		t:    t,
		auth: textResp([]byte(`{"data":{"token":" wrapped-jwt "}}`)),
		agents: func(r *http.Request) (*http.Response, error) {
			gotBearer = r.Header.Get("Authorization")
			return jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json"))(r)
		},
		search: jsonResp(http.StatusOK, fixture(t, "search_empty.json")),
	}
	ans, err := newTestWazuh(doer).Query(context.Background(), testQuery(true, testSalt))
	if err != nil || ans.Status != QueryAnswered {
		t.Fatalf("answer = %+v, err = %v", ans, err)
	}
	if gotBearer != "Bearer wrapped-jwt" {
		t.Errorf("bearer = %q, want the unwrapped token", gotBearer)
	}
}

func TestWazuhNoAssetHostIsUnreachable(t *testing.T) {
	doer := &fakeDoer{t: t, auth: textResp([]byte("jwt")),
		agents: func(*http.Request) (*http.Response, error) { t.Fatal("must not query agents"); return nil, nil }}
	q := testQuery(true, testSalt)
	q.Asset = "  "
	ans, err := newTestWazuh(doer).Query(context.Background(), q)
	if err != nil || ans.Status != QueryUnreachable || !strings.Contains(ans.Err, "no resolvable host") {
		t.Errorf("answer = %+v, err = %v", ans, err)
	}
}

func TestWazuhNoAgentIsUnreachable(t *testing.T) {
	ans := queryWith(t, okCreds(), textResp([]byte("jwt")),
		jsonResp(http.StatusOK, fixture(t, "agents_none.json")), nil)
	if ans.Status != QueryUnreachable || !strings.Contains(ans.Err, "no wazuh agent on 10.0.40.10") {
		t.Errorf("answer = %+v", ans)
	}
}

func TestWazuhContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached the server despite a cancelled context")
	}))
	defer srv.Close()
	creds := okCreds()
	creds.ManagerURL, creds.IndexerURL = srv.URL, srv.URL
	w := &Wazuh{secrets: stubResolver{creds: creds}, doer: srv.Client()}
	ans, err := w.Query(ctx, testQuery(true, testSalt))
	if err != nil || ans.Status != QueryUnreachable || !strings.Contains(ans.Err, "context canceled") {
		t.Errorf("answer = %+v, err = %v", ans, err)
	}
}

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("stream broke") }
func (errBody) Close() error             { return nil }

func TestWazuhBodyReadErrorIsUnreachable(t *testing.T) {
	broken := func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: errBody{}, Header: make(http.Header)}, nil
	}
	ans := queryWith(t, okCreds(), broken, nil, nil)
	if ans.Status != QueryUnreachable || !strings.Contains(ans.Err, "read response body: stream broke") {
		t.Errorf("answer = %+v", ans)
	}
}

func TestWazuhEmptyWindowAgentGate(t *testing.T) {
	agent := func(status, keepAlive, disconnected string) []byte {
		return []byte(`{"data":{"total_affected_items":1,"affected_items":[{"id":"001","status":"` + status +
			`","lastKeepAlive":"` + keepAlive + `","disconnection_time":"` + disconnected + `"}]}}`)
	}
	cases := []struct {
		name, body, want string
	}{
		{"disconnected inside window", string(agent("active", "2026-09-06T12:10:00Z", "2026-09-06T12:02:00Z")), "disconnected at"},
		{"unparseable keepalive", string(agent("active", "garbage", "")), "unparseable lastKeepAlive"},
		{"disconnected before window", string(agent("active", "2026-09-06T12:10:00Z", "2026-09-06T11:00:00Z")), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ans := queryWith(t, okCreds(), textResp([]byte("jwt")),
				jsonResp(http.StatusOK, []byte(tc.body)), jsonResp(http.StatusOK, fixture(t, "search_empty.json")))
			if tc.want == "" {
				if ans.Status != QueryAnswered {
					t.Fatalf("status = %q (%s), want answered", ans.Status, ans.Err)
				}
				return
			}
			if ans.Status != QueryUnreachable || !strings.Contains(ans.Err, tc.want) {
				t.Errorf("answer = %+v, want unreachable containing %q", ans, tc.want)
			}
		})
	}
}

func TestWazuhIgnoresUnparseableAlertSource(t *testing.T) {
	search := []byte(`{"_shards":{"total":1,"successful":1,"failed":0},"hits":{"hits":[{"_id":"a1","_source":"not-an-object"}]}}`)
	ans := queryWith(t, okCreds(), textResp([]byte("jwt")),
		jsonResp(http.StatusOK, fixture(t, "agents_active_fresh.json")), jsonResp(http.StatusOK, search))
	if ans.Status != QueryAnswered || len(ans.Alerts) != 1 {
		t.Fatalf("answer = %+v", ans)
	}
	a := ans.Alerts[0]
	if a.Ref != "a1" || a.Exact || !a.ObservedAt.IsZero() || a.Severity != "0" {
		t.Errorf("alert = %+v", a)
	}
}

func TestClientFor(t *testing.T) {
	manager := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	indexer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(manager.Close)
	t.Cleanup(indexer.Close)
	w := (&Wazuh{}).WithEgress(nil)

	if _, err := w.clientFor(WazuhCreds{ManagerURL: manager.URL, CACert: "not pem"}); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Errorf("bad CA err = %v", err)
	}
	if _, err := w.clientFor(WazuhCreds{ManagerURL: "ftp://siem.example.com"}); err == nil {
		t.Error("a manager URL that is not http(s) must be refused")
	}
	get := func(d httpDoer, u string) error {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		resp, err := d.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	// Both servers present httptest's self-signed certificate.
	verified, err := w.clientFor(WazuhCreds{ManagerURL: manager.URL})
	if err != nil {
		t.Fatal(err)
	}
	if get(verified, manager.URL) == nil {
		t.Error("without a CA or the insecure opt-in, a self-signed SIEM must not be trusted")
	}
	insecure, err := w.clientFor(WazuhCreds{ManagerURL: manager.URL, IndexerURL: indexer.URL, TLSInsecure: true, CACert: "ignored when insecure"})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{manager.URL, indexer.URL} {
		if err := get(insecure, u); err != nil {
			t.Errorf("the operator's insecure opt-in must reach %s: %v", u, err)
		}
	}
	if err := get(insecure, "https://elsewhere.example.com/"); err == nil {
		t.Error("the SIEM client must reach only the manager and the indexer")
	}

	injected := &fakeDoer{t: t}
	if d, _ := (&Wazuh{doer: injected}).clientFor(WazuhCreds{CACert: "ignored"}); d != httpDoer(injected) {
		t.Error("an injected doer must be used as-is")
	}
}

// End to end over real TLS, trusting the server through the CA setting.
func TestWazuhOverTLSWithCACert(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/security/user/authenticate", func(rw http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "api-user" || p != "manager-pass" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = rw.Write([]byte("tls-jwt"))
	})
	mux.HandleFunc("/agents", func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tls-jwt" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = rw.Write(fixture(t, "agents_active_fresh.json"))
	})
	mux.HandleFunc("/wazuh-alerts-*/_search", func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(fixture(t, "search_empty.json"))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	pemCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	setWazuhEnv(t)
	t.Setenv("WAZUH_MANAGER_URL", srv.URL)
	t.Setenv("WAZUH_INDEXER_URL", srv.URL)
	t.Setenv("WAZUH_MANAGER_USER", "api-user")
	t.Setenv("WAZUH_CA_CERT", pemCert)

	w := NewWazuh(NewSecrets(), nil)
	ans, err := w.Query(context.Background(), testQuery(true, testSalt))
	if err != nil || ans.Status != QueryAnswered {
		t.Fatalf("trusted CA: answer = %+v, err = %v", ans, err)
	}

	t.Setenv("WAZUH_CA_CERT", "")
	ans, _ = w.Query(context.Background(), testQuery(true, testSalt))
	if ans.Status != QueryUnreachable {
		t.Errorf("untrusted cert must be unreachable, got %+v", ans)
	}

	t.Setenv("WAZUH_TLS_INSECURE", "true")
	ans, _ = w.Query(context.Background(), testQuery(true, testSalt))
	if ans.Status != QueryAnswered {
		t.Errorf("insecure: answer = %+v", ans)
	}

	t.Setenv("WAZUH_TLS_INSECURE", "")
	t.Setenv("WAZUH_CA_CERT", "garbage")
	ans, _ = w.Query(context.Background(), testQuery(true, testSalt))
	if ans.Status != QueryUnreachable || !strings.Contains(ans.Err, "tls setup failed") {
		t.Errorf("bad CA: answer = %+v", ans)
	}
}

func TestHostFromAssetEdgeCases(t *testing.T) {
	cases := map[string]string{
		"":                       "",
		"   ":                    "",
		"[::1":                   "[::1",
		"[2001:db8::1]":          "2001:db8::1",
		"  host.example.com:22 ": "host.example.com",
	}
	for in, want := range cases {
		if got := hostFromAsset(in); got != want {
			t.Errorf("hostFromAsset(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseWazuhTime(t *testing.T) {
	want := time.Date(2026, 9, 6, 12, 0, 0, 500, time.UTC)
	for _, in := range []string{" 2026-09-06T12:00:00.0000005Z ", "2026-09-06T12:00:00.0000005+00:00"} {
		if got := parseWazuhTime(in); !got.Equal(want) {
			t.Errorf("parseWazuhTime(%q) = %v", in, got)
		}
	}
	if !parseWazuhTime("2026-09-06T12:00:00Z").Equal(time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)) {
		t.Error("RFC3339 without fraction not parsed")
	}
	for _, in := range []string{"", "yesterday"} {
		if !parseWazuhTime(in).IsZero() {
			t.Errorf("parseWazuhTime(%q) should be zero", in)
		}
	}
}
