package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

func TestApprovalsAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "inbox", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewApprovals(pool)
	h := New(Deps{Approvals: store}).Handler()
	gate := execgate.OperatorApproval{Gate: store, Timeout: 30 * time.Second, Poll: 10 * time.Millisecond}

	// hold runs a held action in the background, as the gate does.
	hold := func(tool string) <-chan execgate.ApprovalOutcome {
		done := make(chan execgate.ApprovalOutcome, 1)
		go func() {
			done <- gate.Hold(ctx, execgate.ApprovalAsk{EngagementID: eng.ID, Tool: tool, Rule: "intercept_ask", Reason: "an ask rule matched"})
		}()
		return done
	}
	pending := func() pgdb.ApprovalRequest {
		t.Helper()
		return awaitInbox(t, func() (pgdb.ApprovalRequest, bool) {
			var page struct {
				Items []pgdb.ApprovalRequest `json:"items"`
			}
			rec := get(h, "/api/approvals?status=pending&engagement_id="+strconv.FormatInt(eng.ID, 10))
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil {
				t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
			}
			if len(page.Items) == 1 {
				return page.Items[0], true
			}
			return pgdb.ApprovalRequest{}, false
		})
	}
	decide := func(id int64, body string) int {
		return call(h, http.MethodPost, "/api/approvals/"+strconv.FormatInt(id, 10)+"/decision", body).Code
	}

	// Approved through REST: the held action runs.
	done := hold("sqlmap")
	req := pending()
	if req.Rule != "intercept_ask" || req.ToolName != "sqlmap" {
		t.Errorf("pending request = %+v", req)
	}
	for body, want := range map[string]int{
		`{`:                                  http.StatusBadRequest,
		`{"decided_by":"alice"}`:             http.StatusBadRequest,
		`{"approved":true}`:                  http.StatusBadRequest,
		`{"approved":true,"decided_by":" "}`: http.StatusBadRequest,
	} {
		if code := decide(req.ID, body); code != want {
			t.Errorf("decide %s = %d, want %d", body, code, want)
		}
	}
	if code := decide(req.ID, `{"approved":true,"decided_by":"alice","note":"in scope"}`); code != http.StatusOK {
		t.Fatalf("approve = %d", code)
	}
	if o := <-done; !o.Approved() || o.Request.DecidedBy != "alice" {
		t.Fatalf("after approval the held action got %+v", o)
	}
	if code := decide(req.ID, `{"approved":false,"decided_by":"bob"}`); code != http.StatusConflict {
		t.Errorf("deciding twice = %d, want 409", code)
	}
	if got := mustOK[pgdb.ApprovalRequest](t, h, "/api/approvals/"+strconv.FormatInt(req.ID, 10)); got.Status != pgdb.ApprovalApproved || got.DecisionNote != "in scope" {
		t.Errorf("GET after approval = %+v", got)
	}

	// Denied through REST: the held action is refused with the note.
	done = hold("hydra")
	req = pending()
	if code := decide(req.ID, `{"approved":false,"decided_by":"alice","note":"not in this window"}`); code != http.StatusOK {
		t.Fatalf("deny = %d", code)
	}
	if o := <-done; o.Approved() || o.Kind != execgate.OutcomeDenied || o.Refusal() != "the operator denied approval request #"+strconv.FormatInt(req.ID, 10)+" (not in this window)" {
		t.Fatalf("after denial the held action got %+v / %q", o, o.Refusal())
	}

	// Past its deadline: a decision is refused and the request expires.
	late, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "exec", Reason: "r", ExpiresAt: time.Now().Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if code := decide(late.ID, `{"approved":true,"decided_by":"alice"}`); code != http.StatusConflict {
		t.Errorf("deciding an expired request = %d, want 409", code)
	}
	if got, _ := store.Get(ctx, late.ID); got.Status != pgdb.ApprovalExpired {
		t.Errorf("late request = %s, want expired", got.Status)
	}

	if list := mustOK[map[string][]pgdb.ApprovalRequest](t, h, "/api/approvals"); len(list["items"]) != 3 {
		t.Errorf("all approvals = %d, want 3", len(list["items"]))
	}
	for path, want := range map[string]int{
		"/api/approvals?status=maybe":    http.StatusBadRequest,
		"/api/approvals?engagement_id=x": http.StatusBadRequest,
		"/api/approvals/x":               http.StatusBadRequest,
		"/api/approvals/999999":          http.StatusNotFound,
	} {
		if code := get(h, path).Code; code != want {
			t.Errorf("GET %s = %d, want %d", path, code, want)
		}
	}
	if code := decide(999999, `{"approved":true,"decided_by":"alice"}`); code != http.StatusNotFound {
		t.Errorf("deciding an unknown request = %d, want 404", code)
	}
	if code := call(h, http.MethodPost, "/api/approvals/x/decision", `{}`).Code; code != http.StatusBadRequest {
		t.Errorf("decision bad id = %d", code)
	}
}

func TestApprovalsAPIWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, rec := range []int{
		get(h, "/api/approvals").Code,
		get(h, "/api/approvals/1").Code,
		call(h, http.MethodPost, "/api/approvals/1/decision", `{"approved":true,"decided_by":"a"}`).Code,
	} {
		if rec != http.StatusServiceUnavailable {
			t.Errorf("without Postgres = %d, want 503", rec)
		}
	}
}

func TestApprovalsSignedDecisionAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "signed-inbox", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewApprovals(pool)
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	h := New(Deps{Approvals: store, RequireOperatorSignature: true}).Handler()
	gate := execgate.OperatorApproval{Gate: store, Timeout: 30 * time.Second, Poll: 10 * time.Millisecond}

	done := make(chan execgate.ApprovalOutcome, 1)
	go func() {
		done <- gate.Hold(ctx, execgate.ApprovalAsk{EngagementID: eng.ID, Tool: "metasploit", Rule: "requires_approval", Reason: "high risk",
			Args: map[string]any{"argv": []string{"exploit/multi/http/example"}}})
	}()
	req := awaitInbox(t, func() (pgdb.ApprovalRequest, bool) {
		list, err := store.List(ctx, pgdb.ApprovalPending, eng.ID, 1)
		if err == nil && len(list) == 1 {
			return list[0], true
		}
		return pgdb.ApprovalRequest{}, false
	})
	base := "/api/approvals/" + strconv.FormatInt(req.ID, 10) + "/decision"

	if code := call(h, http.MethodPost, base, `{"approved":true,"decided_by":"alice"}`).Code; code != http.StatusForbidden {
		t.Errorf("typed decision under REQUIRE_OPERATOR_SIGNATURE = %d, want 403", code)
	}
	for body, want := range map[string]int{`{`: http.StatusBadRequest, `{"note":"x"}`: http.StatusBadRequest,
		`{"operator":"bob","key_id":"` + keyID + `","approved":true}`: http.StatusForbidden} {
		if code := call(h, http.MethodPost, base+"/prepare", body).Code; code != want {
			t.Errorf("prepare %s = %d, want %d", body, code, want)
		}
	}
	rec := call(h, http.MethodPost, base+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","approved":true,"note":"module is on the plan"}`)
	var p map[string]string
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &p) != nil || p["summary"] == "" {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body.String())
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env := signofftest.Sign(t, priv, stmt)
	both, _ := json.Marshal(map[string]any{"envelope": env, "decided_by": "alice"})
	if code := call(h, http.MethodPost, base, string(both)).Code; code != http.StatusBadRequest {
		t.Errorf("envelope and decided_by together = %d, want 400", code)
	}
	signed, _ := json.Marshal(map[string]any{"envelope": env})
	rec = call(h, http.MethodPost, base, string(signed))
	var decided pgdb.ApprovalRequest
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &decided) != nil ||
		decided.Assurance != pgdb.AssuranceSigned || decided.DecidedBy != "alice" || decided.DecisionNote != "module is on the plan" {
		t.Fatalf("signed decision = %d %s", rec.Code, rec.Body.String())
	}
	if o := <-done; !o.Approved() {
		t.Fatalf("the held action got %+v after a signed approval", o)
	}
	if code := call(h, http.MethodPost, base, string(signed)).Code; code != http.StatusConflict {
		t.Errorf("replaying the signed decision = %d, want 409", code)
	}
	if code := call(h, http.MethodPost, base+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","approved":true}`).Code; code != http.StatusConflict {
		t.Errorf("preparing a decided request = %d, want 409", code)
	}
	if code := call(h, http.MethodPost, "/api/approvals/x/decision/prepare", `{}`).Code; code != http.StatusBadRequest {
		t.Errorf("prepare bad id = %d", code)
	}
	if code := call(New(Deps{}).Handler(), http.MethodPost, base+"/prepare", `{"approved":true}`).Code; code != http.StatusServiceUnavailable {
		t.Errorf("prepare without Postgres = %d", code)
	}
	if code := call(New(Deps{}).Handler(), http.MethodPost, base, string(signed)).Code; code != http.StatusServiceUnavailable {
		t.Errorf("signed decision without Postgres = %d", code)
	}
}

// awaitInbox polls until a held action reaches the inbox. The deadline is
// generous: the hold is made by another goroutine, and a loaded CI runner can
// take seconds to schedule it.
func awaitInbox(t *testing.T, poll func() (pgdb.ApprovalRequest, bool)) pgdb.ApprovalRequest {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if req, ok := poll(); ok {
			return req
		}
	}
	t.Fatal("the held action never reached the inbox")
	return pgdb.ApprovalRequest{}
}
