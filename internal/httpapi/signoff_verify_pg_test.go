package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/signoff"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

type auditView struct {
	Intact   bool `json:"intact"`
	Break    *pgdb.ChainBreak
	Signoffs *pgdb.SignoffsVerification `json:"signoffs"`
}

func TestSignoffVerifyAndAuditAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "verify", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes, acts := pgdb.NewRoEs(pool), pgdb.NewActivityEvents(pool)
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	seal := func(ev pgdb.ActivityEventInsert) {
		t.Helper()
		if err := acts.Insert(ctx, ev); err != nil {
			t.Fatal(err)
		}
		if _, err := acts.SealChain(ctx, 0); err != nil {
			t.Fatal(err)
		}
	}
	seal(pgdb.ActivityEventInsert{EventType: events.TypeEngagementStarted, Source: events.SourceOperator, EngagementID: eng.ID})
	h := New(Deps{
		RoEs: roes, Signoffs: pgdb.NewSignoffs(pool), Activity: acts,
		RoESigner: signoff.New(roes, noSessions{}, nil, nil, signoff.Policy{}, nil),
	}).Handler()

	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10) + "/roe"
	rec := postJSON(t, h, base+"/signoff/prepare", map[string]string{"operator": "alice", "key_id": keyID, "attestation": "reviewed"})
	var p map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	rec = postJSON(t, h, base+"/sign", map[string]any{"envelope": signofftest.Sign(t, priv, stmt)})
	var signed struct {
		RoE     pgdb.RoEDocument `json:"roe"`
		Signoff *pgdb.Signoff    `json:"signoff"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &signed) != nil || signed.Signoff == nil {
		t.Fatalf("sign = %d %s", rec.Code, rec.Body.String())
	}
	verifyPath := "/api/signoffs/" + strconv.FormatInt(signed.Signoff.ID, 10) + "/verify"

	// An action under the signed RoE, sealed into the chain.
	seal(pgdb.ActivityEventInsert{
		EventType: events.TypeToolCall, Source: events.SourceAgent, EngagementID: eng.ID, ToolName: "nmap", Status: "completed",
		Payload: map[string]any{events.PayloadRoEID: signed.RoE.ID, events.PayloadSignoffID: signed.Signoff.ID},
	})

	if v := mustOK[pgdb.SignoffVerification](t, h, verifyPath); !v.Valid || len(v.Checks) != 7 {
		t.Fatalf("verify = %+v", v)
	}
	audit := mustOK[auditView](t, h, "/api/audit/verify")
	if !audit.Intact || audit.Signoffs == nil || !audit.Signoffs.Valid || audit.Signoffs.Checked != 1 {
		t.Fatalf("audit = %+v (signoffs %+v)", audit, audit.Signoffs)
	}

	// Alter the signed RoE: its sign-off check names the subject.
	if _, err := pool.Exec(ctx, `UPDATE harness.roe_documents SET narrative = 'widened' WHERE id = $1`, signed.RoE.ID); err != nil {
		t.Fatal(err)
	}
	if v := mustOK[pgdb.SignoffVerification](t, h, verifyPath); v.Valid || len(v.Failed()) != 1 || v.Failed()[0] != pgdb.CheckSubject {
		t.Errorf("verify after altering the RoE = %v", v.Failed())
	}
	audit = mustOK[auditView](t, h, "/api/audit/verify")
	if !audit.Intact || audit.Signoffs.Valid || len(audit.Signoffs.Invalid) != 1 || audit.Signoffs.Invalid[0].Failed[0] != pgdb.CheckSubject {
		t.Errorf("audit after altering the RoE = %+v", audit.Signoffs)
	}

	// Alter the sealed action row's sign-off reference: the chain breaks there.
	if _, err := pool.Exec(ctx, `UPDATE harness.activity_events SET payload = jsonb_set(payload, '{signoff_id}', '0')
		WHERE event_type = $1`, events.TypeToolCall); err != nil {
		t.Fatal(err)
	}
	if audit = mustOK[auditView](t, h, "/api/audit/verify"); audit.Intact || audit.Break == nil {
		t.Errorf("audit after altering a sealed action = %+v", audit)
	}

	if rec := get(h, "/api/signoffs/999999/verify"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown sign-off = %d, want 404", rec.Code)
	}
	if rec := get(h, "/api/signoffs/x/verify"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad id = %d, want 400", rec.Code)
	}
}

func TestSignoffVerifyWithoutPostgres(t *testing.T) {
	if rec := get(New(Deps{}).Handler(), "/api/signoffs/1/verify"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("verify = %d, want 503", rec.Code)
	}
}
