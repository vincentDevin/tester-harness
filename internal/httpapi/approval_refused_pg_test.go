package httpapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func TestRefusedSignedDecisionIsAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "refused", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewApprovals(pool)
	req, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "nmap", Reason: "held", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemBusWithDrain(nil, 8, events.DrainConfig{}, zap.NewNop())
	h := New(Deps{Approvals: store, Bus: bus}).Handler()
	env := `{"payloadType":"` + attest.PayloadType + `","payload":"` + base64.StdEncoding.EncodeToString([]byte(`{"not":"a statement"}`)) +
		`","signatures":[{"keyid":"unknown","sig":"AAAA"}]}`
	rec := call(h, http.MethodPost, "/api/approvals/"+strconv.FormatInt(req.ID, 10)+"/decision", `{"envelope":`+env+`}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("decision = %d %s, want 403", rec.Code, rec.Body)
	}
	ev := bus.Recent(events.Filter{Type: events.TypeApprovalDecisionRefused})
	if len(ev) != 1 || ev[0].Payload[events.PayloadApprovalID] != req.ID || ev[0].Source != events.SourceOperator {
		t.Errorf("approval_decision_refused = %+v", ev)
	}
}
