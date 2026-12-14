package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDeviationsLedger(t *testing.T) {
	t.Parallel()
	f := newApprovalSignFixture(t)
	ctx := context.Background()
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]},
		"deviation":{"tools":"ask","max_approved":2}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
		t.Fatal(err)
	}
	cur, err := f.roes.Current(ctx, f.eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	create := func(deviation string) ApprovalRequest {
		t.Helper()
		req, err := f.store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "hydra", Reason: "no rule decided it",
			Rule: "intercept_ask", RoEID: cur.ID, Deviation: deviation, Args: map[string]any{"argv": []string{"ssh://app.example.com"}},
			ExpiresAt: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	tool, planned, refused := create("tool"), create(""), create("tool")
	if tool.Deviation != "tool" || planned.Deviation != "" {
		t.Fatalf("stored categories = %q, %q", tool.Deviation, planned.Deviation)
	}
	for _, d := range []struct {
		id int64
		ok bool
	}{{tool.ID, true}, {planned.ID, true}, {refused.ID, false}} {
		if _, err := f.store.Decide(ctx, d.id, d.ok, "alice", ""); err != nil {
			t.Fatal(err)
		}
	}
	dev := NewDeviations(f.pool)
	n, p, err := dev.Budget(ctx, cur.ID)
	if err != nil || n != 1 || p.MaxApproved != 2 {
		t.Errorf("budget = %d of %d, %v; want 1 of 2 (an on-script or denied approval is not a deviation)", n, p.MaxApproved, err)
	}
	if list, err := dev.ForEngagement(ctx, f.eng.ID); err != nil || len(list) != 1 || list[0].ID != tool.ID || list[0].Deviation != "tool" {
		t.Errorf("ForEngagement = %+v, %v", list, err)
	}
	if NewDeviationsFor(f.roes) == nil || NewDeviationsFor(nil) != nil || NewDeviations(nil) != nil {
		t.Error("constructors")
	}
	if _, err := dev.Policy(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("policy of an unknown RoE = %v", err)
	}
	if _, _, err := dev.Budget(ctx, 1<<40); err == nil {
		t.Error("budget of an unknown RoE")
	}
	var none *Deviations
	if _, err := none.Policy(ctx, cur.ID); err == nil {
		t.Error("nil Policy")
	}
	if _, err := none.Approved(ctx, cur.ID); err == nil {
		t.Error("nil Approved")
	}
	if _, err := none.ForEngagement(ctx, f.eng.ID); err == nil {
		t.Error("nil ForEngagement")
	}

	// A signed decision on a deviation names its category.
	pending := create("tool")
	pd, err := f.store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: pending.ID, Operator: "alice", KeyID: f.keyID, Approved: true})
	if err != nil || !strings.Contains(string(pd.Canonical), `"deviation":"tool"`) {
		t.Errorf("prepared statement = %s, %v", pd.Canonical, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.roe_documents SET document = '{"scope":"x"}' WHERE id = $1`, cur.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := dev.Policy(ctx, cur.ID); err == nil {
		t.Error("an unreadable RoE document gave a policy")
	}
}
