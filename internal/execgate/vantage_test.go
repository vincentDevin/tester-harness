package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/vantage"
)

type fakeVantageLookup struct {
	arts      []vantage.Artifact
	findErr   error
	useErr    error
	uses      []vantage.Use
	findCalls int
}

func (f *fakeVantageLookup) FindByDigests(_ context.Context, engagementID int64, digests []string) ([]vantage.Artifact, error) {
	f.findCalls++
	if f.findErr != nil {
		return nil, f.findErr
	}
	want := map[string]bool{}
	for _, d := range digests {
		want[d] = true
	}
	var out []vantage.Artifact
	for _, a := range f.arts {
		if a.EngagementID == engagementID && want[a.Digest] {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeVantageLookup) RecordUse(_ context.Context, use vantage.Use) error {
	if f.useErr != nil {
		return f.useErr
	}
	f.uses = append(f.uses, use)
	return nil
}

func vantageCtx(v string, scope sandbox.Scope) context.Context {
	b := sandbox.NewBinding()
	b.Bind(7, "", "198.51.100.7", scope)
	ctx := sandbox.WithBinder(context.Background(), b)
	return sandbox.WithConfig(ctx, sandbox.Config{Zone: v})
}

func TestCrossVantageReuseNeedsOperatorApprovalAndIsRecorded(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	const secret = "hunter2"
	store := &fakeVantageLookup{arts: []vantage.Artifact{{
		ID: 9, EngagementID: 7, Kind: vantage.KindCredential, Label: "app login",
		Digest: vantage.Digest(secret), Vantage: "kl",
	}}}
	e.SetVantageArtifacts(store)
	gate := newFakeGate()
	e.SetApprovals(OperatorApproval{Gate: gate})
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}

	// Same vantage: no approval, no cross-vantage use event.
	res, err := e.ExecuteTool(vantageCtx("kl", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": secret})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("same-vantage call = %+v, %v", res, err)
	}
	if len(store.uses) != 0 || len(gate.requests()) != 0 {
		t.Errorf("same-vantage call held or recorded use: uses=%+v reqs=%+v", store.uses, gate.requests())
	}

	// Another vantage, unanswered -> refusal and no execution.
	res, err = e.ExecuteTool(vantageCtx("la", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": secret})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, RuleCrossVantageReuse) {
		t.Fatalf("cross-vantage unapproved = %+v, %v; want %s refusal", res, err, RuleCrossVantageReuse)
	}
	reqs := gate.requests()
	if len(reqs) != 1 || reqs[0].EngagementID != 7 || reqs[0].ToolName != "pinger" || !strings.Contains(reqs[0].Reason, "vantage kl") ||
		!strings.Contains(reqs[0].Reason, "vantage la") || strings.Contains(reqs[0].Reason, secret) {
		t.Errorf("approval request = %+v", reqs)
	}
	if len(store.uses) != 1 || store.uses[0].Approved || store.uses[0].ToVantage != "la" || store.uses[0].FromVantage != "kl" {
		t.Errorf("refused use record = %+v", store.uses)
	}

	// Operator approves: the call runs and the approved use is recorded with
	// the approval id.
	store.uses = nil
	gate.decide = func(int64) (bool, string) { return true, "one-off" }
	res, err = e.ExecuteTool(vantageCtx("la", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": secret})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("approved cross-vantage call = %+v, %v", res, err)
	}
	if len(store.uses) != 1 || !store.uses[0].Approved || store.uses[0].ApprovalID == nil || *store.uses[0].ApprovalID != 2 ||
		store.uses[0].ArtifactID != 9 || store.uses[0].Tool != "pinger" || store.uses[0].Kind != vantage.KindCredential {
		t.Errorf("approved use record = %+v", store.uses)
	}

	// The shell path applies the same gate: a credential in a command line is
	// refused cross-vantage and allowed only with approval.
	store.uses = nil
	// Use a fresh gate without a decision.
	e.SetApprovals(OperatorApproval{Gate: newFakeGate()})
	blocked := e.gateCommand(vantageCtx("la", sandbox.Scope{}), "exec", "curl -H 'Authorization: Bearer "+secret+"' http://198.51.100.7/")
	if blocked == nil || !blocked.IsError || !strings.Contains(blocked.Content[0].Text, RuleCrossVantageReuse) {
		t.Errorf("cross-vantage shell command = %+v, want %s refusal", blocked, RuleCrossVantageReuse)
	}
	store.uses = nil
	gate2 := newFakeGate()
	gate2.decide = func(int64) (bool, string) { return true, "" }
	e.SetApprovals(OperatorApproval{Gate: gate2})
	blocked = e.gateCommand(vantageCtx("la", sandbox.Scope{}), "exec", "curl -H 'Authorization: Bearer "+secret+"' http://198.51.100.7/")
	if blocked != nil {
		t.Errorf("approved cross-vantage shell command = %+v, want allowed", blocked)
	}
	if len(store.uses) != 1 || !store.uses[0].Approved || store.uses[0].Tool != "exec" {
		t.Errorf("shell approved use = %+v", store.uses)
	}
}

func TestVantageGateFailsClosedWhenLedgerOrRecordFails(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	store := &fakeVantageLookup{arts: []vantage.Artifact{{
		ID: 9, EngagementID: 7, Kind: vantage.KindCapabilityURL, Digest: vantage.Digest("cap-secret"), Vantage: "kl",
	}}}
	e.SetVantageArtifacts(store)
	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return true, "" }
	e.SetApprovals(OperatorApproval{Gate: gate})
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}

	store.findErr = errors.New("db unavailable")
	res, _ := e.ExecuteTool(vantageCtx("la", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": "cap-secret"})
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, RuleVantageUnavailable) {
		t.Errorf("ledger read failure = %+v, want %s refusal", res, RuleVantageUnavailable)
	}

	store.findErr = nil
	store.useErr = errors.New("audit insert failed")
	res, _ = e.ExecuteTool(vantageCtx("la", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": "cap-secret"})
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, RuleVantageUnavailable) {
		t.Errorf("approved use recording failure = %+v, want %s refusal", res, RuleVantageUnavailable)
	}
	if len(store.uses) != 0 {
		t.Errorf("failed RecordUse appended a use: %+v", store.uses)
	}

	// No approval queue at all is a refusal, never an implicit allow.
	store.useErr = nil
	e.SetApprovals(OperatorApproval{})
	res, _ = e.ExecuteTool(vantageCtx("la", scope), "pinger", map[string]any{"target": "198.51.100.7", "password": "cap-secret"})
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, RuleCrossVantageReuse) {
		t.Errorf("no approval queue = %+v, want %s refusal", res, RuleCrossVantageReuse)
	}
}
