package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/roe"
)

func TestRoESignInstallsCampaign(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	camp := NewCampaignTechniques(f.pool)
	eng := f.start(t, "campaign", EngagementPlanned)
	if _, err := camp.Add(ctx, eng.ID, []string{"T1190"}, "operator's guess", "operator"); err != nil {
		t.Fatal(err)
	}
	sign := func(doc string) SignedRoE {
		t.Helper()
		if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(doc), "", "agent"); err != nil {
			t.Fatal(err)
		}
		out, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	v1 := sign(`{"scope":{"hostnames":["agent.example.com"]},"campaign":[{"technique":"t1190","rationale":"public app"},{"technique":"T1110.001"}]}`)
	list, err := camp.List(ctx, eng.ID)
	if err != nil || v1.Campaign != 2 || len(list) != 2 {
		t.Fatalf("campaign after v1 = %+v (%d), %v", list, v1.Campaign, err)
	}
	for _, c := range list {
		if c.AddedBy != roe.CreatedBy(v1.RoE.ID) {
			t.Errorf("%s added by %q, want the RoE", c.ATTCKTechniqueID, c.AddedBy)
		}
		if c.ATTCKTechniqueID == "T1190" && c.Rationale != "public app" {
			t.Errorf("the RoE did not take over the operator's T1190: %+v", c)
		}
	}
	if v2 := sign(`{"scope":{"hostnames":["agent.example.com"]}}`); v2.Campaign != 0 {
		t.Errorf("v2 campaign = %d", v2.Campaign)
	}
	if list, _ := camp.List(ctx, eng.ID); len(list) != 0 {
		t.Errorf("a version without a campaign left %+v", list)
	}
}

func TestRoESignChecksTheExploitPlan(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "exploit-plan", EngagementPlanned)
	if plan, err := f.roes.ExploitPlan(ctx, eng.ID); err != nil || plan != nil {
		t.Errorf("plan with no signed RoE = %+v, %v", plan, err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["agent.example.com"]},
		"exploits":[{"technique":"exploit/not/in/catalogue"}]}`), "", "agent"); err != nil {
		t.Fatalf("a draft may name a module before the catalogue has it: %v", err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); !errors.Is(err, roe.ErrInvalid) ||
		!strings.Contains(err.Error(), "not in the exploit catalogue") {
		t.Errorf("sign a plan naming an unknown module = %v", err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["agent.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
		t.Fatal(err)
	}
	if plan, err := f.roes.ExploitPlan(ctx, eng.ID); err != nil || plan != nil {
		t.Errorf("plan of an RoE without exploits = %+v, %v", plan, err)
	}
	var none *RoEs
	if _, err := none.ExploitPlan(ctx, eng.ID); err == nil {
		t.Error("nil store ExploitPlan")
	}
}
