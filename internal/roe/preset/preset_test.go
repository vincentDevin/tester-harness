package preset

import (
	"encoding/json"
	"errors"
	"testing"

	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func TestEveryPresetIsAValidDraft(t *testing.T) {
	t.Parallel()
	for _, p := range All() {
		raw, err := json.Marshal(p.Document)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roe.Parse(raw)
		if err != nil {
			t.Fatalf("%s does not parse: %v", p.Name, err)
		}
		if err := doc.ReadyToSign(); err == nil {
			t.Errorf("%s is signable without a scope; the scope must come from the authorization", p.Name)
		}
		if got, ok := Lookup(p.Name); !ok || got.Title != p.Title {
			t.Errorf("Lookup(%s) = %v, %v", p.Name, got.Title, ok)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("Lookup of an unknown preset succeeded")
	}
}

func TestDetectionValidationForbidsExploitation(t *testing.T) {
	t.Parallel()
	p, _ := Lookup(DetectionValidation)
	rules := p.Document.Rules(1, 1, 1)
	opt := intercept.Options{HighRisk: sandbox.IsHighRiskTool}
	verdict := func(tool string) intercept.Action {
		t.Helper()
		v, err := intercept.Evaluate(rules, intercept.Call{Tool: tool}, opt)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return v.Action
	}
	for _, tool := range append(sandbox.HighRiskTools(), postExploitation...) {
		want := intercept.Deny
		if tool == beaconDeploy {
			want = intercept.Allow
		}
		if got := verdict(tool); got != want {
			t.Errorf("%s = %s, want %s", tool, got, want)
		}
	}
	for _, tool := range []string{"beacon_test_techniques", "beacon_test_status", "beacon_test_teardown"} {
		if got := verdict(tool); got != intercept.Allow {
			t.Errorf("%s = %s, want allow", tool, got)
		}
	}
	if p.Document.DeviationPolicy().Mode(roe.DeviationExploit) != roe.DeviationDeny {
		t.Error("off-plan exploits must be refused")
	}
	if len(p.Document.Campaign) == 0 {
		t.Error("the campaign should be the beacon catalogue's techniques")
	}
}

func TestSeed(t *testing.T) {
	t.Parallel()
	base, err := Seed(DetectionValidation, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roe.Parse(base); err != nil {
		t.Fatalf("seed without overlay: %v", err)
	}
	merged, err := Seed(DetectionValidation, []byte(`{"scope":{"hostnames":["app.example.com"]},"opsec":"normal"}`))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roe.Parse(merged)
	if err != nil {
		t.Fatalf("merged seed: %v", err)
	}
	if doc.Opsec != "normal" || len(doc.Scope) == 0 || len(doc.Tools) == 0 {
		t.Errorf("merged = opsec %q scope %s tools %d, want the overlay on top of the preset", doc.Opsec, doc.Scope, len(doc.Tools))
	}
	if same, _ := Seed(DetectionValidation, []byte(" null ")); string(same) != string(base) {
		t.Error("a null overlay must leave the preset as it stands")
	}
	if _, err := Seed("nope", nil); !errors.Is(err, roe.ErrInvalid) {
		t.Errorf("unknown preset err = %v, want ErrInvalid", err)
	}
	for _, bad := range []string{`[1]`, `{"scope":`} {
		if _, err := Seed(DetectionValidation, []byte(bad)); !errors.Is(err, roe.ErrInvalid) {
			t.Errorf("overlay %s err = %v, want ErrInvalid", bad, err)
		}
	}
}
