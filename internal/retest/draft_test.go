package retest

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"tester-harness/internal/proof"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func exploitRecipe(technique, target string) Recipe {
	r := validRecipe()
	r.Steps = []Step{{Tool: exploitTool, Args: map[string]any{"technique": technique, "target": target}}}
	r.Answered = Check{Steps: []Step{{Tool: "nmap", Args: map[string]any{"target": target, "ports": "21"}}},
		Predicate: proof.Predicate{Kind: proof.KindOutputMatches, Marker: `21/tcp\s+open`}}
	r.NeedsSecrets = []string{"PASSWORD"}
	return r
}

func TestDraftNarrowsTheBaseline(t *testing.T) {
	one := 3
	baseline := roe.Document{
		SchemaVersion: 2,
		Scope: json.RawMessage(`{"cidrs": ["198.51.100.0/24", "2001:db8::/32"], "hostnames": [".example.org"],
			"url_globs": ["https://example.org/*"], "bounded_hop": {"cidrs": ["203.0.113.0/24"]},
			"deny": {"cidrs": ["198.51.100.99/32"]}, "forbidden_tools": ["hydra"]}`),
		Opsec:    "stealth",
		Campaign: []roe.CampaignEntry{{Technique: "T1190"}},
		Exploits: []roe.ExploitPlan{{Technique: "exploit/other", MaxAttempts: &one}},
		Evidence: &roe.EvidencePolicy{HTTPCapture: true},
	}
	out := []Recipe{
		validRecipe(), // 198.51.100.10
		exploitRecipe("exploit/unix/ftp/vsftpd_234_backdoor", "198.51.100.20"),
		exploitRecipe("exploit/unix/ftp/vsftpd_234_backdoor", "2001:db8::5"),
		exploitRecipe("auxiliary/scanner/ftp/anonymous", "ftp.example.org"),
		exploitRecipe("auxiliary/scanner/ftp/anonymous", "192.0.2.7"), // outside the baseline
	}
	doc, err := Draft(baseline, out)
	if err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != roe.SchemaVersion {
		t.Errorf("schema_version %d, want %d", doc.SchemaVersion, roe.SchemaVersion)
	}
	var scope sandbox.Scope
	if err := json.Unmarshal(doc.Scope, &scope); err != nil {
		t.Fatal(err)
	}
	if want := []string{"198.51.100.10/32", "198.51.100.20/32", "2001:db8::5/128"}; !reflect.DeepEqual(scope.CIDRs, want) {
		t.Errorf("cidrs %v, want %v", scope.CIDRs, want)
	}
	if want := []string{"ftp.example.org"}; !reflect.DeepEqual(scope.Hostnames, want) {
		t.Errorf("hostnames %v, want %v", scope.Hostnames, want)
	}
	if scope.URLGlobs != nil || scope.BoundedHop != nil {
		t.Errorf("url globs %v, bounded hop %v: a retest reaches no further than its recipes", scope.URLGlobs, scope.BoundedHop)
	}
	if scope.Deny == nil || !reflect.DeepEqual(scope.ForbiddenTools, []string{"hydra"}) {
		t.Errorf("deny %v, forbidden tools %v: the baseline's limits carry over", scope.Deny, scope.ForbiddenTools)
	}
	if err := scope.Allow([]string{"192.0.2.7"}); err == nil {
		t.Error("a host the baseline never allowed is in the retest's scope")
	}

	type plan struct {
		technique string
		attempts  int
	}
	var got []plan
	for _, e := range doc.Exploits {
		got = append(got, plan{e.Technique, *e.MaxAttempts})
	}
	want := []plan{{"exploit/unix/ftp/vsftpd_234_backdoor", 2}, {"auxiliary/scanner/ftp/anonymous", 2}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exploits %v, want %v: one attempt per recipe step", got, want)
	}
	if doc.Campaign != nil {
		t.Error("a retest plans the baseline's campaign")
	}
	if doc.Opsec != "stealth" || doc.Evidence == nil || !doc.Evidence.HTTPCapture {
		t.Error("an unchanged clause did not carry over")
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roe.Parse(raw); err != nil {
		t.Errorf("the draft does not parse as a RoE: %v", err)
	}
}

func TestDraftWithNothingToReRun(t *testing.T) {
	baseline := roe.Document{SchemaVersion: 2, Scope: json.RawMessage(`{"cidrs": ["203.0.113.0/24"]}`)}
	if _, err := Draft(baseline, []Recipe{validRecipe()}); !errors.Is(err, ErrNothingToRetest) {
		t.Errorf("recipes outside the baseline: %v, want ErrNothingToRetest", err)
	}
	if _, err := Draft(baseline, nil); !errors.Is(err, ErrNothingToRetest) {
		t.Errorf("no recipes: %v, want ErrNothingToRetest", err)
	}
	if _, err := Draft(roe.Document{Scope: json.RawMessage(`[]`)}, []Recipe{validRecipe()}); err == nil {
		t.Error("a baseline scope that does not parse was narrowed")
	}
	unscoped, err := Draft(roe.Document{SchemaVersion: 1}, []Recipe{exploitRecipe("exploit/unix/ftp/vsftpd_234_backdoor", "198.51.100.10")})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(unscoped); unscoped.SchemaVersion != roe.SchemaVersion {
		t.Errorf("a version 1 baseline's draft is version %d", unscoped.SchemaVersion)
	} else if _, err := roe.Parse(raw); err != nil {
		t.Errorf("a version 1 baseline's draft with an exploit plan does not parse: %v", err)
	}
	var scope sandbox.Scope
	if err := json.Unmarshal(unscoped.Scope, &scope); err != nil || !reflect.DeepEqual(scope.CIDRs, []string{"198.51.100.10/32"}) {
		t.Errorf("a baseline without an allow-list: %v (%v), want just the recipe's host", scope.CIDRs, err)
	}
}

func TestSecrets(t *testing.T) {
	a, b := validRecipe(), validRecipe()
	a.NeedsSecrets = []string{"PASSWORD", "API_KEY"}
	b.NeedsSecrets = []string{"PASSWORD"}
	if got := Secrets([]Recipe{a, b, validRecipe()}); !reflect.DeepEqual(got, []string{"API_KEY", "PASSWORD"}) {
		t.Errorf("Secrets = %v", got)
	}
	if got := Secrets(nil); got != nil {
		t.Errorf("Secrets(nil) = %v, want none", got)
	}
}
