package selfpack

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sigma"
)

func TestReadme(t *testing.T) {
	if r := Readme(); !strings.Contains(r, "tester-harness") || !strings.Contains(r, "Generated") {
		t.Errorf("README missing or unexpected: %q", r)
	}
}

func TestSigmaTarget(t *testing.T) {
	for kind, wantOK := range map[string]bool{
		opsecprofile.IndicatorUserAgent:     true,
		opsecprofile.IndicatorURIPath:       true,
		opsecprofile.IndicatorHeader:        true,
		opsecprofile.IndicatorDNSName:       true,
		opsecprofile.IndicatorH2Fingerprint: true,
		opsecprofile.IndicatorArtifactName:  false,
		opsecprofile.IndicatorTiming:        false,
		"":                                  false,
	} {
		cat, field, ok := sigmaTarget(kind)
		if ok != wantOK {
			t.Errorf("sigmaTarget(%q) ok=%v, want %v", kind, ok, wantOK)
		}
		if ok && (cat == "" || field == "") {
			t.Errorf("sigmaTarget(%q) returned ok with empty category/field", kind)
		}
	}
}

// TestOwnPackDoesNotDrift is the honesty guard: the committed signatures must
// be exactly what the current code renders, so a published rule can never drift
// from the binary. Run with UPDATE_OWN_PACK=1 to regenerate the committed pack
// after an intended change.
func TestOwnPackDoesNotDrift(t *testing.T) {
	rules := SigmaRules()
	if len(rules) < 2 {
		t.Fatalf("expected the harness's own pack to render at least 2 rules, got %d", len(rules))
	}
	update := os.Getenv("UPDATE_OWN_PACK") != ""
	rendered := map[string]bool{}
	for _, r := range rules {
		rendered[r.Path] = true
		if update {
			if err := os.MkdirAll(filepath.Dir(r.Path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r.Path, []byte(r.Body), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := packFS.ReadFile(r.Path)
		if err != nil {
			t.Errorf("rendered rule %s has no committed file at %s: %v", r.ID, r.Path, err)
			continue
		}
		if string(got) != r.Body {
			t.Errorf("committed %s has drifted from the renderer; run UPDATE_OWN_PACK=1 go test ./internal/selfpack/", r.Path)
		}
	}
	if update {
		return
	}
	// Every committed rule must still be produced by the renderer.
	err := fs.WalkDir(packFS, "pack/sigma", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return err
		}
		if !rendered[path] {
			t.Errorf("committed rule %s is stale (not produced by the renderer)", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk committed pack: %v", err)
	}
}

// TestEveryOwnRuleFiresAndStaysQuiet: each rendered Sigma rule must parse,
// compile, fire on a positive event and stay quiet on a near miss.
func TestEveryOwnRuleFiresAndStaysQuiet(t *testing.T) {
	for _, r := range SigmaRules() {
		parsed, err := sigma.Parse([]byte(r.Body))
		if err != nil {
			t.Errorf("%s does not parse: %v", r.ID, err)
			continue
		}
		cr, err := sigma.Compile(parsed)
		if err != nil {
			t.Errorf("%s does not compile: %v", r.ID, err)
			continue
		}
		pos, neg := fixturesFor(r.ID)
		if ok, _ := cr.Match(pos); !ok {
			t.Errorf("%s did not fire on its positive fixture %+v", r.ID, pos.Fields)
		}
		if ok, _ := cr.Match(neg); ok {
			t.Errorf("%s fired on its near-miss fixture %+v", r.ID, neg.Fields)
		}
	}
}

func fixturesFor(id string) (positive, nearMiss sigma.Event) {
	switch id {
	case "harness-web-tool-user-agent":
		return sigma.Event{LogSource: sigma.LogSource{Category: "webserver"}, Fields: map[string]string{"user_agent": "sqlmap/1.7"}},
			sigma.Event{LogSource: sigma.LogSource{Category: "webserver"}, Fields: map[string]string{"user_agent": "Mozilla/5.0"}}
	case "harness-h2-engine-client-fingerprint":
		return sigma.Event{LogSource: sigma.LogSource{Category: "proxy"}, Fields: map[string]string{"h2_fingerprint": "1:4096;6:65536|0|0|m,s,a,p"}},
			sigma.Event{LogSource: sigma.LogSource{Category: "proxy"}, Fields: map[string]string{"h2_fingerprint": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"}}
	case "harness-oast-callback":
		return sigma.Event{LogSource: sigma.LogSource{Category: "dns"}, Fields: map[string]string{"dns_name": "abc.interactsh.com"}},
			sigma.Event{LogSource: sigma.LogSource{Category: "dns"}, Fields: map[string]string{"dns_name": "www.example.com"}}
	default:
		// An unmapped new rule must get fixtures here before it can ship.
		return sigma.Event{}, sigma.Event{}
	}
}

func TestPostureTable(t *testing.T) {
	rows := PostureTable()
	if len(rows) != len(SigmaRules()) {
		t.Fatalf("rows = %d, want one per own rule", len(rows))
	}
	var ua bool
	for _, r := range rows {
		if len(r.Fires) != len(opsecprofile.Postures()) || !r.Fires[opsecprofile.PostureOff] {
			t.Errorf("%s: fires = %v, want every posture and firing with opsec off", r.Rule.ID, r.Fires)
		}
		if r.Rule.Kind == opsecprofile.IndicatorUserAgent {
			ua = true
			if r.Fires[opsecprofile.PostureNormal] {
				t.Errorf("%s: a UA-normalizing posture removes the user-agent tell", r.Rule.ID)
			}
		}
	}
	if !ua {
		t.Error("the pack should carry a user-agent rule")
	}
}
