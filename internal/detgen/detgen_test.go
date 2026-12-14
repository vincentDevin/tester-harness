package detgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/sigma"
)

func ev(category string, kv ...string) sigma.Event {
	fields := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		fields[kv[i]] = kv[i+1]
	}
	return sigma.Event{LogSource: sigma.LogSource{Category: category}, Fields: fields}
}

// sqlmapInput is two runs of a sqlmap scan (the tool version differs per run,
// as a per-run marker would) against a baseline of ordinary traffic.
func sqlmapInput() Input {
	return Input{
		Technique: "T1190",
		Category:  "webserver",
		Fields:    []string{"user_agent"},
		Positive: []sigma.Event{
			ev("webserver", "user_agent", "sqlmap/1.5.2", "uri", "/product?id=1+AND+1=1--run-aaaa"),
			ev("webserver", "user_agent", "sqlmap/1.6.0", "uri", "/product?id=1+AND+1=1--run-bbbb"),
		},
		Negative: []sigma.Event{
			ev("webserver", "user_agent", "Mozilla/5.0 (X11; Linux x86_64)", "uri", "/product?id=7"),
			ev("webserver", "user_agent", "curl/8.0.1", "uri", "/about"),
		},
	}
}

func TestGenerateGolden(t *testing.T) {
	res := Generate(sqlmapInput())
	if !res.OK {
		t.Fatalf("expected a rule, got none: %s", res.Reason)
	}
	golden := filepath.Join("testdata", "t1190_sqlmap.yml")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(res.Rule.Body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run UPDATE_GOLDEN=1 go test ./internal/detgen/): %v", err)
	}
	if res.Rule.Body != string(want) {
		t.Errorf("generated body drifted from golden %s:\n--- got ---\n%s\n--- want ---\n%s", golden, res.Rule.Body, want)
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	a, b := Generate(sqlmapInput()), Generate(sqlmapInput())
	if a.Rule.Body != b.Rule.Body || a.Rule.BodySHA256 != b.Rule.BodySHA256 {
		t.Errorf("non-deterministic output:\n%q\nvs\n%q", a.Rule.Body, b.Rule.Body)
	}
}

func TestPerRunMarkerIsExcluded(t *testing.T) {
	res := Generate(sqlmapInput())
	for _, forbidden := range []string{"run-aaaa", "run-bbbb", "aaaa", "bbbb", "1.5.2", "1.6.0"} {
		if strings.Contains(res.Rule.Body, forbidden) {
			t.Errorf("rule keys on a per-run token %q:\n%s", forbidden, res.Rule.Body)
		}
	}
	if !strings.Contains(res.Rule.Body, "sqlmap") {
		t.Errorf("rule should key on the stable tool token:\n%s", res.Rule.Body)
	}
}

func TestValidationFiresOnPositivesQuietOnNegatives(t *testing.T) {
	res := Generate(sqlmapInput())
	v := res.Rule.Validation
	if v.MatchedPositive != v.Positive || v.Positive != 2 {
		t.Errorf("want 2/2 positives matched, got %d/%d", v.MatchedPositive, v.Positive)
	}
	if v.MatchedNegative != 0 || v.Negative != 2 {
		t.Errorf("want 0/2 negatives matched, got %d/%d", v.MatchedNegative, v.Negative)
	}
}

func TestNoDistinguishingFeature(t *testing.T) {
	// The positive traffic is byte-identical to a negative event, so every
	// common token also occurs in the baseline: nothing distinguishes it.
	in := Input{
		Technique: "T1595",
		Category:  "webserver",
		Fields:    []string{"user_agent", "uri"},
		Positive: []sigma.Event{
			ev("webserver", "user_agent", "Mozilla/5.0 scanner", "uri", "/wp-login.php"),
			ev("webserver", "user_agent", "Mozilla/5.0 scanner", "uri", "/wp-login.php"),
		},
		Negative: []sigma.Event{
			ev("webserver", "user_agent", "Mozilla/5.0 scanner", "uri", "/wp-login.php"),
		},
	}
	res := Generate(in)
	if res.OK {
		t.Fatalf("expected no rule, got one:\n%s", res.Rule.Body)
	}
	if !strings.Contains(res.Reason, "indistinguishable") {
		t.Errorf("unexpected reason: %q", res.Reason)
	}
}

func TestNearMissExcludesCandidate(t *testing.T) {
	// The only token common to the positive runs also names the near-miss
	// (a benign process that must not trigger), so it is excluded. With no other
	// candidate, no rule is produced — an honest null.
	in := Input{
		Technique: "T1055",
		Category:  "process_creation",
		Fields:    []string{"process"},
		Positive: []sigma.Event{
			ev("process_creation", "process", "beacon_impl"),
			ev("process_creation", "process", "beacon_impl"),
		},
		Negative: []sigma.Event{
			ev("process_creation", "process", "explorer"),
		},
		NearMiss: []sigma.Event{
			ev("process_creation", "process", "beacon_impl"),
		},
	}
	res := Generate(in)
	if res.OK {
		t.Fatalf("near-miss token should have been excluded, but a rule was produced:\n%s", res.Rule.Body)
	}
}

func TestMultiFieldConjunction(t *testing.T) {
	// Each single candidate substring-matches one negative (admin ⊂
	// administrator; panel-agent ⊂ control-panel-agent), so no single-token rule
	// validates; the conjunction of both does.
	in := Input{
		Technique: "T1190",
		Category:  "webserver",
		Fields:    []string{"user_agent", "uri"},
		Positive: []sigma.Event{
			ev("webserver", "user_agent", "panel-agent", "uri", "/admin"),
			ev("webserver", "user_agent", "panel-agent", "uri", "/admin"),
		},
		Negative: []sigma.Event{
			ev("webserver", "user_agent", "normal", "uri", "/administrator"),
			ev("webserver", "user_agent", "control-panel-agent", "uri", "/home"),
		},
	}
	res := Generate(in)
	if !res.OK {
		t.Fatalf("expected the conjunction to validate: %s", res.Reason)
	}
	if !strings.Contains(res.Rule.Body, "admin") || !strings.Contains(res.Rule.Body, "panel-agent") {
		t.Errorf("expected both tokens ANDed:\n%s", res.Rule.Body)
	}
	if len(res.Rule.Features) != 2 {
		t.Errorf("want 2 features, got %d", len(res.Rule.Features))
	}
}

func TestExcludeDenylistDropsToken(t *testing.T) {
	// With one positive run the tool version "1.5.2" is common and not in the
	// negatives, so it would normally be keyed on; listing it in Exclude drops
	// it, leaving "sqlmap" as the rule token.
	in := Input{
		Technique: "T1190",
		Category:  "webserver",
		Fields:    []string{"user_agent"},
		Positive: []sigma.Event{
			ev("webserver", "user_agent", "sqlmap/1.5.2"),
		},
		Negative: []sigma.Event{ev("webserver", "user_agent", "Mozilla/5.0")},
		Exclude:  []string{"1.5.2"},
	}
	res := Generate(in)
	if !res.OK {
		t.Fatalf("expected a rule: %s", res.Reason)
	}
	if strings.Contains(res.Rule.Body, "1.5.2") || !strings.Contains(res.Rule.Body, "sqlmap") {
		t.Errorf("excluded token should be gone, sqlmap kept:\n%s", res.Rule.Body)
	}
}

func TestExcludeCanLeaveNoFeature(t *testing.T) {
	in := Input{
		Technique: "T1190",
		Category:  "webserver",
		Fields:    []string{"user_agent"},
		Positive:  []sigma.Event{ev("webserver", "user_agent", "beaconmarker")},
		Negative:  []sigma.Event{ev("webserver", "user_agent", "Mozilla/5.0")},
		Exclude:   []string{"beaconmarker"},
	}
	if res := Generate(in); res.OK {
		t.Errorf("excluding the only candidate should yield no rule:\n%s", res.Rule.Body)
	}
}

func TestNoPositiveEvidence(t *testing.T) {
	if res := Generate(Input{Technique: "T1190", Category: "webserver"}); res.OK {
		t.Error("expected no rule from empty evidence")
	}
}

func TestSameFieldConjunctionRendersAll(t *testing.T) {
	// Two tokens of one field each substring-match a negative; their
	// conjunction (|all) validates.
	in := Input{
		Technique: "T1190",
		Category:  "webserver",
		Fields:    []string{"uri"},
		Positive: []sigma.Event{
			ev("webserver", "uri", "/wp-admin/setup-config"),
			ev("webserver", "uri", "/wp-admin/setup-config"),
		},
		Negative: []sigma.Event{
			ev("webserver", "uri", "/wp-administrator"),
			ev("webserver", "uri", "/plugin-setup-config-page"),
		},
	}
	res := Generate(in)
	if !res.OK {
		t.Fatalf("expected the |all conjunction to validate: %s", res.Reason)
	}
	if !strings.Contains(res.Rule.Body, "|contains|all:") {
		t.Errorf("expected an |all selection:\n%s", res.Rule.Body)
	}
}

func TestFieldAbsentContributesNothing(t *testing.T) {
	// "referer" is in Fields but in no event; it simply contributes no tokens.
	in := sqlmapInput()
	in.Fields = []string{"user_agent", "referer"}
	if res := Generate(in); !res.OK || !strings.Contains(res.Rule.Body, "sqlmap") {
		t.Errorf("absent field should be ignored, got ok=%v reason=%q", res.OK, res.Reason)
	}
}

func TestRejectedWhenCandidateMatchesNearMiss(t *testing.T) {
	// The one candidate token is not a near-miss token, so it survives
	// selection, but its rule substring-matches the near-miss, so it fails
	// validation and is reported rejected with the attempt attached.
	in := Input{
		Technique: "T1083",
		Category:  "webserver",
		Fields:    []string{"uri"},
		Positive: []sigma.Event{
			ev("webserver", "uri", "/admin"),
			ev("webserver", "uri", "/admin"),
		},
		Negative: []sigma.Event{ev("webserver", "uri", "/home")},
		NearMiss: []sigma.Event{ev("webserver", "uri", "/administrator")},
	}
	res := Generate(in)
	if res.OK {
		t.Fatalf("expected rejection, got a rule:\n%s", res.Rule.Body)
	}
	if res.Rule.Body == "" || res.Rule.Validation.MatchedNearMiss != 1 {
		t.Errorf("expected the rejected attempt with a near-miss hit, got %+v", res.Rule.Validation)
	}
}

func TestEmptyTechniqueOmitsTags(t *testing.T) {
	in := sqlmapInput()
	in.Technique = ""
	res := Generate(in)
	if !res.OK {
		t.Fatalf("expected a rule: %s", res.Reason)
	}
	if strings.Contains(res.Rule.Body, "tags:") || len(res.Rule.Techniques) != 0 {
		t.Errorf("empty technique should produce no tags:\n%s", res.Rule.Body)
	}
}

func TestCommonFeaturesEmpty(t *testing.T) {
	if got := commonFeatures(nil, []string{"uri"}); len(got) != 0 {
		t.Errorf("want empty, got %v", got)
	}
}

func TestValidateHandlesUnusableBody(t *testing.T) {
	in := sqlmapInput()
	if v := validate("not valid: : sigma", in); v.MatchedPositive != 0 {
		t.Errorf("a body that will not parse should match nothing, got %+v", v)
	}
	badRegex := "title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        uri|re: '('\n    condition: sel\n"
	if v := validate(badRegex, in); v.MatchedPositive != 0 {
		t.Errorf("a body that will not compile should match nothing, got %+v", v)
	}
}
