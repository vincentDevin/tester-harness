package outcome

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fakeSource is a Source whose facts a test sets field by field.
type fakeSource struct {
	id          int64
	subject     Subject
	techs       []string
	findings    Findings
	retest      *Retest
	attempts    Attempts
	coverage    *Coverage
	scope       map[string]int
	cost        Cost
	priority    map[string]int
	mitigations *Mitigations

	errOn string
}

var errBoom = errors.New("boom")

func (f *fakeSource) fail(step string) error {
	if f.errOn == step {
		return errBoom
	}
	return nil
}

func (f *fakeSource) EngagementID() int64 { return f.id }

func (f *fakeSource) Subject(context.Context) (Subject, error) {
	return f.subject, f.fail("subject")
}

func (f *fakeSource) CampaignTechniques(context.Context) ([]string, error) {
	return f.techs, f.fail("techniques")
}

func (f *fakeSource) Findings(context.Context) (Findings, error) {
	return f.findings, f.fail("findings")
}

func (f *fakeSource) Retest(context.Context) (*Retest, error) {
	return f.retest, f.fail("retest")
}

func (f *fakeSource) Attempts(context.Context) (Attempts, error) {
	return f.attempts, f.fail("attempts")
}

func (f *fakeSource) Coverage(context.Context) (*Coverage, error) {
	return f.coverage, f.fail("coverage")
}

func (f *fakeSource) ScopeCoverage(context.Context) (map[string]int, error) {
	return f.scope, f.fail("scope")
}

func (f *fakeSource) Cost(context.Context) (Cost, error) {
	return f.cost, f.fail("cost")
}

func (f *fakeSource) Mitigations(context.Context) (*Mitigations, error) {
	return f.mitigations, f.fail("mitigations")
}

func (f *fakeSource) Priorities(context.Context) (map[string]int, error) {
	return f.priority, f.fail("priorities")
}

// TestComputeAggregatesRecordedFacts pins the ledger's shape: canonical keys
// present and zero-filled, source ordering irrelevant, and optional facts
// absent when their source has none.
func TestComputeAggregatesRecordedFacts(t *testing.T) {
	t.Parallel()
	roe := int64(7)
	src := &fakeSource{
		id: 42,
		subject: Subject{
			Target: "app.example.com", TargetVersion: "1.4.2", RoleID: "web-pentest",
			Opsec: "balanced", RoEID: &roe, RoEContentHash: "sha256:abc",
		},
		techs: []string{"T1046", "T1595"},
		findings: Findings{
			ByDisposition: map[string]int{"confirmed": 2, "open": 1, "false_positive": 1},
			BySeverity:    map[string]int{"critical": 1, "high": 2, "weird": 1},
		},
		retest:      &Retest{Runs: 1, Fixed: 1, StillVulnerable: 1},
		attempts:    Attempts{ByOutcome: map[string]int{"failed": 1, "succeeded": 2}, ByFailureCause: map[string]int{"defended": 1}},
		coverage:    &Coverage{Techniques: 3, Planned: 2, Detected: 1},
		scope:       map[string]int{"run": 2, "out_of_scope": 1},
		cost:        Cost{ToolCalls: 5, ToolDurationMS: 1234},
		priority:    map[string]int{"act": 1, "track": 2},
		mitigations: &Mitigations{Candidate: 1, Validated: 2},
	}

	got, err := Compute(context.Background(), src)
	if err != nil {
		t.Fatalf("Compute = %v, want nil", err)
	}
	if got.EngagementID != 42 || got.Target != "app.example.com" || got.TargetVersion != "1.4.2" ||
		got.RoleID != "web-pentest" || got.Opsec != "balanced" || got.RoEContentHash != "sha256:abc" {
		t.Errorf("subject = %+v, want the source's", got)
	}
	if got.RoEID == nil || *got.RoEID != 7 {
		t.Errorf("roe id = %v, want 7", got.RoEID)
	}
	if want := []string{"T1046", "T1595"}; !reflect.DeepEqual(got.CampaignTechniques, want) {
		t.Errorf("campaign = %v, want sorted %v", got.CampaignTechniques, want)
	}
	if want := (&Mitigations{Candidate: 1, Validated: 2}); !reflect.DeepEqual(got.Mitigations, want) {
		t.Errorf("mitigations = %+v, want %+v", got.Mitigations, want)
	}
	wantDisp := map[string]int{"open": 1, "confirmed": 2, "remediated": 0, "accepted_risk": 0, "false_positive": 1}
	if !reflect.DeepEqual(got.FindingsByDisposition, wantDisp) {
		t.Errorf("dispositions = %v, want %v", got.FindingsByDisposition, wantDisp)
	}
	wantSev := map[string]int{"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0, "unknown": 0, "weird": 1}
	if !reflect.DeepEqual(got.FindingsBySeverity, wantSev) {
		t.Errorf("severities = %v, want %v", got.FindingsBySeverity, wantSev)
	}
	if got.Retest == nil || got.Retest.Fixed != 1 || got.Retest.StillVulnerable != 1 {
		t.Errorf("retest = %+v, want the source's", got.Retest)
	}
	wantOutcome := map[string]int{"planned": 0, "succeeded": 2, "failed": 1, "inconclusive": 0, "refused": 0}
	if !reflect.DeepEqual(got.Attempts.ByOutcome, wantOutcome) {
		t.Errorf("attempt outcomes = %v, want %v", got.Attempts.ByOutcome, wantOutcome)
	}
	if got.Attempts.ByFailureCause["defended"] != 1 || got.Attempts.ByFailureCause["policy"] != 0 ||
		len(got.Attempts.ByFailureCause) != len(causes()) {
		t.Errorf("failure causes = %v, want every canonical cause", got.Attempts.ByFailureCause)
	}
	wantScope := map[string]int{"run": 2, "not_run": 0, "out_of_scope": 1}
	if !reflect.DeepEqual(got.ScopeCoverage, wantScope) {
		t.Errorf("scope = %v, want %v", got.ScopeCoverage, wantScope)
	}
	if got.Cost.ToolCalls != 5 || got.Cost.ToolDurationMS != 1234 {
		t.Errorf("cost = %+v", got.Cost)
	}
	wantPriority := map[string]int{"act": 1, "attend": 0, "track": 2}
	if !reflect.DeepEqual(got.PriorityMix, wantPriority) {
		t.Errorf("priority = %v, want %v", got.PriorityMix, wantPriority)
	}
	if got.Coverage == nil || got.Coverage.Techniques != 3 {
		t.Errorf("coverage = %+v, want the source's", got.Coverage)
	}
}

// TestComputeIsReproducible pins determinism: the same facts yield byte-equal
// JSON, whatever order the source reports them in.
func TestComputeIsReproducible(t *testing.T) {
	t.Parallel()
	build := func() *fakeSource {
		return &fakeSource{
			id:    9,
			techs: []string{"T1595", "T1046", "T1595"},
			findings: Findings{
				ByDisposition: map[string]int{"open": 1, "confirmed": 1},
				BySeverity:    map[string]int{"HIGH": 1, "critical": 1},
			},
			attempts: Attempts{ByOutcome: map[string]int{"failed": 3}, ByFailureCause: map[string]int{" Defended ": 2}},
			scope:    map[string]int{"run": 1},
			cost:     Cost{ToolCalls: 3, ToolDurationMS: 99},
			priority: map[string]int{"act": 1},
		}
	}
	first, err := Compute(context.Background(), build())
	if err != nil {
		t.Fatalf("Compute = %v", err)
	}
	second, err := Compute(context.Background(), build())
	if err != nil {
		t.Fatalf("Compute = %v", err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if string(a) != string(b) {
		t.Errorf("two computes differ:\n%s\n%s", a, b)
	}
	// Whitespace and case normalize to the canonical key.
	if first.FindingsBySeverity["high"] != 1 || first.Attempts.ByFailureCause["defended"] != 2 {
		t.Errorf("keys not normalized: %v / %v", first.FindingsBySeverity, first.Attempts.ByFailureCause)
	}
}

// TestComputeDegradesWithoutOptionalFacts pins the absence rule: no retest, no
// priorities and no coverage source mean the fields are omitted, never faked.
func TestComputeDegradesWithoutOptionalFacts(t *testing.T) {
	t.Parallel()
	got, err := Compute(context.Background(), &fakeSource{})
	if err != nil {
		t.Fatalf("Compute = %v", err)
	}
	if got.Retest != nil || got.PriorityMix != nil || got.Coverage != nil {
		t.Errorf("optional fields = (%v, %v, %v), want all nil", got.Retest, got.PriorityMix, got.Coverage)
	}
	if got.CampaignTechniques == nil || len(got.CampaignTechniques) != 0 {
		t.Errorf("campaign = %#v, want an empty slice", got.CampaignTechniques)
	}
	if got.FindingsByDisposition["open"] != 0 || got.Cost != (Cost{}) {
		t.Errorf("zero-filled canonical fields = %+v / %+v", got.FindingsByDisposition, got.Cost)
	}
}

// TestComputeReportsWhichFactFailed pins error propagation, one fact at a time.
func TestComputeReportsWhichFactFailed(t *testing.T) {
	t.Parallel()
	steps := []string{"subject", "techniques", "findings", "retest", "attempts", "coverage", "scope", "cost", "priorities", "mitigations"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			src := &fakeSource{errOn: step}
			_, err := Compute(context.Background(), src)
			if !errors.Is(err, errBoom) {
				t.Fatalf("Compute = %v, want the source's error", err)
			}
			if !strings.Contains(err.Error(), stepName(step)) {
				t.Errorf("error %q does not name %q", err, stepName(step))
			}
		})
	}
}

// stepName is the fact name each Compute wrapper uses.
func stepName(step string) string {
	return map[string]string{
		"subject": "subject", "techniques": "campaign techniques", "findings": "findings",
		"retest": "retest results", "attempts": "attempts", "coverage": "coverage",
		"scope": "scope coverage", "cost": "cost", "priorities": "priorities", "mitigations": "mitigations",
	}[step]
}
