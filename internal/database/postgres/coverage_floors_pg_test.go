package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/artifactledger"
	"tester-harness/internal/attest"
	"tester-harness/internal/capability"
	"tester-harness/internal/events"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/vantage"
)

func TestStoresRejectNilReceivers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var (
		caps        *CapabilityRevisions
		packs       *DetectionPacks
		secrets     *CapturedSecrets
		artifacts   *CreatedArtifacts
		mitigations *Mitigations
		method      *Methodology
		vantages    *VantageArtifacts
		outcomes    *EngagementOutcomes
		obs         *TechniqueObservations
		lessons     *Lessons
	)
	errs := map[string]error{}
	_, errs["cap.Stage"] = caps.Stage(ctx, capability.Manifest{}, "agent")
	_, errs["cap.Get"] = caps.Get(ctx, 1)
	_, errs["cap.List"] = caps.List(ctx, capability.ListFilter{})
	_, errs["cap.Active"] = caps.Active(ctx)
	_, errs["cap.Prepare"] = caps.PrepareAdoption(ctx, 1, "op", "key", "att", time.Time{})
	_, errs["cap.Activate"] = caps.Activate(ctx, 1, attest.Envelope{})
	_, errs["cap.Reject"] = caps.Reject(ctx, 1, "op", "")
	_, errs["cap.Restore"] = caps.RestoreAfterFailed(ctx, 1, "op", "")
	_, errs["cap.Rollback"] = caps.Rollback(ctx, 1, "op", "")

	_, errs["pack.Import"] = packs.Import(ctx, ImportPackInput{Name: "x"})
	_, errs["pack.ListPacks"] = packs.ListPacks(ctx, 0)
	_, errs["pack.ListRules"] = packs.ListRules(ctx, RuleFilter{})
	_, errs["pack.Coverage"] = packs.TechniqueCoverage(ctx)
	_, errs["pack.Evaluable"] = packs.EvaluableRules(ctx, "")

	_, errs["secret.Create"] = secrets.Create(ctx, secretvault.Sealed{})
	_, errs["secret.Get"] = secrets.Get(ctx, 1)
	_, errs["secret.List"] = secrets.ListByEngagement(ctx, 1)
	_, errs["secret.Destroy"] = secrets.Destroy(ctx, 1, time.Time{}, "")
	_, errs["secret.MarkUsed"] = secrets.MarkUsed(ctx, 1, nil, "tool", time.Time{})
	errs["secret.Report"] = secrets.RecordDestroyReport(ctx, 1, secretvault.DestroyReport{})

	_, errs["artifact.Create"] = artifacts.Create(ctx, artifactledger.Artifact{})
	_, errs["artifact.Get"] = artifacts.Get(ctx, 1)
	_, errs["artifact.ByRef"] = artifacts.ByRef(ctx, "exploit_attempt", 1)
	_, errs["artifact.List"] = artifacts.ListByEngagement(ctx, 1)
	_, errs["artifact.TornDown"] = artifacts.MarkTornDown(ctx, 1, "", time.Time{})
	_, errs["artifact.Outstanding"] = artifacts.MarkOutstanding(ctx, 1, "")
	errs["artifact.Report"] = artifacts.RecordReport(ctx, 1, artifactledger.Report{})

	_, errs["mitigation.Propose"] = mitigations.Propose(ctx, 1)
	_, errs["mitigation.Evaluate"] = mitigations.Evaluate(ctx, 1)
	_, errs["mitigation.Get"] = mitigations.Get(ctx, 1)
	_, errs["mitigation.List"] = mitigations.List(ctx, MitigationFilter{})

	errs["method.Seed"] = method.Seed(ctx, nil)
	_, errs["method.Active"] = method.Active(ctx, "tool_heuristics")
	_, errs["method.ActiveAll"] = method.ActiveAll(ctx)
	_, errs["method.History"] = method.History(ctx, "tool_heuristics")
	_, errs["method.Adopt"] = method.Adopt(ctx, nil, "tool_heuristics", nil, "", "", 0)
	_, errs["method.Rollback"] = method.Rollback(ctx, nil, "tool_heuristics", 1)

	_, errs["vantage.Record"] = vantages.Record(ctx, vantage.RecordInput{})
	_, errs["vantage.Find"] = vantages.FindByDigests(ctx, 1, nil)
	_, errs["vantage.List"] = vantages.ListForEngagement(ctx, 1, "", 0)
	errs["vantage.Use"] = vantages.RecordUse(ctx, vantage.Use{})

	_, errs["outcome.Get"] = outcomes.Get(ctx, 1)
	_, errs["outcome.Recompute"] = outcomes.Recompute(ctx, 1)

	_, errs["obs.Upsert"] = obs.Upsert(ctx, ObserveInput{})
	_, errs["obs.Get"] = obs.Get(ctx, 1)
	_, errs["obs.ByRef"] = obs.ByRef(ctx, "exploit_attempt", 1)
	_, errs["obs.List"] = obs.ListForEngagement(ctx, 1, 0)

	_, errs["lesson.Derive"] = lessons.Derive(ctx, "agent")
	_, errs["lesson.List"] = lessons.List(ctx, LessonFilter{})
	_, errs["lesson.Get"] = lessons.Get(ctx, 1)
	_, errs["lesson.Reject"] = lessons.Reject(ctx, 1, "op", "")
	_, errs["lesson.Rollback"] = lessons.Rollback(ctx, 1, "op")
	_, errs["lesson.Prepare"] = lessons.PrepareAdoption(ctx, 1, 1, 1, "op", "key", "att", time.Time{})
	_, errs["lesson.Adopt"] = lessons.Adopt(ctx, 1, 1, 1, attest.Envelope{})

	for name, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s on nil store = %v, want not-configured", name, err)
		}
	}
}

func TestStoresWrapClosedPoolErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	closed := closedPoolForStoreCov(t)

	// Captured secrets and created-artifact stores: nil-publish helpers and
	// error branches.
	(&CapturedSecrets{}).publishAll([]events.ActivityEvent{{}})
	(&CreatedArtifacts{}).publishAll([]events.ActivityEvent{{}})
	secrets := NewCapturedSecrets(closed)
	if _, err := secrets.Create(ctx, secretvault.Sealed{EngagementID: 1, Kind: "password"}); err == nil {
		t.Error("secret Create on closed pool succeeded")
	}
	if _, err := secrets.Get(ctx, 1); err == nil {
		t.Error("secret Get on closed pool succeeded")
	}
	if _, err := secrets.ListByEngagement(ctx, 1); err == nil {
		t.Error("secret List on closed pool succeeded")
	}
	if _, err := secrets.Destroy(ctx, 1, time.Time{}, "note"); err == nil {
		t.Error("secret Destroy on closed pool succeeded")
	}
	if _, err := secrets.MarkUsed(ctx, 1, nil, "tool", time.Time{}); err == nil {
		t.Error("secret MarkUsed on closed pool succeeded")
	}
	if err := secrets.RecordDestroyReport(ctx, 1, secretvault.DestroyReport{}); err == nil {
		t.Error("secret RecordDestroyReport on closed pool succeeded")
	}
	artifacts := NewCreatedArtifacts(closed)
	if _, err := artifacts.Create(ctx, artifactledger.Artifact{EngagementID: 1}); err == nil {
		t.Error("artifact Create on closed pool succeeded")
	}
	if _, err := artifacts.Get(ctx, 1); err == nil {
		t.Error("artifact Get on closed pool succeeded")
	}
	if _, err := artifacts.ByRef(ctx, "exploit_attempt", 1); err == nil {
		t.Error("artifact ByRef on closed pool succeeded")
	}
	if _, err := artifacts.MarkTornDown(ctx, 1, "note", time.Time{}); err == nil {
		t.Error("artifact MarkTornDown on closed pool succeeded")
	}
	if _, err := artifacts.MarkOutstanding(ctx, 1, "note"); err == nil {
		t.Error("artifact MarkOutstanding on closed pool succeeded")
	}
	if err := artifacts.RecordReport(ctx, 1, artifactledger.Report{}); err == nil {
		t.Error("artifact RecordReport on closed pool succeeded")
	}

	// Capability revisions error paths.
	caps := NewCapabilityRevisions(closed)
	if _, err := caps.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":1}}`), "agent"); err == nil {
		t.Error("capability Stage(lesson) on closed pool succeeded")
	}
	if _, err := caps.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"engagement_id":1}}`), "agent"); err == nil {
		t.Error("capability Stage(engagement) on closed pool succeeded")
	}
	if _, err := caps.Get(ctx, 1); err == nil {
		t.Error("capability Get on closed pool succeeded")
	}
	if _, err := caps.List(ctx, capability.ListFilter{}); err == nil {
		t.Error("capability List on closed pool succeeded")
	}
	if _, err := caps.List(ctx, capability.ListFilter{Limit: 1000}); err == nil {
		t.Error("capability List capped on closed pool succeeded")
	}
	if _, err := caps.Active(ctx); err == nil {
		t.Error("capability Active on closed pool succeeded")
	}
	if _, err := caps.PrepareAdoption(ctx, 1, "op", "key", "att", time.Time{}); err == nil {
		t.Error("capability Prepare on closed pool succeeded")
	}
	if _, err := caps.Activate(ctx, 1, attest.Envelope{}); err == nil {
		t.Error("capability Activate on closed pool succeeded")
	}
	if _, err := caps.Reject(ctx, 1, "", ""); err == nil {
		t.Error("capability Reject on closed pool succeeded")
	}
	if _, err := caps.RestoreAfterFailed(ctx, 1, "", ""); err == nil {
		t.Error("capability RestoreAfterFailed on closed pool succeeded")
	}
	if _, err := caps.Rollback(ctx, 1, "", ""); err == nil {
		t.Error("capability Rollback on closed pool succeeded")
	}

	// Detection packs, mitigations, vantage artifacts, outcomes, observations,
	// lessons and methodology on a closed pool.
	packs := NewDetectionPacks(closed)
	if _, err := packs.Import(ctx, ImportPackInput{Name: "pack"}); err == nil {
		t.Error("detection pack Import on closed pool succeeded")
	}
	if _, err := packs.Import(ctx, ImportPackInput{}); err == nil {
		t.Error("detection pack Import without name succeeded")
	}
	if _, err := packs.ListPacks(ctx, 0); err == nil {
		t.Error("detection packs ListPacks on closed pool succeeded")
	}
	if _, err := packs.ListRules(ctx, RuleFilter{}); err == nil {
		t.Error("detection packs ListRules on closed pool succeeded")
	}
	if _, err := packs.TechniqueCoverage(ctx); err == nil {
		t.Error("detection packs TechniqueCoverage on closed pool succeeded")
	}
	if _, err := packs.EvaluableRules(ctx, "T1190"); err == nil {
		t.Error("detection packs EvaluableRules on closed pool succeeded")
	}

	mit := NewMitigations(closed)
	if _, err := mit.Propose(ctx, 1); err == nil {
		t.Error("mitigation Propose on closed pool succeeded")
	}
	if _, err := mit.Propose(ctx, 0); err == nil {
		t.Error("mitigation Propose(0) succeeded")
	}
	if _, err := mit.Evaluate(ctx, 1); err == nil {
		t.Error("mitigation Evaluate on closed pool succeeded")
	}
	if _, err := mit.Get(ctx, 1); err == nil {
		t.Error("mitigation Get on closed pool succeeded")
	}
	if _, err := mit.List(ctx, MitigationFilter{}); err == nil {
		t.Error("mitigation List on closed pool succeeded")
	}

	vant := NewVantageArtifacts(closed)
	if _, err := vant.Record(ctx, vantage.RecordInput{EngagementID: 1, Kind: vantage.KindCredential, Value: "x", Vantage: "edge"}); err == nil {
		t.Error("vantage Record on closed pool succeeded")
	}
	if _, err := vant.FindByDigests(ctx, 1, []string{"abc"}); err == nil {
		t.Error("vantage FindByDigests on closed pool succeeded")
	}
	if _, err := vant.ListForEngagement(ctx, 1, "", 0); err == nil {
		t.Error("vantage ListForEngagement on closed pool succeeded")
	}
	if err := vant.RecordUse(ctx, vantage.Use{EngagementID: 1, ArtifactID: 1, FromVantage: "a", ToVantage: "b"}); err == nil {
		t.Error("vantage RecordUse on closed pool succeeded")
	}

	out := NewEngagementOutcomes(closed)
	if _, err := out.Get(ctx, 1); err == nil {
		t.Error("outcomes Get on closed pool succeeded")
	}
	if _, err := out.Recompute(ctx, 1); err == nil {
		t.Error("outcomes Recompute on closed pool succeeded")
	}

	obs := NewTechniqueObservations(closed)
	if _, err := obs.Upsert(ctx, ObserveInput{EngagementID: 1, Kind: "http_exchange", RefID: 1, ATTCKTechniqueID: "T1190"}); err == nil {
		t.Error("observations Upsert on closed pool succeeded")
	}
	if _, err := obs.Get(ctx, 1); err == nil {
		t.Error("observations Get on closed pool succeeded")
	}
	if _, err := obs.ByRef(ctx, "http_exchange", 1); err == nil {
		t.Error("observations ByRef on closed pool succeeded")
	}
	if _, err := obs.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("observations ListForEngagement on closed pool succeeded")
	}

	les := NewLessons(closed, false)
	if _, err := les.Derive(ctx, "agent"); err == nil {
		t.Error("lessons Derive on closed pool succeeded")
	}
	if _, err := les.List(ctx, LessonFilter{}); err == nil {
		t.Error("lessons List on closed pool succeeded")
	}
	if _, err := les.Get(ctx, 1); err == nil {
		t.Error("lessons Get on closed pool succeeded")
	}
	if _, err := les.Reject(ctx, 1, "op", "why"); err == nil {
		t.Error("lessons Reject on closed pool succeeded")
	}
	if _, err := les.Rollback(ctx, 1, "op"); err == nil {
		t.Error("lessons Rollback on closed pool succeeded")
	}
	if _, err := les.PrepareAdoption(ctx, 1, 1, 1, "op", "key", "att", time.Time{}); err == nil {
		t.Error("lessons PrepareAdoption on closed pool succeeded")
	}
	if _, err := les.Adopt(ctx, 1, 1, 1, attest.Envelope{}); err == nil {
		t.Error("lessons Adopt on closed pool succeeded")
	}
	if les.LearningEnabled() {
		t.Error("LearningEnabled on disabled lessons = true")
	}
	var nilLessons *Lessons
	if nilLessons.LearningEnabled() {
		t.Error("LearningEnabled on nil lessons = true")
	}

	method := NewMethodology(closed)
	if err := method.Seed(ctx, nil); err == nil {
		t.Error("methodology Seed on closed pool succeeded")
	}
	if err := method.Seed(ctx, map[string]json.RawMessage{"bogus": []byte(`{}`)}); err == nil {
		t.Error("methodology Seed with untunable surface succeeded")
	}
	if _, err := method.Active(ctx, "tool_heuristics"); err == nil {
		t.Error("methodology Active on closed pool succeeded")
	}
	if _, err := method.ActiveAll(ctx); err == nil {
		t.Error("methodology ActiveAll on closed pool succeeded")
	}
	if _, err := method.History(ctx, "tool_heuristics"); err == nil {
		t.Error("methodology History on closed pool succeeded")
	}
	if _, err := method.Adopt(ctx, nil, "tool_heuristics", []byte(`{}`), "", "", 0); err == nil {
		t.Error("methodology Adopt with nil tx succeeded")
	}
	if _, err := method.Rollback(ctx, nil, "tool_heuristics", 1); err == nil {
		t.Error("methodology Rollback with nil tx succeeded")
	}
}

func TestDetectionPackCoverageQueriesAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewDetectionPacks(pool)
	pack, err := store.Import(ctx, ImportPackInput{
		Name: "pack", Version: "1", ImportedBy: "test",
		Rules: []ImportRuleInput{
			{RuleUID: "sigma-1", Format: "sigma", Title: "Sigma one", Techniques: []string{"T1190"}, Body: "title: one", Evaluable: true},
			{RuleUID: "yara-1", Format: "yara", Title: "Yara one", Techniques: []string{"T1190"}},
			{RuleUID: "sigma-2", Format: "sigma", Title: "Sigma two", Evaluable: true, Body: "title: two"},
		},
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if pack.RuleCount != 3 {
		t.Fatalf("RuleCount = %d, want 3", pack.RuleCount)
	}
	coverage, err := store.TechniqueCoverage(ctx)
	if err != nil {
		t.Fatalf("TechniqueCoverage: %v", err)
	}
	got, ok := coverage["T1190"]
	if !ok || got.RuleCount != 2 || len(got.Formats) != 2 {
		t.Fatalf("T1190 coverage = %+v, %v", got, ok)
	}
	if empty, err := NewDetectionPacks(pool).TechniqueCoverage(ctx); err != nil || len(empty) < 1 {
		t.Errorf("second coverage = %+v, %v", empty, err)
	}
	rules, err := store.ListRules(ctx, RuleFilter{Technique: "t1190", Format: "SIGMA", PackID: pack.ID, Query: "sigma"})
	if err != nil || len(rules) != 1 || rules[0].RuleUID != "sigma-1" {
		t.Fatalf("filtered rules = %+v, %v", rules, err)
	}
	if rules[0].Techniques == nil || rules[0].UnknownTechniques == nil {
		t.Errorf("scanRule left nil slices: %+v", rules[0])
	}
	evaluable, err := store.EvaluableRules(ctx, "")
	if err != nil || len(evaluable) != 2 {
		t.Fatalf("EvaluableRules all = %+v, %v", evaluable, err)
	}
	byTech, err := store.EvaluableRules(ctx, "T1190")
	if err != nil || len(byTech) != 1 || byTech[0].RuleUID != "sigma-1" {
		t.Fatalf("EvaluableRules(T1190) = %+v, %v", byTech, err)
	}
	if got, err := store.EvaluableRules(ctx, "T9999"); err != nil || len(got) != 0 {
		t.Errorf("EvaluableRules(unknown) = %+v, %v", got, err)
	}

	// Method validation branches with a real transaction.
	method := NewMethodology(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if _, err := method.Adopt(ctx, tx, "bogus", []byte(`{}`), "", "", 0); err == nil {
		t.Error("methodology Adopt accepted an untunable surface")
	}
	if _, err := method.Adopt(ctx, tx, "tool_heuristics", nil, "", "", 0); err == nil {
		t.Error("methodology Adopt accepted empty content")
	}
	if _, err := method.Rollback(ctx, tx, "tool_heuristics", 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("methodology Rollback missing version = %v, want ErrNotFound", err)
	}
}

func TestEngagementOutcomeDecodeErrorsAndRecomputeMissing(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "malformed", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	outcomes := NewEngagementOutcomes(pool)
	if _, err := outcomes.WriteTx(ctx, nil, eng, nil); err == nil {
		t.Error("WriteTx with nil transaction succeeded")
	}
	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("FinishWithOutcome: %v", err)
	}
	if _, err := outcomes.Recompute(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Recompute missing engagement = %v, want ErrNotFound", err)
	}
	for _, edit := range []struct{ column, value string }{
		{"mitigations", `"bad"`},
		{"findings_by_disposition", `[]`},
		{"findings_by_severity", `[]`},
		{"attempts", `[]`},
		{"scope_coverage", `[]`},
		{"cost", `[]`},
		{"retest", `"bad"`},
		{"coverage", `"bad"`},
		{"priority_mix", `[]`},
	} {
		if _, err := pool.Exec(ctx, "UPDATE harness.engagement_outcomes SET "+edit.column+" = $2::jsonb WHERE engagement_id = $1", eng.ID, edit.value); err != nil {
			t.Fatalf("corrupt %s: %v", edit.column, err)
		}
		if _, err := outcomes.Get(ctx, eng.ID); err == nil {
			t.Errorf("Get with malformed %s succeeded", edit.column)
		}
	}
}

func TestCapabilityStoreDefaultsAndRefusals(t *testing.T) {
	t.Parallel()
	f := newCapabilityFixture(t)
	ctx := context.Background()
	if _, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"no-prov","content":{"content":"x"}}`), "agent"); err == nil {
		t.Error("Stage without provenance succeeded")
	}
	blank, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"blank-by","content":{"content":"x"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "")
	if err != nil || blank.ProposedBy != "tester-harness" {
		t.Fatalf("Stage with blank by = %+v, %v; want default proposer", blank, err)
	}
	rejected, err := f.store.Reject(ctx, blank.ID, "", "")
	if err != nil || rejected.DecidedBy != "operator" {
		t.Fatalf("Reject with blank by = %+v, %v; want operator", rejected, err)
	}
	roll, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"roll-me","content":{"content":"x"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Activate(ctx, roll.ID, f.sign(t, roll.ID)); err != nil {
		t.Fatal(err)
	}
	rolled, err := f.store.Rollback(ctx, roll.ID, "", "")
	if err != nil || rolled.DecidedBy != "operator" {
		t.Fatalf("Rollback with blank by = %+v, %v; want operator", rolled, err)
	}
	unknown, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"unknown-key","content":{"content":"x"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.PrepareAdoption(ctx, unknown.ID, "alice", "missing-key", "att", time.Time{}); err == nil {
		t.Error("PrepareAdoption with unknown key succeeded")
	}
}

func TestLessonValidationBranches(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	if _, err := f.lessons.Derive(ctx, ""); err != nil {
		t.Fatalf("Derive with blank by = %v", err)
	}
	if _, err := changeOf(Lesson{ID: 1, Surface: "tool_heuristics", ProposedChange: []byte("{")}); err == nil {
		t.Error("changeOf accepted malformed JSON")
	}
	if _, err := changeOf(Lesson{ID: 1, Surface: "bogus", ProposedChange: []byte(`{}`)}); err == nil {
		t.Error("changeOf accepted an untunable surface")
	}
	lesson := f.lessonsDerived[0]
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, 0, 0, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("PrepareAdoption without benchmark runs succeeded")
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, 999999, f.baselineRun, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("PrepareAdoption with missing candidate run succeeded")
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, f.candidateRun, 999999, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("PrepareAdoption with missing baseline run succeeded")
	}
	if _, err := f.lessons.Reject(ctx, lesson.ID, "bob", "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, f.candidateRun, f.baselineRun, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("PrepareAdoption accepted a rejected lesson")
	}
}
