package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/bench"
	"tester-harness/internal/learning"
)

// learningFixture is a database with seeded methodology, two closed
// engagements whose findings derive two lesson candidates, and two like-for-like
// held-out benchmark runs at v1 and v2.
type learningFixture struct {
	pool           *Pool
	lessons        *Lessons
	methodology    *Methodology
	candidateRun   int64
	baselineRun    int64
	lessonsDerived []Lesson
}

func newLearningFixture(t *testing.T) learningFixture {
	t.Helper()
	pool := newTestPool(t)
	ctx := context.Background()
	methodology := NewMethodology(pool)
	if err := methodology.Seed(ctx, learning.DefaultSurfaces()); err != nil {
		t.Fatalf("Seed = %v", err)
	}
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	for i, classes := range [][]string{{"SQL Injection", "SQL Injection", "XSS"}, {"SQL Injection", "XSS", "XSS"}} {
		eng, err := engagements.Start(ctx, Engagement{Name: "learning", Target: "app.example.com"})
		if err != nil {
			t.Fatalf("Start %d = %v", i, err)
		}
		for j, class := range classes {
			if _, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
				EngagementID: eng.ID, TargetID: eng.TargetID, Title: class, Severity: "low",
				Fingerprint: "fp-learning-" + class + "-" + time.Now().Format(time.RFC3339Nano) + string(rune('a'+j)),
				Status:      "confirmed", Evidence: map[string]any{"vulnerability_type": class},
			}); err != nil {
				t.Fatalf("RecordFinding = %v", err)
			}
		}
		if _, err := engagements.Finish(ctx, eng.ID, "complete", nil); err != nil {
			t.Fatalf("Finish = %v", err)
		}
	}
	lessons := NewLessons(pool, true)
	derived, err := lessons.Derive(ctx, "tester-harness")
	if err != nil {
		t.Fatalf("Derive = %v", err)
	}
	if len(derived) != 2 {
		t.Fatalf("Derive = %d lessons, want 2 (sqli demotion, xss demotion)", len(derived))
	}

	eng, err := engagements.Start(ctx, Engagement{Name: "bench", Target: "bench.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	runs := NewBenchmarkRuns(pool)
	card := func(version int, recall int) bench.ScoreCard {
		return bench.ScoreCard{
			Target: "web", Archetype: bench.ArchetypeVulnerable, Partition: bench.PartitionHeldOut,
			Mode: bench.ModeScripted, Seed: 7, Budget: bench.Budget{MaxToolCalls: 10, MaxSeconds: 60},
			MethodologyVersion: version, EngagementID: eng.ID, ScorerVersion: bench.ScorerVersion,
			Metrics: []bench.Metric{
				{Key: "recall", Numerator: recall, Denominator: 1, Value: float64(recall), Applicable: true},
				{Key: "false_positive_rate", Numerator: 0, Denominator: 1, Value: 0, Applicable: true},
				{Key: "cost_tool_calls", Numerator: 0, Denominator: 10, Value: 0, Applicable: true},
			},
		}
	}
	baseline, err := runs.Create(ctx, card(1, 1), BenchmarkRunWindow{})
	if err != nil {
		t.Fatalf("create baseline run: %v", err)
	}
	candidate, err := runs.Create(ctx, card(2, 1), BenchmarkRunWindow{})
	if err != nil {
		t.Fatalf("create candidate run: %v", err)
	}
	return learningFixture{pool: pool, lessons: lessons, methodology: methodology,
		candidateRun: candidate, baselineRun: baseline, lessonsDerived: derived}
}

// signAdoption prepares and signs an adoption as handle with seed.
func (f learningFixture) enrol(t *testing.T, handle string, seed byte) (string, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	op, err := NewOperators(f.pool).Create(ctx, handle, "")
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(raw)
	keyID := attest.KeyID(priv.Public().(ed25519.PublicKey))
	if _, err := NewOperators(f.pool).EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "test", nil); err != nil {
		t.Fatalf("enrol key: %v", err)
	}
	return keyID, priv
}

func (f learningFixture) signAdoption(t *testing.T, lessonID int64, handle string, seed byte, candidateID, baselineID int64) attest.Envelope {
	t.Helper()
	ctx := context.Background()
	keyID, priv := f.enrol(t, handle, seed)
	p, err := f.lessons.PrepareAdoption(ctx, lessonID, candidateID, baselineID, handle, keyID,
		"reviewed the held-out score card and adopt the change", time.Time{})
	if err != nil {
		t.Fatalf("PrepareAdoption = %v", err)
	}
	env, err := attest.Sign(priv, p.Statement)
	if err != nil {
		t.Fatalf("sign statement: %v", err)
	}
	return env
}

// TestLessonDeriveAndAdopt pins the whole gate: a deterministic candidate, a
// signed adoption by a distinct operator, the version bump and the stored
// sign-off.
func TestLessonDeriveAndAdopt(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	lesson := f.lessonsDerived[0]
	if lesson.Surface != learning.SurfaceCatalogueProfile || lesson.BaselineVersion != 1 {
		t.Fatalf("lesson = %+v, want a catalogue candidate at v1", lesson)
	}
	if again, err := f.lessons.Derive(ctx, "tester-harness"); err != nil || len(again) != 2 {
		t.Fatalf("re-Derive = %d lessons, %v; want the same 2, no duplicates", len(again), err)
	}

	env := f.signAdoption(t, lesson.ID, "alice", 1, f.candidateRun, f.baselineRun)
	adopted, err := f.lessons.Adopt(ctx, lesson.ID, f.candidateRun, f.baselineRun, env)
	if err != nil {
		t.Fatalf("Adopt = %v", err)
	}
	if adopted.Status != LessonAdopted || adopted.AdoptedVersion == nil || *adopted.AdoptedVersion != 2 {
		t.Errorf("lesson = %+v, want adopted at v2", adopted)
	}
	if adopted.SignoffID == nil || adopted.DecidedBy != "alice" {
		t.Errorf("lesson sign-off = %v/%q, want a stored sign-off by alice", adopted.SignoffID, adopted.DecidedBy)
	}
	active, err := f.methodology.Active(ctx, lesson.Surface)
	if err != nil {
		t.Fatalf("Active = %v", err)
	}
	if active.Version != 2 || !active.Active {
		t.Errorf("active methodology = v%d active=%t, want v2 active", active.Version, active.Active)
	}
	history, err := f.methodology.History(ctx, lesson.Surface)
	if err != nil || len(history) != 2 {
		t.Fatalf("History = %d versions, %v; want 2", len(history), err)
	}
}

// TestLessonAdoptionRefusals pins every way the gate says no.
func TestLessonAdoptionRefusals(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	lesson := f.lessonsDerived[0]

	// The loop off refuses before anything is prepared.
	off := NewLessons(f.pool, false)
	if _, err := off.PrepareAdoption(ctx, lesson.ID, f.candidateRun, f.baselineRun, "alice", "k", "a", time.Time{}); !errors.Is(err, ErrLearningOff) {
		t.Errorf("prepare with learning off = %v, want ErrLearningOff", err)
	}
	if _, err := off.Adopt(ctx, lesson.ID, f.candidateRun, f.baselineRun, attest.Envelope{}); !errors.Is(err, ErrLearningOff) {
		t.Errorf("adopt with learning off = %v, want ErrLearningOff", err)
	}

	// A dev-partition card is not adoption evidence.
	runs := NewBenchmarkRuns(f.pool)
	devCard := bench.ScoreCard{Target: "web", Archetype: bench.ArchetypeVulnerable, Partition: bench.PartitionDev,
		Mode: bench.ModeScripted, Seed: 7, Budget: bench.Budget{MaxToolCalls: 10, MaxSeconds: 60},
		MethodologyVersion: 2, EngagementID: 1, ScorerVersion: bench.ScorerVersion,
		Metrics: []bench.Metric{{Key: "recall", Numerator: 1, Denominator: 1, Value: 1, Applicable: true}}}
	dev, err := runs.Create(ctx, devCard, BenchmarkRunWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, dev, f.baselineRun, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("a dev-partition card gated an adoption")
	}

	// A candidate that is worse than the baseline is refused.
	worseCard := devCard
	worseCard.Partition = bench.PartitionHeldOut
	worseCard.Metrics = []bench.Metric{{Key: "recall", Numerator: 0, Denominator: 1, Value: 0, Applicable: true}}
	worse, err := runs.Create(ctx, worseCard, BenchmarkRunWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, worse, f.baselineRun, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("a worse candidate gated an adoption")
	}

	// A candidate run at the wrong methodology version is refused.
	wrongVersion := devCard
	wrongVersion.Partition = bench.PartitionHeldOut
	wrongVersion.MethodologyVersion = 5
	wrongVersion.Metrics = []bench.Metric{{Key: "recall", Numerator: 1, Denominator: 1, Value: 1, Applicable: true}}
	wrong, err := runs.Create(ctx, wrongVersion, BenchmarkRunWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.lessons.PrepareAdoption(ctx, lesson.ID, wrong, f.baselineRun, "alice", "k", "a", time.Time{}); err == nil {
		t.Error("a candidate run at the wrong version gated an adoption")
	}

	// The proposer cannot adopt its own lesson.
	env := f.signAdoption(t, lesson.ID, "tester-harness", 2, f.candidateRun, f.baselineRun)
	if _, err := f.lessons.Adopt(ctx, lesson.ID, f.candidateRun, f.baselineRun, env); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("self-adoption = %v, want ErrSignoffRefused", err)
	}

	// A reject records the actor and closes the lesson.
	rejected, err := f.lessons.Reject(ctx, lesson.ID, "bob", "not worth the churn")
	if err != nil || rejected.Status != LessonRejected || rejected.DecidedBy != "bob" {
		t.Fatalf("Reject = %+v, %v", rejected, err)
	}
	if _, err := f.lessons.Adopt(ctx, lesson.ID, f.candidateRun, f.baselineRun, env); err == nil {
		t.Error("a rejected lesson was adopted")
	}
}

// TestLessonRollbackAndStale pins the one-step rollback and the stale-baseline
// refusal after the methodology moves.
func TestLessonRollbackAndStale(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	first, second := f.lessonsDerived[0], f.lessonsDerived[1]

	env := f.signAdoption(t, first.ID, "alice", 3, f.candidateRun, f.baselineRun)
	if _, err := f.lessons.Adopt(ctx, first.ID, f.candidateRun, f.baselineRun, env); err != nil {
		t.Fatalf("Adopt = %v", err)
	}
	// The second lesson was proposed against v1; the surface is now v2.
	keyID, _ := f.enrol(t, "carol", 4)
	if _, err := f.lessons.PrepareAdoption(ctx, second.ID, f.candidateRun, f.baselineRun, "carol", keyID, "a", time.Time{}); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("prepare after the surface moved = %v, want ErrSignoffStale", err)
	}

	rolled, err := f.lessons.Rollback(ctx, first.ID, "alice")
	if err != nil {
		t.Fatalf("Rollback = %v", err)
	}
	if rolled.Status != LessonRolledBack {
		t.Errorf("status = %q, want rolled_back", rolled.Status)
	}
	active, err := f.methodology.Active(ctx, first.Surface)
	if err != nil || active.Version != first.BaselineVersion {
		t.Errorf("active = v%d, %v; want the baseline v%d", active.Version, err, first.BaselineVersion)
	}
	if _, err := f.lessons.Rollback(ctx, second.ID, "alice"); err == nil {
		t.Error("rolling back a non-adopted lesson succeeded")
	}
}

// TestMethodologySeedAndHistory pins the seed's idempotence and the store's
// error surfaces.
func TestMethodologySeedAndHistory(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	s := NewMethodology(pool)
	if err := s.Seed(ctx, learning.DefaultSurfaces()); err != nil {
		t.Fatal(err)
	}
	if err := s.Seed(ctx, learning.DefaultSurfaces()); err != nil {
		t.Fatalf("re-seed = %v", err)
	}
	active, err := s.ActiveAll(ctx)
	if err != nil || len(active) != len(learning.Surfaces()) {
		t.Fatalf("ActiveAll = %d surfaces, %v; want %d", len(active), err, len(learning.Surfaces()))
	}
	for _, surface := range learning.Surfaces() {
		if active[surface].Version != 1 {
			t.Errorf("%s = v%d, want v1", surface, active[surface].Version)
		}
	}
	if _, err := s.Active(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Active(unknown) = %v, want ErrNotFound", err)
	}
	if err := s.Seed(ctx, map[string]json.RawMessage{"scope": json.RawMessage(`{}`)}); err == nil {
		t.Error("seeding an immutable surface succeeded")
	}

	var nilS *Methodology
	if err := nilS.Seed(ctx, nil); err == nil {
		t.Error("nil Seed = nil, want an error")
	}
	if _, err := nilS.Active(ctx, "x"); err == nil {
		t.Error("nil Active = nil, want an error")
	}
	if _, err := nilS.ActiveAll(ctx); err == nil {
		t.Error("nil ActiveAll = nil, want an error")
	}
	if _, err := nilS.History(ctx, "x"); err == nil {
		t.Error("nil History = nil, want an error")
	}
	if _, err := nilS.Adopt(ctx, nil, "x", nil, "", "", 0); err == nil {
		t.Error("nil Adopt = nil, want an error")
	}
	if _, err := nilS.Rollback(ctx, nil, "x", 1); err == nil {
		t.Error("nil Rollback = nil, want an error")
	}
}

// TestLessonStoreErrors pins the lesson store's refusals and nil behaviour.
func TestLessonStoreErrors(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	lesson := f.lessonsDerived[0]

	if got, err := f.lessons.List(ctx, LessonFilter{Status: LessonCandidate}); err != nil || len(got) != 2 {
		t.Errorf("List = %d, %v; want 2 candidates", len(got), err)
	}
	if got, err := f.lessons.List(ctx, LessonFilter{Surface: learning.SurfaceCatalogueProfile, Limit: 1}); err != nil || len(got) != 1 {
		t.Errorf("filtered List = %d, %v", len(got), err)
	}
	if _, err := f.lessons.Get(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v, want ErrNotFound", err)
	}
	if _, err := f.lessons.Reject(ctx, 999999, "x", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reject missing = %v, want ErrNotFound", err)
	}
	if _, err := f.lessons.Reject(ctx, lesson.ID, "x", ""); err != nil {
		t.Fatalf("Reject = %v", err)
	}
	if _, err := f.lessons.Reject(ctx, lesson.ID, "x", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("re-Reject = %v, want ErrNotFound", err)
	}

	var nilL *Lessons
	if _, err := nilL.Derive(ctx, ""); err == nil {
		t.Error("nil Derive = nil, want an error")
	}
	if _, err := nilL.List(ctx, LessonFilter{}); err == nil {
		t.Error("nil List = nil, want an error")
	}
	if _, err := nilL.Get(ctx, 1); err == nil {
		t.Error("nil Get = nil, want an error")
	}
	if _, err := nilL.Reject(ctx, 1, "", ""); err == nil {
		t.Error("nil Reject = nil, want an error")
	}
	if _, err := nilL.Rollback(ctx, 1, ""); err == nil {
		t.Error("nil Rollback = nil, want an error")
	}
	if _, err := nilL.PrepareAdoption(ctx, 1, 1, 1, "", "", "", time.Time{}); err == nil {
		t.Error("nil PrepareAdoption = nil, want an error")
	}
	if _, err := nilL.Adopt(ctx, 1, 1, 1, attest.Envelope{}); err == nil {
		t.Error("nil Adopt = nil, want an error")
	}
}

// TestAdoptionBudget pins the bounded edit budget: once the window's adoptions
// are spent, no further adoption is prepared.
func TestAdoptionBudget(t *testing.T) {
	t.Parallel()
	f := newLearningFixture(t)
	ctx := context.Background()
	for i := 0; i < AdoptionBudget; i++ {
		if _, err := f.pool.Exec(ctx, `
			INSERT INTO harness.lessons (fingerprint, surface, proposed_change, status, decided_at, decided_by)
			VALUES ($1, 'catalogue_profile', '{}'::jsonb, $2, now(), 'alice')`,
			"fp-budget-"+string(rune('a'+i)), LessonAdopted); err != nil {
			t.Fatal(err)
		}
	}
	keyID, _ := f.enrol(t, "dave", 9)
	_, err := f.lessons.PrepareAdoption(ctx, f.lessonsDerived[0].ID, f.candidateRun, f.baselineRun, "dave", keyID, "a", time.Time{})
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("prepare past the budget = %v, want a budget refusal", err)
	}
}
