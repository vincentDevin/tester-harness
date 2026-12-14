package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/capability"
)

type capabilityFixture struct {
	pool   *Pool
	store  *CapabilityRevisions
	engID  int64
	keyID  string
	priv   ed25519.PrivateKey
	lesson int64
}

func newCapabilityFixture(t *testing.T) capabilityFixture {
	t.Helper()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "capability", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.engagement_outcomes
		(engagement_id, target, findings_by_disposition, findings_by_severity, attempts, scope_coverage, cost)
		VALUES ($1, 'app.example.com', '{}', '{}', '{}', '{}', '{}')`, eng.ID); err != nil {
		t.Fatalf("outcome: %v", err)
	}
	var lessonID int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.lessons
		(fingerprint, surface, cue, proposed_change, status, proposed_by)
		VALUES ('cap-lesson-1', 'tool_heuristics', 'confirmed lesson', '{}', 'adopted', 'agent')
		RETURNING id`).Scan(&lessonID); err != nil {
		t.Fatalf("lesson: %v", err)
	}
	ops := NewOperators(pool)
	op, err := ops.Create(ctx, "alice", "")
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = 7
	}
	priv := ed25519.NewKeyFromSeed(raw)
	keyID := attest.KeyID(priv.Public().(ed25519.PublicKey))
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "test", nil); err != nil {
		t.Fatalf("enrol key: %v", err)
	}
	return capabilityFixture{
		pool: pool, store: NewCapabilityRevisions(pool),
		engID: eng.ID, keyID: keyID, priv: priv, lesson: lessonID,
	}
}

func capManifest(t *testing.T, raw string) capability.Manifest {
	t.Helper()
	m, err := capability.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse manifest: %v", err)
	}
	return m
}

func (f capabilityFixture) sign(t *testing.T, id int64) attest.Envelope {
	t.Helper()
	p, err := f.store.PrepareAdoption(context.Background(), id, "alice", f.keyID, "reviewed the capability diff", time.Time{})
	if err != nil {
		t.Fatalf("PrepareAdoption: %v", err)
	}
	if p.Summary == "" || len(p.Canonical) == 0 || p.SHA256 == "" {
		t.Fatalf("prepared statement is incomplete: %+v", p)
	}
	env, err := attest.Sign(f.priv, p.Statement)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return env
}

func TestCapabilityStageValidateAndImmutableRefusal(t *testing.T) {
	t.Parallel()
	f := newCapabilityFixture(t)
	ctx := context.Background()

	// Provenance must be recorded facts.
	if _, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"engagement_id":999999}}`), "agent"); err == nil || !strings.Contains(err.Error(), "no recorded outcome") {
		t.Fatalf("Stage with unknown outcome = %v", err)
	}
	if _, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":999999}}`), "agent"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("Stage with unknown lesson = %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.lessons SET status = 'rejected' WHERE id = $1`, f.lesson); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent"); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("Stage with rejected lesson = %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.lessons SET status = 'adopted' WHERE id = $1`, f.lesson); err != nil {
		t.Fatal(err)
	}
	// The store refuses an immutable surface even when Parse was bypassed.
	if _, err := f.store.Stage(ctx, capability.Manifest{SchemaVersion: 1, Kind: "scope", Name: "all", Content: []byte(`{}`)}, "agent"); err == nil || !strings.Contains(err.Error(), "not reloadable") {
		t.Fatalf("Stage immutable kind = %v", err)
	}
	if _, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent"); err != nil {
		t.Fatalf("Stage valid lesson = %v", err)
	}

	rev, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"# Recon\nUse httpx"},"provenance":{"engagement_id":`+capItoa(f.engID)+`,"rationale":"closed outcome"}}`), "agent")
	if err != nil {
		t.Fatalf("Stage = %v", err)
	}
	if rev.Status != capability.StatusStaged || rev.BehaviorChanging || !strings.Contains(rev.Diff, "+ # Recon") {
		t.Fatalf("staged revision = %+v", rev)
	}
	if rev.GateResults["provenance_verified"] != true || rev.GateResults["immutable_surfaces"] != "refused" {
		t.Errorf("gate results = %+v", rev.GateResults)
	}
	again, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"# Recon\nUse httpx"},"provenance":{"engagement_id":`+capItoa(f.engID)+`}}`), "agent")
	if err != nil || again.ID != rev.ID {
		t.Fatalf("re-stage same manifest = %+v, %v; want id %d", again, err, rev.ID)
	}
}

func TestCapabilityAdoptRollbackAndStaleSignature(t *testing.T) {
	t.Parallel()
	f := newCapabilityFixture(t)
	ctx := context.Background()

	// Self-reload is refused: the proposer cannot sign its own revision.
	self, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"self","content":{"content":"x"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "alice")
	if err != nil {
		t.Fatal(err)
	}
	env := f.sign(t, self.ID)
	if _, err := f.store.Activate(ctx, self.ID, env); !errors.Is(err, ErrSignoffRefused) {
		t.Fatalf("self-reload = %v, want ErrSignoffRefused", err)
	}

	// A normal staged revision is prepared, signed and activated.
	rev1, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.store.PrepareAdoption(ctx, rev1.ID, "alice", f.keyID, "reviewed", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Statement.Kind != SignoffKindCapability || p.Statement.Subject == nil || !strings.Contains(p.Summary, "web-recon") {
		t.Fatalf("prepared = %+v", p)
	}
	env1, err := attest.Sign(f.priv, p.Statement)
	if err != nil {
		t.Fatal(err)
	}
	active, err := f.store.Activate(ctx, rev1.ID, env1)
	if err != nil {
		t.Fatalf("Activate = %v", err)
	}
	if active.Status != capability.StatusActive || active.DecidedBy != "alice" || active.SignoffID == nil {
		t.Fatalf("active revision = %+v", active)
	}
	acts, err := f.store.Active(ctx)
	if err != nil || len(acts) != 1 || acts[0].ID != rev1.ID {
		t.Fatalf("Active = %+v, %v", acts, err)
	}
	if _, err := f.store.PrepareAdoption(ctx, rev1.ID, "alice", f.keyID, "again", time.Time{}); err == nil {
		t.Error("PrepareAdoption accepted an active revision")
	}
	if _, err := f.store.Activate(ctx, rev1.ID, env1); err == nil {
		t.Error("Activate accepted an active revision")
	}

	// Prepared statements go stale when the active revision changes.
	rev2, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v2"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rev2.Diff, "-v1") || !strings.Contains(rev2.Diff, "+v2") {
		t.Errorf("diff against active = %q", rev2.Diff)
	}
	staleP, err := f.store.PrepareAdoption(ctx, rev2.ID, "alice", f.keyID, "reviewed", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	staleEnv, _ := attest.Sign(f.priv, staleP.Statement)
	rev1b, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v2b"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Activate(ctx, rev1b.ID, f.sign(t, rev1b.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Activate(ctx, rev2.ID, staleEnv); !errors.Is(err, ErrSignoffStale) {
		t.Fatalf("stale activate = %v, want ErrSignoffStale", err)
	}

	// Rollback restores the previous revision.
	if _, err := f.store.Rollback(ctx, rev1b.ID, "alice", "bad docs"); err != nil {
		t.Fatalf("Rollback = %v", err)
	}
	acts, _ = f.store.Active(ctx)
	if len(acts) != 1 || acts[0].ID != rev1.ID {
		t.Fatalf("after rollback active = %+v, want rev %d", acts, rev1.ID)
	}
	if _, err := f.store.Rollback(ctx, rev1b.ID, "alice", "again"); err == nil {
		t.Error("Rollback accepted a rolled-back revision")
	}

	// A failed swap restores the previous active revision and marks the new one failed.
	rev3, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v3"},"provenance":{"lesson_id":`+capItoa(f.lesson)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Activate(ctx, rev3.ID, f.sign(t, rev3.ID)); err != nil {
		t.Fatal(err)
	}
	failed, err := f.store.RestoreAfterFailed(ctx, rev3.ID, "capability layer", "apply failed")
	if err != nil || failed.Status != capability.StatusFailed {
		t.Fatalf("RestoreAfterFailed = %+v, %v", failed, err)
	}
	acts, _ = f.store.Active(ctx)
	if len(acts) != 1 || acts[0].ID != rev1.ID {
		t.Fatalf("after failed swap active = %+v, want rev %d", acts, rev1.ID)
	}
	if _, err := f.store.RestoreAfterFailed(ctx, rev3.ID, "x", "y"); err == nil {
		t.Error("RestoreAfterFailed accepted a non-active revision")
	}

	// Reject and decision guards.
	rev4, err := f.store.Stage(ctx, capManifest(t, `{"schema_version":1,"kind":"prompt","name":"triage","content":{"content":"prefer verified"},"provenance":{"engagement_id":`+capItoa(f.engID)+`}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := f.store.Reject(ctx, rev4.ID, "alice", "not useful")
	if err != nil || rejected.Status != capability.StatusRejected || rejected.DecidedBy != "alice" {
		t.Fatalf("Reject = %+v, %v", rejected, err)
	}
	if _, err := f.store.Reject(ctx, rev4.ID, "alice", "again"); err == nil {
		t.Error("Reject accepted a non-staged revision")
	}
	if _, err := f.store.Get(ctx, 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}
	list, err := f.store.List(ctx, capability.ListFilter{Status: capability.StatusStaged, Kind: capability.KindSkill, Name: "web-recon", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Status != capability.StatusStaged || r.Kind != capability.KindSkill || r.Name != "web-recon" {
			t.Errorf("filtered revision = %+v", r)
		}
	}
}

func capItoa(n int64) string { return strconv.FormatInt(n, 10) }
