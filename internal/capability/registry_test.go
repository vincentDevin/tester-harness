package capability

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	"tester-harness/internal/events"
)

func manifestFor(t *testing.T, kind, name, content string) Manifest {
	t.Helper()
	m, err := Parse([]byte(`{"schema_version":1,"kind":"` + kind + `","name":"` + name + `","content":` + content + `,"provenance":{"lesson_id":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func activeFor(t *testing.T, id int64, kind, name, content string) Active {
	t.Helper()
	m := manifestFor(t, kind, name, content)
	hash, err := m.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	return Active{ID: id, Kind: kind, Name: name, ContentHash: hash, Manifest: m}
}

func TestRegistryAtomicSwapAndRollback(t *testing.T) {
	t.Parallel()
	var applied []map[string]Active
	failNext := false
	reg := NewRegistry(func(state map[string]Active) error {
		if failNext {
			failNext = false
			return errors.New("consumer refused")
		}
		cp := map[string]Active{}
		for k, v := range state {
			cp[k] = v
		}
		applied = append(applied, cp)
		return nil
	})
	skill := activeFor(t, 1, KindSkill, "web-recon", `{"content":"v1"}`)
	if err := reg.Apply(skill); err != nil {
		t.Fatal(err)
	}
	prompt := activeFor(t, 2, KindPrompt, "triage", `{"content":"p"}`)
	if err := reg.Apply(prompt); err != nil {
		t.Fatal(err)
	}
	triage := activeFor(t, 5, KindPrompt, "triage-extra", `{"content":"p"}`)
	if err := reg.Apply(triage); err != nil {
		t.Fatal(err)
	}
	snap := reg.Snapshot()
	if len(snap) != 3 || snap[0].Kind != KindPrompt || snap[0].Name != "triage" || snap[1].Kind != KindPrompt || snap[2].Kind != KindSkill {
		t.Fatalf("snapshot = %+v", snap)
	}
	if err := reg.ReplaceAll([]Active{skill, prompt}); err != nil {
		t.Fatal(err)
	}
	if got := findWebRecon(reg.Snapshot()); got == nil || got.ID != 1 {
		t.Errorf("active = %+v, want id 1", got)
	}

	// A failing application leaves the previous snapshot active and restores consumers.
	failNext = true
	bad := activeFor(t, 3, KindSkill, "web-recon", `{"content":"v2"}`)
	if err := reg.Apply(bad); err == nil || !strings.Contains(err.Error(), "consumer refused") {
		t.Fatalf("Apply failed-swap = %v", err)
	}
	if got := findWebRecon(reg.Snapshot()); got == nil || got.ID != 1 {
		t.Errorf("active after failed swap = %+v, want id 1", got)
	}
	if last := applied[len(applied)-1]; last[Key(KindSkill, "web-recon")].ID != 1 {
		t.Errorf("applier was not restored to the previous state: %+v", last)
	}

	// Validation refusal changes nothing and never calls the applier.
	count := len(applied)
	if err := reg.Apply(Active{Kind: "scope", Name: "bad", Manifest: Manifest{Kind: "scope"}}); err == nil {
		t.Error("immutable kind applied")
	}
	if len(applied) != count {
		t.Error("a refused active touched the applier")
	}

	// ReplaceAll (rollback/boot) and Remove.
	next := activeFor(t, 4, KindSkill, "web-recon", `{"content":"v3"}`)
	if err := reg.ReplaceAll([]Active{next}); err != nil {
		t.Fatal(err)
	}
	if snap := reg.Snapshot(); len(snap) != 1 || snap[0].ID != 4 {
		t.Errorf("replaced snapshot = %+v", snap)
	}
	if err := reg.ReplaceAll(nil); err != nil {
		t.Fatal(err)
	}
	if snap := reg.Snapshot(); len(snap) != 0 {
		t.Errorf("after replace-all nil = %+v", snap)
	}
	if err := reg.ReplaceAll([]Active{{Kind: "scope", Name: "bad", Manifest: Manifest{Kind: "scope"}}}); err == nil {
		t.Error("ReplaceAll accepted an invalid manifest")
	}
	// Active whose kind/name disagrees with its manifest is refused.
	if err := reg.Apply(Active{Kind: KindSkill, Name: "aa", Manifest: manifestFor(t, KindSkill, "bb", `{"content":"x"}`)}); err == nil {
		t.Error("Apply accepted a mismatched manifest")
	}

}

type fakeBackend struct {
	revisions   map[int64]Revision
	active      map[string]Revision
	nextID      int64
	staged      []Manifest
	activated   []int64
	rejected    []int64
	rolledBack  []int64
	restored    []int64
	restoreErr  error
	prepareFail error
	getErr      error
	listErr     error
	activeErr   error
	activateErr error
	stageErr    error
	rejectErr   error
	rollbackErr error
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{revisions: map[int64]Revision{}, active: map[string]Revision{}}
}

func (f *fakeBackend) Stage(_ context.Context, m Manifest, by string) (Revision, error) {
	if f.stageErr != nil {
		return Revision{}, f.stageErr
	}
	hash, _ := m.ContentHash()
	f.nextID++
	rev := Revision{
		ID: f.nextID, Kind: m.Kind, Name: m.Name, Manifest: m, ContentHash: hash,
		Provenance: m.Provenance, BehaviorChanging: m.BehaviorChanging(),
		Status: StatusStaged, ProposedBy: by, ProposedAt: time.Unix(0, 0).UTC(), Diff: Diff(nil, m),
	}
	f.revisions[rev.ID] = rev
	f.staged = append(f.staged, m)
	return rev, nil
}

func (f *fakeBackend) Get(_ context.Context, id int64) (Revision, error) {
	if f.getErr != nil {
		return Revision{}, f.getErr
	}
	rev, ok := f.revisions[id]
	if !ok {
		return Revision{}, errors.New("not found")
	}
	return rev, nil
}

func (f *fakeBackend) List(_ context.Context, fl ListFilter) ([]Revision, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []Revision
	for _, r := range f.revisions {
		if fl.Status != "" && r.Status != fl.Status {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeBackend) Active(_ context.Context) ([]Revision, error) {
	if f.activeErr != nil {
		return nil, f.activeErr
	}
	out := make([]Revision, 0, len(f.active))
	for _, r := range f.active {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeBackend) PrepareAdoption(_ context.Context, id int64, operator, keyID, attestation string, at time.Time) (Prepared, error) {
	if f.prepareFail != nil {
		return Prepared{}, f.prepareFail
	}
	rev, ok := f.revisions[id]
	if !ok {
		return Prepared{}, errors.New("not found")
	}
	return Prepared{Canonical: []byte("stmt"), SHA256: "sha", Summary: rev.Kind + " " + rev.Name}, nil
}

func (f *fakeBackend) Activate(_ context.Context, id int64, _ attest.Envelope) (Revision, error) {
	if f.activateErr != nil {
		return Revision{}, f.activateErr
	}
	rev, ok := f.revisions[id]
	if !ok {
		return Revision{}, errors.New("not found")
	}
	key := Key(rev.Kind, rev.Name)
	if prev, ok := f.active[key]; ok {
		prev.Status = StatusSuperseded
		f.revisions[prev.ID] = prev
		rev.PreviousRevisionID = &prev.ID
	}
	rev.Status = StatusActive
	now := time.Unix(10, 0).UTC()
	rev.DecidedAt = &now
	rev.DecidedBy = "alice"
	f.revisions[id] = rev
	f.active[key] = rev
	f.activated = append(f.activated, id)
	return rev, nil
}

func (f *fakeBackend) Reject(_ context.Context, id int64, by, note string) (Revision, error) {
	if f.rejectErr != nil {
		return Revision{}, f.rejectErr
	}
	rev, ok := f.revisions[id]
	if !ok {
		return Revision{}, errors.New("not found")
	}
	rev.Status = StatusRejected
	rev.DecidedBy = by
	rev.Note = note
	f.revisions[id] = rev
	f.rejected = append(f.rejected, id)
	return rev, nil
}

func (f *fakeBackend) RestoreAfterFailed(_ context.Context, id int64, by, note string) (Revision, error) {
	if f.restoreErr != nil {
		return Revision{}, f.restoreErr
	}
	rev := f.revisions[id]
	rev.Status = StatusFailed
	rev.DecidedBy = by
	rev.Note = note
	f.revisions[id] = rev
	key := Key(rev.Kind, rev.Name)
	delete(f.active, key)
	if rev.PreviousRevisionID != nil {
		if prev, ok := f.revisions[*rev.PreviousRevisionID]; ok {
			prev.Status = StatusActive
			f.revisions[prev.ID] = prev
			f.active[key] = prev
		}
	}
	f.restored = append(f.restored, id)
	return rev, nil
}

func (f *fakeBackend) Rollback(_ context.Context, id int64, by, note string) (Revision, error) {
	if f.rollbackErr != nil {
		return Revision{}, f.rollbackErr
	}
	rev, ok := f.revisions[id]
	if !ok {
		return Revision{}, errors.New("not found")
	}
	rev.Status = StatusRolledBack
	rev.DecidedBy = by
	rev.Note = note
	f.revisions[id] = rev
	key := Key(rev.Kind, rev.Name)
	delete(f.active, key)
	if rev.PreviousRevisionID != nil {
		if prev, ok := f.revisions[*rev.PreviousRevisionID]; ok {
			prev.Status = StatusActive
			f.revisions[prev.ID] = prev
			f.active[key] = prev
		}
	}
	f.rolledBack = append(f.rolledBack, id)
	return rev, nil
}

func TestServiceStageAdoptRollbackAndFailure(t *testing.T) {
	t.Parallel()
	backend := newFakeBackend()
	bus := events.NewMemBusWithDrain(nil, 20, events.DrainConfig{}, zap.NewNop())
	var failApply bool
	reg := NewRegistry(func(state map[string]Active) error {
		if failApply {
			failApply = false
			return errors.New("registration refused")
		}
		return nil
	})
	svc := NewService(backend, reg, bus)

	// Stage requires provenance.
	if _, err := svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"}}`), "agent"); err == nil {
		t.Error("staging without provenance succeeded")
	}
	rev, err := svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v1"},"provenance":{"lesson_id":3}}`), "agent")
	if err != nil || rev.ID != 1 || rev.Status != StatusStaged {
		t.Fatalf("StageRaw = %+v, %v", rev, err)
	}
	if _, err := svc.PrepareAdoption(context.Background(), 1, "alice", "k1", "ok", time.Now()); err != nil {
		t.Fatal(err)
	}
	active, err := svc.Adopt(context.Background(), 1, attest.Envelope{})
	if err != nil || active.Status != StatusActive {
		t.Fatalf("Adopt = %+v, %v", active, err)
	}
	if got := findWebRecon(reg.Snapshot()); got == nil || got.ID != 1 {
		t.Errorf("registry after adopt = %+v, want id 1", got)
	}

	// A failed reload rolls back automatically and notifies.
	_, err = svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v2"},"provenance":{"lesson_id":3}}`), "agent")
	if err != nil {
		t.Fatal(err)
	}
	failApply = true
	failed, err := svc.Adopt(context.Background(), 2, attest.Envelope{})
	if err == nil || !strings.Contains(err.Error(), "reload failed") {
		t.Fatalf("Adopt failed-apply = %v", err)
	}
	if failed.Status != StatusFailed || len(backend.restored) != 1 {
		t.Errorf("failed revision = %+v, restored = %v", failed, backend.restored)
	}
	if got := findWebRecon(reg.Snapshot()); got == nil || got.ID != 1 {
		t.Errorf("registry after failed reload = %+v, want the previous revision", got)
	}

	// Rollback of an active revision restores the previous one in the runtime.
	_, _ = svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"v3"},"provenance":{"lesson_id":3}}`), "agent")
	if _, err := svc.Adopt(context.Background(), 3, attest.Envelope{}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rollback(context.Background(), 3, "alice", "bad docs"); err != nil {
		t.Fatal(err)
	}
	if got := findWebRecon(reg.Snapshot()); got == nil || got.ID != 1 {
		t.Errorf("registry after rollback = %+v, want id 1", got)
	}

	// Reject, list, get, active, load, unavailable.
	_, _ = svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"prompt","name":"triage","content":{"content":"p"},"provenance":{"engagement_id":5}}`), "agent")
	if r, err := svc.Reject(context.Background(), 4, "alice", "not useful"); err != nil || r.Status != StatusRejected {
		t.Errorf("Reject = %+v, %v", r, err)
	}
	if list, err := svc.List(context.Background(), ListFilter{Status: StatusRejected}); err != nil || len(list) != 1 {
		t.Errorf("List = %+v, %v", list, err)
	}
	if _, err := svc.Get(context.Background(), 1); err != nil {
		t.Errorf("Get = %v", err)
	}
	if err := svc.Load(context.Background()); err != nil {
		t.Errorf("Load = %v", err)
	}
	if _, err := NewService(nil, nil, nil).Stage(context.Background(), Manifest{}, ""); !errors.Is(err, ErrUnavailable) {
		t.Error("unconfigured service must refuse")
	}

	// The bus heard staged, reloaded, failed, rolled back and rejected events.
	recent := bus.Recent(events.Filter{})
	types := map[string]int{}
	for _, ev := range recent {
		types[ev.Type]++
	}
	for _, want := range []string{events.TypeCapabilityStaged, events.TypeCapabilityReloaded, events.TypeCapabilityFailed, events.TypeCapabilityRolledBack, events.TypeCapabilityRejected} {
		if types[want] == 0 {
			t.Errorf("no %s event published (got %v)", want, types)
		}
	}
}

func TestServiceDomainHelpers(t *testing.T) {
	t.Parallel()
	oldTool := manifestFor(t, KindTool, "httpx", `{"description":"old"}`)
	newTool := manifestFor(t, KindTool, "httpx", `{"description":"new"}`)
	if d := Diff(&oldTool, newTool); !strings.Contains(d, "+ description: new") {
		t.Errorf("tool diff = %q", d)
	}
	if !reflect.DeepEqual(Kinds, []string{KindPrompt, KindSkill, KindTool}) {
		t.Errorf("Kinds = %v", Kinds)
	}
	raw, _ := json.Marshal(Active{ID: 1, Kind: KindSkill, Name: "web", Manifest: manifestFor(t, KindSkill, "web", `{"content":"x"}`)})
	if !strings.Contains(string(raw), `"content_sha256"`) && !strings.Contains(string(raw), `"id":1`) {
		t.Errorf("active json = %s", raw)
	}
}

func TestServiceErrorPathsAndCoverage(t *testing.T) {
	t.Parallel()
	var nilSvc *Service
	if nilSvc.Registry() != nil {
		t.Error("nil service has a registry")
	}
	if _, err := nilSvc.StageRaw(context.Background(), nil, ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("nil StageRaw = %v", err)
	}
	if _, err := nilSvc.Stage(context.Background(), Manifest{}, ""); !errors.Is(err, ErrUnavailable) {
		t.Error("nil Stage did not refuse")
	}
	if _, err := nilSvc.PrepareAdoption(context.Background(), 1, "", "", "", time.Time{}); !errors.Is(err, ErrUnavailable) {
		t.Error("nil PrepareAdoption did not refuse")
	}
	if _, err := nilSvc.Adopt(context.Background(), 1, attest.Envelope{}); !errors.Is(err, ErrUnavailable) {
		t.Error("nil Adopt did not refuse")
	}
	if _, err := nilSvc.Reject(context.Background(), 1, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Error("nil Reject did not refuse")
	}
	if _, err := nilSvc.Rollback(context.Background(), 1, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Error("nil Rollback did not refuse")
	}
	if err := nilSvc.Load(context.Background()); err != nil {
		t.Errorf("nil Load = %v", err)
	}
	if _, err := nilSvc.Get(context.Background(), 1); !errors.Is(err, ErrUnavailable) {
		t.Error("nil Get did not refuse")
	}
	if _, err := nilSvc.List(context.Background(), ListFilter{}); !errors.Is(err, ErrUnavailable) {
		t.Error("nil List did not refuse")
	}

	backend := newFakeBackend()
	svc := NewService(backend, NewRegistry(nil), nil)
	if svc.Registry() == nil {
		t.Fatal("Registry() = nil")
	}
	if _, err := svc.StageRaw(context.Background(), []byte(`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"lesson_id":1}}`), "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StageRaw(context.Background(), []byte(`not json`), "agent"); err == nil {
		t.Error("StageRaw accepted invalid JSON")
	}
	if _, err := svc.Stage(context.Background(), Manifest{Kind: KindSkill, Name: "web", Content: json.RawMessage(`{"content":"x"}`)}, "agent"); err == nil {
		t.Error("Stage accepted an invalid manifest")
	}
	noProv, err := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"web2","content":{"content":"x"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Stage(context.Background(), noProv, "agent"); err == nil {
		t.Error("Stage accepted a manifest without provenance")
	}
	// Backend errors propagate.
	backend.stageErr = errors.New("stage failed")
	if _, err := svc.Stage(context.Background(), manifestFor(t, KindPrompt, "triage", `{"content":"x"}`), "agent"); err == nil {
		t.Error("Stage swallowed the backend error")
	}
	backend.stageErr = nil
	backend.prepareFail = errors.New("prepare failed")
	if _, err := svc.PrepareAdoption(context.Background(), 1, "a", "k", "att", time.Now()); err == nil {
		t.Error("PrepareAdoption swallowed the backend error")
	}
	backend.prepareFail = nil
	backend.activateErr = errors.New("activate failed")
	if _, err := svc.Adopt(context.Background(), 1, attest.Envelope{}); err == nil {
		t.Error("Adopt swallowed the activation error")
	}
	backend.activateErr = nil
	backend.rejectErr = errors.New("reject failed")
	if _, err := svc.Reject(context.Background(), 1, "a", ""); err == nil {
		t.Error("Reject swallowed the backend error")
	}
	backend.rejectErr = nil
	backend.rollbackErr = errors.New("rollback failed")
	if _, err := svc.Rollback(context.Background(), 1, "a", ""); err == nil {
		t.Error("Rollback swallowed the backend error")
	}
	backend.rollbackErr = nil
	backend.getErr = errors.New("get failed")
	if _, err := svc.Get(context.Background(), 1); err == nil {
		t.Error("Get swallowed the backend error")
	}
	backend.getErr = nil
	backend.listErr = errors.New("list failed")
	if _, err := svc.List(context.Background(), ListFilter{}); err == nil {
		t.Error("List swallowed the backend error")
	}
	backend.listErr = nil
	backend.activeErr = errors.New("active failed")
	if err := svc.Load(context.Background()); err == nil {
		t.Error("Load swallowed the backend error")
	}
	// Adopt success then rollback sync failure surfaces.
	backend.activeErr = nil
	if _, err := svc.Adopt(context.Background(), 1, attest.Envelope{}); err != nil {
		t.Fatal(err)
	}
	backend.activeErr = errors.New("active failed")
	if _, err := svc.Rollback(context.Background(), 1, "a", ""); err == nil {
		t.Error("Rollback did not report a runtime sync failure")
	}
}

func findWebRecon(items []Active) *Active {
	for i := range items {
		if items[i].Kind == KindSkill && items[i].Name == "web-recon" {
			return &items[i]
		}
	}
	return nil
}
