package artifactledger

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"
)

type fakeStore struct {
	artifacts map[int64]Artifact
	seq       int64
	report    *Report
	getErr    error
	listErr   error
	markErr   error
	reportErr error
}

func newFakeStore() *fakeStore { return &fakeStore{artifacts: map[int64]Artifact{}} }

func (s *fakeStore) Create(_ context.Context, in Artifact) (Artifact, error) {
	s.seq++
	in.ID = s.seq
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now()
	}
	if in.Status == "" {
		in.Status = StatusOutstanding
	}
	s.artifacts[in.ID] = in
	return in, nil
}
func (s *fakeStore) Get(_ context.Context, id int64) (Artifact, error) {
	if s.getErr != nil {
		return Artifact{}, s.getErr
	}
	a, ok := s.artifacts[id]
	if !ok {
		return Artifact{}, ErrNotFound
	}
	return a, nil
}
func (s *fakeStore) ByRef(_ context.Context, refKind string, refID int64) (Artifact, error) {
	for _, a := range s.artifacts {
		if a.RefKind == refKind && a.RefID != nil && *a.RefID == refID {
			return a, nil
		}
	}
	return Artifact{}, ErrNotFound
}
func (s *fakeStore) ListByEngagement(_ context.Context, engagementID int64) ([]Artifact, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	var out []Artifact
	for _, a := range s.artifacts {
		if a.EngagementID == engagementID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (s *fakeStore) MarkTornDown(_ context.Context, id int64, note string, at time.Time) (Artifact, error) {
	if s.markErr != nil {
		return Artifact{}, s.markErr
	}
	a, ok := s.artifacts[id]
	if !ok {
		return Artifact{}, ErrNotFound
	}
	a.Status, a.Note, a.TornDownAt = StatusTornDown, note, &at
	s.artifacts[id] = a
	return a, nil
}
func (s *fakeStore) MarkOutstanding(_ context.Context, id int64, note string) (Artifact, error) {
	if s.markErr != nil {
		return Artifact{}, s.markErr
	}
	a, ok := s.artifacts[id]
	if !ok {
		return Artifact{}, ErrNotFound
	}
	if a.Status != StatusTornDown {
		a.Note = note
		s.artifacts[id] = a
	}
	return a, nil
}
func (s *fakeStore) RecordReport(_ context.Context, _ int64, report Report) error {
	if s.reportErr != nil {
		return s.reportErr
	}
	cp := report
	s.report = &cp
	return nil
}

type failingCreateStore struct {
	*fakeStore
	err error
}

func (s *failingCreateStore) Create(context.Context, Artifact) (Artifact, error) {
	return Artifact{}, s.err
}

type scriptRunner struct {
	out  map[string]string
	errs map[string]error
	seen []string
}

func (r *scriptRunner) run(_ context.Context, box, cmd string) (string, error) {
	r.seen = append(r.seen, box+":"+cmd)
	if r.errs != nil {
		if err := r.errs[cmd]; err != nil {
			return r.out[cmd], err
		}
	}
	return r.out[cmd], nil
}

func validInput() CreateInput {
	return CreateInput{
		EngagementID: 7, Kind: KindUploadedFile, Label: "shell.php", Box: "lab-box", Target: "app.example.com",
		Locator: "/var/www/shell.php", Teardown: "rm -f /var/www/shell.php", Verify: "test -e /var/www/shell.php && echo present",
	}
}

func TestRecordValidationAndDefaults(t *testing.T) {
	store := newFakeStore()
	svc := NewService(store, nil, nil)
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc.SetNow(func() time.Time { return fixed })
	art, err := svc.Record(context.Background(), validInput())
	if err != nil {
		t.Fatal(err)
	}
	if art.ID == 0 || art.Status != StatusOutstanding || !art.CreatedAt.Equal(fixed) || art.Kind != KindUploadedFile ||
		art.Box != "lab-box" || art.Locator != "/var/www/shell.php" || art.Target != "app.example.com" {
		t.Errorf("recorded = %+v", art)
	}
	// RefID links a persistence test.
	in := validInput()
	in.RefKind, in.RefID = RefKindPersistenceTest, 42
	ref, err := svc.Record(context.Background(), in)
	if err != nil || ref.RefID == nil || *ref.RefID != 42 || ref.RefKind != RefKindPersistenceTest {
		t.Errorf("ref artifact = %+v, %v", ref, err)
	}
	// Beacon canaries may omit verify; every other kind must provide it.
	in = validInput()
	in.Kind, in.Verify = KindBeacon, ""
	if _, err := svc.Record(context.Background(), in); err != nil {
		t.Errorf("beacon without verify = %v", err)
	}
	in = validInput()
	in.Verify = " "
	if _, err := svc.Record(context.Background(), in); err == nil || !strings.Contains(err.Error(), "verify") {
		t.Errorf("non-beacon without verify = %v", err)
	}
	for name, mutate := range map[string]func(*CreateInput){
		"no engagement":  func(i *CreateInput) { i.EngagementID = 0 },
		"bad kind":       func(i *CreateInput) { i.Kind = "spaceship" },
		"empty label":    func(i *CreateInput) { i.Label = " " },
		"long label":     func(i *CreateInput) { i.Label = strings.Repeat("x", 201) },
		"empty box":      func(i *CreateInput) { i.Box = " " },
		"long box":       func(i *CreateInput) { i.Box = strings.Repeat("x", 201) },
		"empty teardown": func(i *CreateInput) { i.Teardown = " " },
		"long teardown":  func(i *CreateInput) { i.Teardown = strings.Repeat("x", 8193) },
		"long verify":    func(i *CreateInput) { i.Verify = strings.Repeat("x", 8193) },
		"long target":    func(i *CreateInput) { i.Target = strings.Repeat("x", 501) },
		"long locator":   func(i *CreateInput) { i.Locator = strings.Repeat("x", 501) },
		"long ref":       func(i *CreateInput) { i.RefKind = strings.Repeat("x", 101) },
	} {
		in := validInput()
		mutate(&in)
		if _, err := svc.Record(context.Background(), in); err == nil {
			t.Errorf("%s: accepted %+v", name, in)
		}
	}
	if _, err := (*Service)(nil).Record(context.Background(), validInput()); err == nil {
		t.Error("nil service Record succeeded")
	}
	badStore := newFakeStore()
	failSvc := NewService(&failingCreateStore{fakeStore: badStore, err: errors.New("down")}, nil, nil)
	if _, err := failSvc.Record(context.Background(), validInput()); err == nil {
		t.Error("store failure ignored")
	}
}

func TestTeardownVerificationAndCloseOut(t *testing.T) {
	store := newFakeStore()
	runner := &scriptRunner{out: map[string]string{}, errs: map[string]error{}}
	svc := NewService(store, runner.run, nil)
	ctx := context.Background()
	// 1. Artifact with verify output absent -> torn_down.
	good, err := svc.Record(ctx, validInput())
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Teardown(ctx, good.EngagementID, good.ID)
	if err != nil || res.Status != StatusTornDown || !res.Verified {
		t.Errorf("good teardown = %+v, %v", res, err)
	}
	if store.artifacts[good.ID].Status != StatusTornDown || store.artifacts[good.ID].TornDownAt == nil {
		t.Errorf("stored after teardown = %+v", store.artifacts[good.ID])
	}
	// Cross-engagement or unknown artifact is not found.
	if _, err := svc.Teardown(ctx, 999, good.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-engagement teardown err = %v", err)
	}
	if _, err := svc.Teardown(ctx, good.EngagementID, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown teardown err = %v", err)
	}
	// Running teardown again is idempotent.
	before := len(runner.seen)
	if res, err := svc.Teardown(ctx, good.EngagementID, good.ID); err != nil || res.Status != StatusTornDown || len(runner.seen) != before {
		t.Errorf("repeat teardown = %+v, %v (calls %d -> %d)", res, err, before, len(runner.seen))
	}

	// 2. Verify sees artifact still present -> outstanding.
	runner.out[validInput().Verify] = "present"
	stuck, _ := svc.Record(ctx, validInput())
	res, err = svc.Teardown(ctx, stuck.EngagementID, stuck.ID)
	if err != nil || res.Status != StatusOutstanding || res.Verified || !strings.Contains(res.Note, "still present") {
		t.Errorf("stuck teardown = %+v, %v", res, err)
	}
	if store.artifacts[stuck.ID].Status != StatusOutstanding || !strings.Contains(store.artifacts[stuck.ID].Note, "still present") {
		t.Errorf("stuck stored = %+v", store.artifacts[stuck.ID])
	}
	runner.out[validInput().Verify] = "0"

	// 3. Teardown command error -> outstanding.
	in := validInput()
	in.Label, in.Teardown = "broken teardown", "false"
	badTd, _ := svc.Record(ctx, in)
	runner.errs["false"] = errors.New("exit 1")
	runner.out["false"] = "denied"
	res, err = svc.Teardown(ctx, badTd.EngagementID, badTd.ID)
	if err != nil || res.Status != StatusOutstanding || !strings.Contains(res.Note, "teardown failed") {
		t.Errorf("bad teardown = %+v, %v", res, err)
	}
	delete(runner.errs, "false")

	// 4. Verify command error -> outstanding.
	in = validInput()
	in.Label, in.Teardown, in.Verify = "broken verify", "true", "exit 1"
	badVerify, _ := svc.Record(ctx, in)
	runner.errs["exit 1"] = errors.New("verify failed")
	res, err = svc.Teardown(ctx, badVerify.EngagementID, badVerify.ID)
	if err != nil || res.Status != StatusOutstanding || !strings.Contains(res.Note, "could not be verified") {
		t.Errorf("bad verify = %+v, %v", res, err)
	}
	delete(runner.errs, "exit 1")

	// 5. No verify command on a beacon canary: teardown success is enough.
	in = validInput()
	in.Kind, in.Label, in.Teardown, in.Verify = KindBeacon, "canary", "true", ""
	canary, _ := svc.Record(ctx, in)
	res, err = svc.Teardown(ctx, canary.EngagementID, canary.ID)
	if err != nil || res.Status != StatusTornDown || !strings.Contains(res.Note, "no verify") {
		t.Errorf("canary teardown = %+v, %v", res, err)
	}

	// 6. No runner configured -> outstanding, never claimed torn down.
	noRun := NewService(store, nil, nil)
	nr, _ := noRun.Record(ctx, validInput())
	res, err = noRun.Teardown(ctx, nr.EngagementID, nr.ID)
	if err != nil || res.Status != StatusOutstanding || !strings.Contains(res.Note, "no teardown runner") {
		t.Errorf("no runner teardown = %+v, %v", res, err)
	}
	// Mark store errors surface.
	store.markErr = errors.New("mark down")
	if _, err := noRun.Teardown(ctx, nr.EngagementID, nr.ID); err == nil {
		t.Error("mark error ignored")
	}
	store.markErr = nil

	// CloseOut reports every artifact: already torn down, newly torn down, outstanding.
	runner.errs["false"] = errors.New("exit 1")
	report, err := svc.CloseOut(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 6 || report.TornDown != 5 || report.Outstanding != 1 || len(report.Artifacts) != 6 {
		t.Errorf("report = %+v", report)
	}
	if store.report == nil || store.report.Outstanding != 1 {
		t.Errorf("recorded report = %+v", store.report)
	}
	for _, res := range report.Artifacts {
		if res.Status != StatusTornDown && res.Status != StatusOutstanding {
			t.Errorf("result status %q is neither torn_down nor outstanding", res.Status)
		}
	}
	// Empty engagement records no report event.
	emptyStore := newFakeStore()
	emptySvc := NewService(emptyStore, runner.run, nil)
	rep, err := emptySvc.CloseOut(ctx, 99)
	if err != nil || rep.Total != 0 || rep.Artifacts == nil || emptyStore.report != nil {
		t.Errorf("empty closeout = %+v, %v report=%+v", rep, err, emptyStore.report)
	}
}

func TestRefMarkersAndErrorPaths(t *testing.T) {
	store := newFakeStore()
	svc := NewService(store, nil, nil)
	ctx := context.Background()
	in := validInput()
	in.Kind, in.Verify, in.RefKind, in.RefID = KindPersistence, "test ! -e gone", RefKindPersistenceTest, 55
	art, err := svc.Record(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkOutstandingByRef(ctx, RefKindPersistenceTest, 55, "manual cleanup"); err != nil {
		t.Fatal(err)
	}
	if store.artifacts[art.ID].Note != "manual cleanup" {
		t.Errorf("note = %q", store.artifacts[art.ID].Note)
	}
	if err := svc.MarkTornDownByRef(ctx, RefKindPersistenceTest, 55, ""); err != nil {
		t.Fatal(err)
	}
	if store.artifacts[art.ID].Status != StatusTornDown || store.artifacts[art.ID].Note != "verified removed" {
		t.Errorf("after torn down ref = %+v", store.artifacts[art.ID])
	}
	// Repeat marks are idempotent for torn-down entries.
	if err := svc.MarkTornDownByRef(ctx, RefKindPersistenceTest, 55, "again"); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkOutstandingByRef(ctx, RefKindPersistenceTest, 55, "downgrade?"); err != nil {
		t.Fatal(err)
	}
	if store.artifacts[art.ID].Status != StatusTornDown {
		t.Error("torn-down artifact was downgraded")
	}
	// Unknown ref and nil store/service errors.
	if err := svc.MarkTornDownByRef(ctx, RefKindPersistenceTest, 999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown ref torn down err = %v", err)
	}
	if err := svc.MarkOutstandingByRef(ctx, RefKindPersistenceTest, 999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown ref outstanding err = %v", err)
	}
	var nilSvc *Service
	if _, err := nilSvc.ListForEngagement(ctx, 1); err == nil {
		t.Error("nil List succeeded")
	}
	if err := nilSvc.MarkTornDownByRef(ctx, "x", 1, ""); err == nil {
		t.Error("nil MarkTornDownByRef succeeded")
	}
	if err := nilSvc.MarkOutstandingByRef(ctx, "x", 1, ""); err == nil {
		t.Error("nil MarkOutstandingByRef succeeded")
	}
	if _, err := nilSvc.CloseOut(ctx, 1); err == nil {
		t.Error("nil CloseOut succeeded")
	}
	if _, err := nilSvc.Teardown(ctx, 1, 1); err == nil {
		t.Error("nil Teardown succeeded")
	}

	// Store errors: Get/List/Report/record.
	store.getErr = errors.New("get down")
	if _, err := svc.Teardown(ctx, 7, 1); err == nil {
		t.Error("Get error ignored")
	}
	store.getErr = nil
	store.listErr = errors.New("list down")
	if _, err := svc.CloseOut(ctx, 7); err == nil {
		t.Error("List error ignored")
	}
	store.listErr = nil
	store.reportErr = errors.New("report down")
	if rep, err := svc.CloseOut(ctx, 7); err == nil || rep.Total != 1 {
		t.Errorf("report error = %+v, %v", rep, err)
	}
	store.reportErr = nil
	// CloseOut tolerates a per-artifact mark failure and still reports outstanding.
	if _, err := svc.Record(ctx, validInput()); err != nil {
		t.Fatal(err)
	}
	store.markErr = errors.New("mark down")
	if rep, err := svc.CloseOut(ctx, 7); err != nil || rep.Outstanding != 1 || len(rep.Artifacts) != 2 || !strings.Contains(rep.Artifacts[1].Note, "ledger update failed") {
		t.Errorf("per-artifact failure = %+v, %v", rep, err)
	}
	store.markErr = nil

	// Store create error surfaces.
	if _, err := NewService(&fakeStore{getErr: errors.New("x")}, nil, nil).ListForEngagement(ctx, 1); err != nil {
		t.Error(err)
	}
	if err := (*Service)(nil).MarkTornDownByRef(ctx, "x", 1, ""); err == nil {
		t.Error("expected error")
	}
}

func TestValidKindAndVerifyAbsent(t *testing.T) {
	for _, k := range Kinds {
		if !ValidKind(k) {
			t.Errorf("ValidKind(%q) = false", k)
		}
	}
	if ValidKind("spaceship") {
		t.Error("unknown kind accepted")
	}
	if !verifyAbsent("") || !verifyAbsent(" 0 \n") || verifyAbsent("present") {
		t.Error("verifyAbsent semantics wrong")
	}
	if got := oneLine("a\nb\r\n" + strings.Repeat("x", 600)); strings.Contains(got, "\n") || len(got) > 510 || !strings.HasSuffix(got, "…") {
		t.Errorf("oneLine = %q", got)
	}
}
