package secretvault

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeStore struct {
	sealed     map[int64]Sealed
	seq        int64
	listErr    error
	createErr  error
	getErr     error
	destroyErr error
	markErr    error
	reportErr  error
	report     *DestroyReport
	used       []Sealed
	destroyed  []Sealed
}

func newFakeStore() *fakeStore { return &fakeStore{sealed: map[int64]Sealed{}} }

func (s *fakeStore) Create(_ context.Context, in Sealed) (Secret, error) {
	if s.createErr != nil {
		return Secret{}, s.createErr
	}
	s.seq++
	in.ID = s.seq
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now()
	}
	s.sealed[in.ID] = in
	return in.Secret, nil
}
func (s *fakeStore) Get(_ context.Context, id int64) (Sealed, error) {
	if s.getErr != nil {
		return Sealed{}, s.getErr
	}
	sec, ok := s.sealed[id]
	if !ok {
		return Sealed{}, ErrNotFound
	}
	return sec, nil
}
func (s *fakeStore) ListByEngagement(_ context.Context, engagementID int64) ([]Secret, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	var out []Secret
	for _, sec := range s.sealed {
		if sec.EngagementID == engagementID {
			out = append(out, sec.Secret)
		}
	}
	return out, nil
}
func (s *fakeStore) Destroy(_ context.Context, id int64, at time.Time, note string) (Secret, error) {
	if s.destroyErr != nil {
		return Secret{}, s.destroyErr
	}
	sec, ok := s.sealed[id]
	if !ok {
		return Secret{}, ErrNotFound
	}
	sec.Status, sec.Note, sec.DestroyedAt = StatusDestroyed, note, &at
	sec.Nonce, sec.Ciphertext = nil, nil
	s.sealed[id] = sec
	s.destroyed = append(s.destroyed, sec)
	return sec.Secret, nil
}
func (s *fakeStore) MarkUsed(_ context.Context, id int64, _ *int64, tool string, at time.Time) (Secret, error) {
	if s.markErr != nil {
		return Secret{}, s.markErr
	}
	sec, ok := s.sealed[id]
	if !ok || sec.Status != StatusActive {
		return Secret{}, ErrNotFound
	}
	sec.UseCount++
	sec.LastUsedAt = &at
	s.sealed[id] = sec
	s.used = append(s.used, sec)
	return sec.Secret, nil
}
func (s *fakeStore) RecordDestroyReport(_ context.Context, _ int64, report DestroyReport) error {
	if s.reportErr != nil {
		return s.reportErr
	}
	cp := report
	s.report = &cp
	return nil
}

func testService(t *testing.T) (*Service, *fakeStore) {
	t.Helper()
	store := newFakeStore()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	svc, err := New(store, key, "key-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	return svc, store
}

func TestCaptureEncryptsAndNeverStoresPlaintext(t *testing.T) {
	svc, store := testService(t)
	const secret = "hunter2-super-secret"
	sec, err := svc.Capture(context.Background(), CaptureInput{
		EngagementID: 7, Kind: KindPassword, Label: "admin login", Value: secret, Source: "shell history",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sec.ID == 0 || sec.Status != StatusActive || sec.Kind != KindPassword || sec.Label != "admin login" || sec.Source != "shell history" {
		t.Errorf("metadata = %+v", sec)
	}
	sealed := store.sealed[sec.ID]
	if len(sealed.Ciphertext) == 0 || len(sealed.Nonce) == 0 || string(sealed.Ciphertext) == secret || strings.Contains(string(sealed.Ciphertext), secret) {
		t.Errorf("stored ciphertext = %+v", sealed)
	}
	if strings.Contains(string(sealed.Nonce), secret) {
		t.Error("nonce carries plaintext")
	}
	got, err := svc.Describe(context.Background(), 7, sec.ID)
	if err != nil || got.ID != sec.ID || got.Kind != KindPassword {
		t.Errorf("Describe = %+v, %v", got, err)
	}
	if _, err := svc.Describe(context.Background(), 8, sec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreign Describe = %v", err)
	}
	plain, err := svc.Reveal(context.Background(), 7, sec.ID)
	if err != nil || plain != secret {
		t.Errorf("Reveal = %q, %v", plain, err)
	}
	if _, err := svc.Reveal(context.Background(), 8, sec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreign Reveal = %v", err)
	}
	if err := svc.MarkUsed(context.Background(), 7, sec.ID, nil, "use_captured_secret"); err != nil {
		t.Fatal(err)
	}
	if got := store.sealed[sec.ID]; got.UseCount != 1 || got.LastUsedAt == nil {
		t.Errorf("used metadata = %+v", got)
	}
	if err := svc.MarkUsed(context.Background(), 8, sec.ID, nil, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreign MarkUsed = %v", err)
	}
}

func TestCaptureValidationAndKeyBinding(t *testing.T) {
	svc, store := testService(t)
	if _, err := New(nil, make([]byte, 32), "", nil); err == nil {
		t.Error("nil store accepted")
	}
	if _, err := New(store, []byte("short"), "", nil); err == nil {
		t.Error("short key accepted")
	}
	valid := CaptureInput{EngagementID: 7, Kind: KindToken, Label: "api", Value: "secret"}
	for name, mutate := range map[string]func(*CaptureInput){
		"no engagement": func(i *CaptureInput) { i.EngagementID = 0 },
		"bad kind":      func(i *CaptureInput) { i.Kind = "spaceship" },
		"empty value":   func(i *CaptureInput) { i.Value = "" },
		"long value":    func(i *CaptureInput) { i.Value = strings.Repeat("x", maxValueBytes+1) },
		"empty label":   func(i *CaptureInput) { i.Label = " " },
		"long label":    func(i *CaptureInput) { i.Label = strings.Repeat("x", maxLabel+1) },
		"long source":   func(i *CaptureInput) { i.Source = strings.Repeat("x", maxSource+1) },
	} {
		in := valid
		mutate(&in)
		if _, err := svc.Capture(context.Background(), in); err == nil {
			t.Errorf("%s: accepted %+v", name, in)
		}
	}
	if _, err := (*Service)(nil).Capture(context.Background(), valid); err == nil {
		t.Error("nil service Capture succeeded")
	}
	// A key mismatch refuses to reveal rather than decrypting with the wrong key.
	sec, err := svc.Capture(context.Background(), valid)
	if err != nil {
		t.Fatal(err)
	}
	sealed := store.sealed[sec.ID]
	sealed.KeyID = "other-key"
	store.sealed[sec.ID] = sealed
	if _, err := svc.Reveal(context.Background(), 7, sec.ID); err == nil || !strings.Contains(err.Error(), "sealed with key") {
		t.Errorf("key mismatch = %v", err)
	}
	// Corrupt ciphertext cannot decrypt.
	sealed.KeyID = "key-1"
	sealed.Ciphertext[0] ^= 0xff
	store.sealed[sec.ID] = sealed
	if _, err := svc.Reveal(context.Background(), 7, sec.ID); err == nil {
		t.Error("corrupt ciphertext decrypted")
	}
	// Store create error surfaces.
	store.createErr = errors.New("db down")
	if _, err := svc.Capture(context.Background(), valid); err == nil {
		t.Error("create error ignored")
	}
}

func TestDestroyAllReportsAndZeroises(t *testing.T) {
	svc, store := testService(t)
	ctx := context.Background()
	a, _ := svc.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindToken, Label: "a", Value: "one"})
	if _, err := svc.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindAPIKey, Label: "b", Value: "two"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DestroyAll(ctx, 7); err != nil {
		t.Fatal(err)
	}
	report := store.report
	if report == nil || report.Total != 2 || report.Destroyed != 2 || report.Outstanding != 0 {
		t.Fatalf("report = %+v", report)
	}
	for _, sec := range store.sealed {
		if sec.Status != StatusDestroyed || len(sec.Ciphertext) != 0 || len(sec.Nonce) != 0 {
			t.Errorf("not zeroised: %+v", sec)
		}
	}
	if _, err := svc.Reveal(ctx, 7, a.ID); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Errorf("destroyed Reveal = %v", err)
	}
	// Repeat close-out is idempotent and still reports destroyed entries.
	before := len(store.destroyed)
	if rep, err := svc.DestroyAll(ctx, 7); err != nil || rep.Destroyed != 2 || len(store.destroyed) != before {
		t.Errorf("repeat DestroyAll = %+v, %v destroyed=%d", rep, err, len(store.destroyed))
	}
	// Empty engagement records no report.
	empty := newFakeStore()
	eSvc, _ := New(empty, make([]byte, 32), "k", nil)
	if rep, err := eSvc.DestroyAll(ctx, 99); err != nil || rep.Total != 0 || empty.report != nil {
		t.Errorf("empty DestroyAll = %+v, %v", rep, err)
	}
	// A destroy failure is explicitly outstanding, not fatal.
	fail := newFakeStore()
	fSvc, _ := New(fail, make([]byte, 32), "k", nil)
	_, _ = fSvc.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindToken, Label: "x", Value: "secret"})
	fail.destroyErr = errors.New("db down")
	if rep, err := fSvc.DestroyAll(ctx, 7); err != nil || rep.Outstanding != 1 || rep.Destroyed != 0 || !strings.Contains(rep.Secrets[0].Note, "destruction failed") {
		t.Errorf("failed DestroyAll = %+v, %v", rep, err)
	}
	// Store/list/report errors surface; nil service/list/mark/describe/destroy/reveal all error.
	fail.destroyErr = nil
	fail.listErr = errors.New("list down")
	if _, err := fSvc.DestroyAll(ctx, 7); err == nil {
		t.Error("list error ignored")
	}
	fail.listErr = nil
	fail.reportErr = errors.New("report down")
	if _, err := fSvc.DestroyAll(ctx, 7); err == nil {
		t.Error("report error ignored")
	}
	// MarkUsed store error.
	svc2, store2 := testService(t)
	sec, _ := svc2.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindToken, Label: "x", Value: "secret"})
	store2.markErr = errors.New("mark down")
	if err := svc2.MarkUsed(ctx, 7, sec.ID, nil, "x"); err == nil {
		t.Error("MarkUsed error ignored")
	}
	var nilSvc *Service
	if _, err := nilSvc.ListForEngagement(ctx, 1); err == nil {
		t.Error("nil List succeeded")
	}
	if _, err := nilSvc.Describe(ctx, 1, 1); err == nil {
		t.Error("nil Describe succeeded")
	}
	if _, err := nilSvc.Reveal(ctx, 1, 1); err == nil {
		t.Error("nil Reveal succeeded")
	}
	if err := nilSvc.MarkUsed(ctx, 1, 1, nil, "x"); err == nil {
		t.Error("nil MarkUsed succeeded")
	}
	if _, err := nilSvc.DestroyAll(ctx, 1); err == nil {
		t.Error("nil DestroyAll succeeded")
	}
	if _, err := New(&fakeStore{sealed: map[int64]Sealed{}, getErr: errors.New("x")}, make([]byte, 32), "k", nil); err != nil {
		t.Error(err)
	}
}

func TestKindValidation(t *testing.T) {
	for _, k := range Kinds {
		if !ValidKind(k) {
			t.Errorf("ValidKind(%q) = false", k)
		}
	}
	if ValidKind("spaceship") || ValidKind("") {
		t.Error("unknown kind accepted")
	}
}

func TestStoreErrorAndEdgeBranches(t *testing.T) {
	store := newFakeStore()
	svc, _ := New(store, make([]byte, 32), "k", nil)
	ctx := context.Background()
	// Direct service with a short key exercises the cipher error branches.
	bad := &Service{store: store, key: []byte("short"), keyID: "k", now: time.Now, log: nil}
	if _, err := bad.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindToken, Label: "x", Value: "v"}); err == nil {
		t.Error("short key Capture succeeded")
	}
	if _, err := bad.Reveal(ctx, 7, 1); err == nil {
		t.Error("short key Reveal succeeded")
	}
	// A service with a nil store errors on every entry point.
	empty := &Service{}
	if _, err := empty.ListForEngagement(ctx, 7); err == nil {
		t.Error("nil store List succeeded")
	}
	if _, err := empty.Describe(ctx, 7, 1); err == nil {
		t.Error("nil store Describe succeeded")
	}
	if _, err := empty.Reveal(ctx, 7, 1); err == nil {
		t.Error("nil store Reveal succeeded")
	}
	if err := empty.MarkUsed(ctx, 7, 1, nil, "x"); err == nil {
		t.Error("nil store MarkUsed succeeded")
	}
	if _, err := empty.DestroyAll(ctx, 7); err == nil {
		t.Error("nil store DestroyAll succeeded")
	}
	// Store errors on describe/reveal/mark/list.
	sec, err := svc.Capture(ctx, CaptureInput{EngagementID: 7, Kind: KindToken, Label: "x", Value: "v"})
	if err != nil {
		t.Fatal(err)
	}
	store.getErr = errors.New("get down")
	if _, err := svc.Describe(ctx, 7, sec.ID); err == nil {
		t.Error("Describe get error ignored")
	}
	if _, err := svc.Reveal(ctx, 7, sec.ID); err == nil {
		t.Error("Reveal get error ignored")
	}
	if err := svc.MarkUsed(ctx, 7, sec.ID, nil, "x"); err == nil {
		t.Error("MarkUsed get error ignored")
	}
	store.getErr = nil
	store.listErr = errors.New("list down")
	if _, err := svc.ListForEngagement(ctx, 7); err == nil {
		t.Error("List error ignored")
	}
	store.listErr = nil
	// Destroying an already-destroyed secret is idempotent.
	if _, err := store.Destroy(ctx, sec.ID, time.Now(), "x"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Destroy(ctx, sec.ID, time.Now(), "again"); err != nil || got.Status != StatusDestroyed {
		t.Errorf("repeat Destroy = %+v, %v", got, err)
	}
	if _, err := store.Destroy(ctx, 999, time.Now(), "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing Destroy = %v", err)
	}
	if _, err := store.MarkUsed(ctx, 999, nil, "x", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing MarkUsed = %v", err)
	}
	// cleanNote truncates and one-lines; very long notes stay bounded.
	long := strings.Repeat("x\n", 400)
	got := cleanNote(long)
	if len(got) > maxNote+len("…") || strings.Contains(got, "\n") {
		t.Errorf("cleanNote = %q len=%d", got, len(got))
	}
}
