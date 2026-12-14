package beacontest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// fakeLedger is the created-artifact ledger recorder the engine tests use.
type fakeLedger struct {
	mu        sync.Mutex
	seq       int64
	entries   map[int64]artifactledger.Artifact
	byRef     map[string]int64
	recordErr error
}

func newFakeLedger() *fakeLedger {
	return &fakeLedger{entries: map[int64]artifactledger.Artifact{}, byRef: map[string]int64{}}
}

func (l *fakeLedger) Record(_ context.Context, in artifactledger.CreateInput) (artifactledger.Artifact, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recordErr != nil {
		return artifactledger.Artifact{}, l.recordErr
	}
	l.seq++
	a := artifactledger.Artifact{
		ID: l.seq, EngagementID: in.EngagementID, Kind: in.Kind, Label: in.Label, Box: in.Box,
		Target: in.Target, Locator: in.Locator, Teardown: in.Teardown, Verify: in.Verify,
		RefKind: in.RefKind, Status: artifactledger.StatusOutstanding,
	}
	if in.RefID > 0 {
		id := in.RefID
		a.RefID = &id
		l.byRef[in.RefKind+"|"+fmt.Sprint(in.RefID)] = a.ID
	}
	l.entries[a.ID] = a
	return a, nil
}

func (l *fakeLedger) markByRef(refKind string, refID int64, status, note string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := refKind + "|" + fmt.Sprint(refID)
	id, ok := l.byRef[key]
	if !ok {
		return artifactledger.ErrNotFound
	}
	a := l.entries[id]
	a.Status = status
	a.Note = note
	l.entries[id] = a
	return nil
}

func (l *fakeLedger) MarkTornDownByRef(_ context.Context, refKind string, refID int64, note string) error {
	return l.markByRef(refKind, refID, artifactledger.StatusTornDown, note)
}

func (l *fakeLedger) MarkOutstandingByRef(_ context.Context, refKind string, refID int64, note string) error {
	return l.markByRef(refKind, refID, artifactledger.StatusOutstanding, note)
}

// captureBus records the activity events the engine publishes.
type captureBus struct {
	mu   sync.Mutex
	seen []events.ActivityEvent
}

func (b *captureBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = append(b.seen, ev)
}

func (b *captureBus) types() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, ev := range b.seen {
		out = append(out, ev.Type)
	}
	return out
}

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	r.events = append(r.events, s)
	r.mu.Unlock()
}

type fakeStore struct {
	rec  *recorder
	mu   sync.Mutex
	seq  int64
	rows map[int64]*pgdb.PersistenceTest
}

func newFakeStore(rec *recorder) *fakeStore {
	return &fakeStore{rec: rec, rows: map[int64]*pgdb.PersistenceTest{}}
}

func (f *fakeStore) Create(_ context.Context, in pgdb.PersistenceTest) (pgdb.PersistenceTest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec.add("create")
	f.seq++
	in.ID = f.seq
	in.CreatedAt = time.Now()
	cp := in
	f.rows[in.ID] = &cp
	return cp, nil
}
func (f *fakeStore) Get(_ context.Context, id int64) (pgdb.PersistenceTest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id]
	if !ok {
		return pgdb.PersistenceTest{}, errors.New("not found")
	}
	return *r, nil
}
func (f *fakeStore) ListByEngagement(_ context.Context, eng int64) ([]pgdb.PersistenceTest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []pgdb.PersistenceTest
	for _, r := range f.rows {
		if r.EngagementID == eng {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (f *fakeStore) ListLive(_ context.Context) ([]pgdb.PersistenceTest, error) {
	return f.listLive(), nil
}
func (f *fakeStore) ListExpired(_ context.Context, now time.Time) ([]pgdb.PersistenceTest, error) {
	var out []pgdb.PersistenceTest
	for _, r := range f.listLive() {
		if !r.ExpiresAt.After(now) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeStore) listLive() []pgdb.PersistenceTest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []pgdb.PersistenceTest
	for _, r := range f.rows {
		switch r.Status {
		case "pending", "deployed", "proven":
			out = append(out, *r)
		}
	}
	return out
}
func (f *fakeStore) set(id int64, status string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rows[id]
	if !ok {
		return errors.New("not found")
	}
	r.Status = status
	f.rec.add(status)
	return nil
}
func (f *fakeStore) MarkDeployed(_ context.Context, id int64, _ time.Time) error {
	return f.set(id, "deployed")
}
func (f *fakeStore) MarkProven(_ context.Context, id int64, _ time.Time) error {
	return f.set(id, "proven")
}
func (f *fakeStore) MarkTornDown(_ context.Context, id int64, status string, _ time.Time) error {
	return f.set(id, status)
}
func (f *fakeStore) MarkFailed(_ context.Context, id int64, _ string) error {
	return f.set(id, "failed")
}

// fakeRunner records commands and answers via a classifier.
type fakeRunner struct {
	rec         *recorder
	mu          sync.Mutex
	calls       []string
	deployErr   error
	teardownErr error
	verifyOut   string // returned for verify commands (grep -c / query / test -f)
}

func (r *fakeRunner) run(_ context.Context, _ string, cmd string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, cmd)
	switch {
	case isVerify(cmd):
		r.rec.add("verify")
		return r.verifyOut, nil
	case isTeardown(cmd):
		r.rec.add("teardown")
		return "", r.teardownErr
	default: // deploy
		r.rec.add("run")
		return "ok", r.deployErr
	}
}

func isVerify(cmd string) bool {
	return strings.Contains(cmd, "grep -c") || strings.Contains(cmd, "/query") ||
		strings.Contains(cmd, "reg query") || strings.HasPrefix(strings.TrimSpace(cmd), "test -f")
}
func isTeardown(cmd string) bool {
	return strings.Contains(cmd, "grep -v") || strings.Contains(cmd, "reg delete") ||
		strings.Contains(cmd, "/delete") || strings.Contains(cmd, "sed -i") ||
		strings.Contains(cmd, "disable --now") || strings.Contains(cmd, "launchctl unload") ||
		strings.TrimSpace(cmd) == "true"
}

func newEngine(t *testing.T) (*Engine, *fakeStore, *fakeRunner, *recorder) {
	t.Helper()
	rec := &recorder{}
	store := newFakeStore(rec)
	runner := &fakeRunner{rec: rec, verifyOut: "0"} // "0" = artifact gone
	e := New(store, runner.run, nil)
	e.SetLedger(newFakeLedger())
	return e, store, runner, rec
}

func deployReq() DeployRequest {
	return DeployRequest{EngagementID: 1, Box: "dmz-01", TechniqueID: "linux-cron-beacon", Listener: "http://l.test/cb"}
}

func TestDeployStoresTeardownBeforeDeploy(t *testing.T) {
	e, store, _, rec := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if row.Status != "deployed" {
		t.Fatalf("status = %q, want deployed", row.Status)
	}
	// The ledger row must carry the teardown command and a deadline.
	got, _ := store.Get(context.Background(), row.ID)
	if got.TeardownCmd == "" || !strings.Contains(got.TeardownCmd, got.Marker) {
		t.Errorf("stored teardown must reference the marker, got %q", got.TeardownCmd)
	}
	if got.ExpiresAt.IsZero() {
		t.Error("expires_at must be set (hard deadline)")
	}
	// The row records what the deploy runs, under which interpreter, and the
	// files the technique writes, so detection rules can be graded against it.
	tech, _ := Lookup(deployReq().TechniqueID)
	want := tech.Render(got.Marker, deployReq().Listener)
	if got.DeployCmd != want.Deploy || got.Interpreter != Interpreter(tech.OS) || len(got.Files) != len(want.Files) {
		t.Errorf("recorded deploy %q under %q with files %v; want %q under %q with %v",
			got.DeployCmd, got.Interpreter, got.Files, want.Deploy, Interpreter(tech.OS), want.Files)
	}
	// Ordering: create happens before the deploy run.
	if len(rec.events) < 2 || rec.events[0] != "create" || rec.events[1] != "run" {
		t.Errorf("teardown must be recorded before deploy; events = %v", rec.events)
	}
}

func TestFailedDeployAutoCleans(t *testing.T) {
	e, store, runner, rec := newEngine(t)
	runner.deployErr = errors.New("boom")
	_, err := e.Deploy(context.Background(), deployReq())
	if err == nil {
		t.Fatal("expected deploy error")
	}
	// Teardown must have run, and the row marked failed.
	if !contains(rec.events, "teardown") {
		t.Errorf("failed deploy must auto-run teardown; events = %v", rec.events)
	}
	rows, _ := store.ListByEngagement(context.Background(), 1)
	if len(rows) != 1 || rows[0].Status != "failed" {
		t.Errorf("row should be marked failed, got %+v", rows)
	}
}

func TestTeardownVerifiesRemoval(t *testing.T) {
	e, _, runner, _ := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	// verify still reports the artifact present -> teardown must be reported incomplete.
	runner.verifyOut = "1"
	if _, err := e.Teardown(context.Background(), row.ID, "torn_down"); err == nil {
		t.Fatal("teardown should report incomplete when verify shows the artifact present")
	}
	// Now verify reports gone -> teardown succeeds.
	runner.verifyOut = "0"
	got, err := e.Teardown(context.Background(), row.ID, "torn_down")
	if err != nil || got.Status != "torn_down" {
		t.Fatalf("teardown after removal = (%q, %v), want torn_down/nil", got.Status, err)
	}
}

func TestReapOnceTearsDownExpired(t *testing.T) {
	e, store, _, _ := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	// Force the deadline into the past.
	store.mu.Lock()
	store.rows[row.ID].ExpiresAt = time.Now().Add(-time.Minute)
	store.mu.Unlock()

	if n := e.ReapOnce(context.Background()); n != 1 {
		t.Fatalf("reaped %d, want 1", n)
	}
	got, _ := store.Get(context.Background(), row.ID)
	if got.Status != "reaped" {
		t.Errorf("status = %q, want reaped", got.Status)
	}
}

func TestTTLIsCapped(t *testing.T) {
	e, _, _, _ := newEngine(t)
	req := deployReq()
	req.TTL = 1000 * time.Hour // way over MaxTTL
	start := time.Now()
	row, err := e.Deploy(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if row.ExpiresAt.After(start.Add(MaxTTL + time.Minute)) {
		t.Errorf("TTL not capped: expires_at = %v, start+MaxTTL = %v", row.ExpiresAt, start.Add(MaxTTL))
	}
}

type fakeCanary struct{ seen string }

func (f fakeCanary) CalledBack(marker string) bool { return marker != "" && marker == f.seen }

// With a canary watching, a listener-needing test cannot be proven until a
// callback for its marker is observed; once it is, the proof goes through.
func TestProveRequiresObservedCallback(t *testing.T) {
	e, store, _, _ := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq()) // linux-cron-beacon, needs a listener
	if err != nil {
		t.Fatal(err)
	}

	e.SetCanary(fakeCanary{}) // nothing observed
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err == nil ||
		!strings.Contains(err.Error(), "no observed callback") {
		t.Fatalf("without a callback, prove should be refused, got %v", err)
	}
	if got, _ := store.Get(context.Background(), row.ID); got.Status == "torn_down" {
		t.Error("a refused proof must not tear the test down")
	}

	e.SetCanary(fakeCanary{seen: row.Marker}) // the marker called back
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err != nil {
		t.Fatalf("with an observed callback, prove should succeed: %v", err)
	}
	if got, _ := store.Get(context.Background(), row.ID); got.Status != "torn_down" {
		t.Errorf("status = %q, want torn_down after proof", got.Status)
	}
}

func TestProveAndTeardown(t *testing.T) {
	e, store, _, rec := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err != nil {
		t.Fatal(err)
	}
	got, _ := store.Get(context.Background(), row.ID)
	if got.Status != "torn_down" {
		t.Errorf("status = %q, want torn_down", got.Status)
	}
	if !contains(rec.events, "proven") {
		t.Errorf("proof should be recorded; events = %v", rec.events)
	}
}

func TestDeployValidation(t *testing.T) {
	e, _, _, _ := newEngine(t)
	cases := []DeployRequest{
		{EngagementID: 0, Box: "b", TechniqueID: "linux-cron-beacon", Listener: "x"}, // no engagement
		{EngagementID: 1, Box: "", TechniqueID: "linux-cron-beacon", Listener: "x"},  // no box
		{EngagementID: 1, Box: "b", TechniqueID: "linux-cron-beacon"},                // no listener
		{EngagementID: 1, Box: "b", TechniqueID: "nope", Listener: "x"},              // unknown technique
	}
	for i, c := range cases {
		if _, err := e.Deploy(context.Background(), c); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, c)
		}
	}
}

func TestProveAndTeardownRejectsForeignEngagement(t *testing.T) {
	e, store, runner, _ := newEngine(t)
	row, err := e.Deploy(context.Background(), deployReq()) // engagement 1
	if err != nil {
		t.Fatal(err)
	}
	before := len(runner.calls)
	// A session bound to a different engagement must not touch this test.
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, 999); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("err = %v, want ErrNotOwned", err)
	}
	if len(runner.calls) != before {
		t.Error("no teardown command may run for a foreign engagement")
	}
	got, _ := store.Get(context.Background(), row.ID)
	if got.Status == "torn_down" || got.Status == "proven" {
		t.Errorf("foreign teardown changed status to %q", got.Status)
	}
}

func TestEnginePublishesLifecycleEvents(t *testing.T) {
	// deploy -> prove+teardown: expect deployed then torn_down.
	e, _, _, _ := newEngine(t)
	bus := &captureBus{}
	e.SetBus(bus)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err != nil {
		t.Fatal(err)
	}
	if got := bus.types(); !contains(got, events.TypeBeaconTestDeployed) || !contains(got, events.TypeBeaconTestTornDown) {
		t.Errorf("events = %v, want deployed + torn_down", got)
	}

	// reaper: a test past its deadline is reaped -> beacon_test_reaped. The
	// clock is driven explicitly so the result does not depend on wall-clock
	// resolution (a 15ms Windows tick made a tiny real TTL flaky).
	e2, _, _, _ := newEngine(t)
	bus2 := &captureBus{}
	e2.SetBus(bus2)
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e2.now = func() time.Time { return clock }
	expiring := deployReq()
	expiring.TTL = time.Minute
	if _, err := e2.Deploy(context.Background(), expiring); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Minute) // advance past the deadline
	e2.ReapOnce(context.Background())
	if got := bus2.types(); !contains(got, events.TypeBeaconTestReaped) {
		t.Errorf("events = %v, want reaped", got)
	}

	// failed teardown: the artifact is still present after teardown.
	e3, _, runner := newErrEngine()
	bus3 := &captureBus{}
	e3.SetBus(bus3)
	r3, err := e3.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	runner.verifyOut = "1" // still present -> teardown incomplete
	if _, err := e3.Teardown(context.Background(), r3.ID, "torn_down"); err == nil {
		t.Fatal("expected incomplete teardown error")
	}
	if got := bus3.types(); !contains(got, events.TypeBeaconTestFailed) {
		t.Errorf("events = %v, want failed", got)
	}
}

func contains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

// errStore overrides selected store calls with errors.
type errStore struct {
	*fakeStore
	createErr, getErr, deployedErr, provenErr, tornDownErr, expiredErr error
}

func (s *errStore) Create(ctx context.Context, in pgdb.PersistenceTest) (pgdb.PersistenceTest, error) {
	if s.createErr != nil {
		return pgdb.PersistenceTest{}, s.createErr
	}
	return s.fakeStore.Create(ctx, in)
}
func (s *errStore) Get(ctx context.Context, id int64) (pgdb.PersistenceTest, error) {
	if s.getErr != nil {
		return pgdb.PersistenceTest{}, s.getErr
	}
	return s.fakeStore.Get(ctx, id)
}
func (s *errStore) MarkDeployed(ctx context.Context, id int64, at time.Time) error {
	if s.deployedErr != nil {
		return s.deployedErr
	}
	return s.fakeStore.MarkDeployed(ctx, id, at)
}
func (s *errStore) MarkProven(ctx context.Context, id int64, at time.Time) error {
	if s.provenErr != nil {
		return s.provenErr
	}
	return s.fakeStore.MarkProven(ctx, id, at)
}
func (s *errStore) MarkTornDown(ctx context.Context, id int64, st string, at time.Time) error {
	if s.tornDownErr != nil {
		return s.tornDownErr
	}
	return s.fakeStore.MarkTornDown(ctx, id, st, at)
}
func (s *errStore) ListExpired(ctx context.Context, now time.Time) ([]pgdb.PersistenceTest, error) {
	if s.expiredErr != nil {
		return nil, s.expiredErr
	}
	return s.fakeStore.ListExpired(ctx, now)
}

func newErrEngine() (*Engine, *errStore, *fakeRunner) {
	rec := &recorder{}
	store := &errStore{fakeStore: newFakeStore(rec)}
	runner := &fakeRunner{rec: rec, verifyOut: "0"}
	e := New(store, runner.run, nil)
	e.SetLedger(newFakeLedger())
	return e, store, runner
}

func TestDeployCreateErrorRunsNothing(t *testing.T) {
	e, store, runner := newErrEngine()
	store.createErr = errors.New("db down")
	if _, err := e.Deploy(context.Background(), deployReq()); err == nil || err.Error() != "db down" {
		t.Fatalf("err = %v, want db down", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("nothing may run when the ledger write fails; calls = %v", runner.calls)
	}
}

func TestDeployDefaultsTTLAndToleratesMarkDeployedFailure(t *testing.T) {
	e, store, _ := newErrEngine()
	store.deployedErr = errors.New("write failed")
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	e.now = func() time.Time { return fixed }
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if !row.ExpiresAt.Equal(fixed.Add(DefaultTTL)) {
		t.Errorf("expires_at = %v, want now+DefaultTTL", row.ExpiresAt)
	}
	if row.Status != "deployed" {
		t.Errorf("status = %q", row.Status)
	}
}

func TestFailedDeployErrorMentionsCleanup(t *testing.T) {
	e, _, runner := newErrEngine()
	runner.deployErr = errors.New("ssh refused")
	_, err := e.Deploy(context.Background(), deployReq())
	if err == nil || !strings.Contains(err.Error(), "auto-cleaned") || !errors.Is(err, runner.deployErr) {
		t.Errorf("err = %v", err)
	}
}

func TestTeardownStoreErrors(t *testing.T) {
	e, store, _ := newErrEngine()
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}

	store.tornDownErr = errors.New("mark failed")
	if _, err := e.Teardown(context.Background(), row.ID, "torn_down"); err == nil || err.Error() != "mark failed" {
		t.Errorf("MarkTornDown err = %v", err)
	}
	store.tornDownErr = nil

	store.getErr = errors.New("gone")
	if _, err := e.Teardown(context.Background(), row.ID, "torn_down"); err == nil || err.Error() != "gone" {
		t.Errorf("Get err = %v", err)
	}
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err == nil || err.Error() != "gone" {
		t.Errorf("ProveAndTeardown Get err = %v", err)
	}
}

func TestTeardownIsIdempotent(t *testing.T) {
	e, _, runner := newErrEngine()
	row, _ := e.Deploy(context.Background(), deployReq())
	if _, err := e.Teardown(context.Background(), row.ID, "torn_down"); err != nil {
		t.Fatal(err)
	}
	before := len(runner.calls)
	got, err := e.Teardown(context.Background(), row.ID, "reaped")
	if err != nil || got.Status != "torn_down" {
		t.Errorf("second teardown = (%q, %v), want unchanged torn_down", got.Status, err)
	}
	if len(runner.calls) != before {
		t.Error("an already torn-down test must not run commands again")
	}
}

func TestTeardownCommandErrorIsIncomplete(t *testing.T) {
	rec := &recorder{}
	store := newFakeStore(rec)
	failing := func(_ context.Context, _ string, cmd string) (string, error) {
		if isTeardown(cmd) {
			return "permission denied", errors.New("exit 1")
		}
		return "0", nil
	}
	e := New(store, failing, nil)
	e.SetLedger(newFakeLedger())
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Teardown(context.Background(), row.ID, "torn_down")
	if err == nil || !strings.Contains(err.Error(), "manual cleanup may be needed") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := store.Get(context.Background(), row.ID); got.Status != "failed" {
		t.Errorf("status = %q, want failed", got.Status)
	}
}

func TestTeardownWithoutVerifyCmdSkipsVerification(t *testing.T) {
	e, store, runner := newErrEngine()
	row, _ := e.Deploy(context.Background(), deployReq())
	store.mu.Lock()
	store.fakeStore.rows[row.ID].VerifyCmd = "  "
	store.mu.Unlock()
	runner.verifyOut = "1"
	got, err := e.Teardown(context.Background(), row.ID, "torn_down")
	if err != nil || got.Status != "torn_down" {
		t.Errorf("= (%q, %v)", got.Status, err)
	}
}

func TestProveAndTeardownMarkProvenError(t *testing.T) {
	e, store, runner := newErrEngine()
	row, err := store.Create(context.Background(), pgdb.PersistenceTest{EngagementID: 1, Status: "deployed"})
	if err != nil {
		t.Fatal(err)
	}
	store.provenErr = errors.New("cannot prove")
	if _, err := e.ProveAndTeardown(context.Background(), row.ID, row.EngagementID); err == nil || err.Error() != "cannot prove" {
		t.Errorf("err = %v", err)
	}
	if len(runner.calls) != 0 {
		t.Error("no teardown should run when the proof cannot be recorded")
	}
}

func TestReapOnceListErrorAndPartialFailure(t *testing.T) {
	e, store, runner := newErrEngine()
	store.expiredErr = errors.New("list failed")
	if n := e.ReapOnce(context.Background()); n != 0 {
		t.Errorf("reaped %d on list error, want 0", n)
	}
	store.expiredErr = nil

	good, _ := e.Deploy(context.Background(), deployReq())
	bad, _ := e.Deploy(context.Background(), deployReq())
	store.mu.Lock()
	for _, id := range []int64{good.ID, bad.ID} {
		store.fakeStore.rows[id].ExpiresAt = time.Now().Add(-time.Minute)
	}
	store.fakeStore.rows[bad.ID].VerifyCmd = "grep -c stuck /dev/null"
	store.mu.Unlock()
	runner.verifyOut = "1"
	store.fakeStore.rows[good.ID].VerifyCmd = ""

	if n := e.ReapOnce(context.Background()); n != 1 {
		t.Errorf("reaped %d, want 1 (the stuck one is skipped, not fatal)", n)
	}
	if got, _ := store.Get(context.Background(), good.ID); got.Status != "reaped" {
		t.Errorf("good status = %q", got.Status)
	}
	if got, _ := store.Get(context.Background(), bad.ID); got.Status != "failed" {
		t.Errorf("bad status = %q", got.Status)
	}
}

func TestReapSweepsOnStartThenStopsOnCancel(t *testing.T) {
	e, store, _ := newErrEngine()
	row, _ := e.Deploy(context.Background(), deployReq())
	store.mu.Lock()
	store.fakeStore.rows[row.ID].ExpiresAt = time.Now().Add(-time.Minute)
	store.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Reap(ctx)
	if got, _ := store.Get(context.Background(), row.ID); got.Status != "reaped" {
		t.Errorf("status = %q, want reaped by the initial sweep", got.Status)
	}
}

func TestListByEngagement(t *testing.T) {
	e, _, _ := newErrEngine()
	if _, err := e.Deploy(context.Background(), deployReq()); err != nil {
		t.Fatal(err)
	}
	other := deployReq()
	other.EngagementID = 2
	if _, err := e.Deploy(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	rows, err := e.List(context.Background(), 2)
	if err != nil || len(rows) != 1 || rows[0].EngagementID != 2 {
		t.Errorf("rows = %+v, err = %v", rows, err)
	}
}

func TestOneLineAndArtifactPresent(t *testing.T) {
	if got := oneLine(" a\nb\r\nc "); got != "a b  c" {
		t.Errorf("oneLine = %q", got)
	}
	long := oneLine(strings.Repeat("x", 600))
	if !strings.HasSuffix(long, "…") || len([]rune(long)) != 501 {
		t.Errorf("oneLine did not truncate to 500 runes plus ellipsis: %d", len([]rune(long)))
	}
	//nolint:gocritic // the padded keys are the inputs under test
	for in, want := range map[string]bool{"": false, " 0\n": false, "1": true, "2\n": true} {
		if artifactPresent(in) != want {
			t.Errorf("artifactPresent(%q) = %v", in, !want)
		}
	}
}

func TestDeployRefusedWithoutLedger(t *testing.T) {
	rec := &recorder{}
	store := newFakeStore(rec)
	runner := &fakeRunner{rec: rec, verifyOut: "0"}
	e := New(store, runner.run, nil)
	if _, err := e.Deploy(context.Background(), deployReq()); err == nil || !strings.Contains(err.Error(), "ledger") {
		t.Fatalf("deploy without ledger = %v", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("nothing may run without a ledger entry; calls = %v", runner.calls)
	}
	if len(store.rows) != 0 {
		t.Errorf("no test row should remain: %+v", store.rows)
	}
}

func TestDeployRefusedWhenLedgerRecordFails(t *testing.T) {
	rec := &recorder{}
	store := newFakeStore(rec)
	runner := &fakeRunner{rec: rec, verifyOut: "0"}
	e := New(store, runner.run, nil)
	l := newFakeLedger()
	l.recordErr = errors.New("ledger db down")
	e.SetLedger(l)
	if _, err := e.Deploy(context.Background(), deployReq()); err == nil || !strings.Contains(err.Error(), "ledger entry failed") {
		t.Fatalf("deploy with ledger failure = %v", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("deploy ran without a ledger entry: %v", runner.calls)
	}
	if len(store.rows) != 1 || store.rows[1].Status != "failed" {
		t.Errorf("test row should be marked failed, got %+v", store.rows)
	}
}

func TestTeardownSyncsLedgerStatus(t *testing.T) {
	e, _, runner, _ := newEngine(t)
	l := newFakeLedger()
	e.SetLedger(l)
	row, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	if len(l.entries) != 1 {
		t.Fatalf("ledger entries = %+v", l.entries)
	}
	for _, a := range l.entries {
		if a.RefKind != artifactledger.RefKindPersistenceTest || a.RefID == nil || *a.RefID != row.ID || a.Status != artifactledger.StatusOutstanding {
			t.Errorf("ledger entry = %+v", a)
		}
	}
	if _, err := e.Teardown(context.Background(), row.ID, "torn_down"); err != nil {
		t.Fatal(err)
	}
	for _, a := range l.entries {
		if a.Status != artifactledger.StatusTornDown {
			t.Errorf("ledger entry after teardown = %+v", a)
		}
	}
	// A failed teardown marks the ledger entry outstanding with the note.
	row2, err := e.Deploy(context.Background(), deployReq())
	if err != nil {
		t.Fatal(err)
	}
	runner.teardownErr = errors.New("blocked")
	if _, err := e.Teardown(context.Background(), row2.ID, "torn_down"); err == nil {
		t.Fatal("teardown failure expected")
	}
	for _, a := range l.entries {
		if a.RefID != nil && *a.RefID == row2.ID && a.Status != artifactledger.StatusOutstanding || a.RefID != nil && *a.RefID == row2.ID && !strings.Contains(a.Note, "manual cleanup") {
			t.Errorf("failed teardown ledger entry = %+v", a)
		}
	}
}
