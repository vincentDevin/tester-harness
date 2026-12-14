package beacontest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/opsecprofile"

	"go.uber.org/zap"
)

const (
	// DefaultTTL is how long a test lives before the reaper tears it down if
	// nothing else has. MaxTTL caps it: no test persists indefinitely.
	DefaultTTL = time.Hour
	MaxTTL     = 24 * time.Hour
	reapEvery  = time.Minute
)

// Store is the persistence-test ledger the engine reads and writes. It is
// satisfied by *postgres.PersistenceTests; tests supply a fake.
type Store interface {
	Create(context.Context, pgdb.PersistenceTest) (pgdb.PersistenceTest, error)
	Get(context.Context, int64) (pgdb.PersistenceTest, error)
	ListByEngagement(context.Context, int64) ([]pgdb.PersistenceTest, error)
	ListLive(context.Context) ([]pgdb.PersistenceTest, error)
	ListExpired(context.Context, time.Time) ([]pgdb.PersistenceTest, error)
	MarkDeployed(context.Context, int64, time.Time) error
	MarkProven(context.Context, int64, time.Time) error
	MarkTornDown(context.Context, int64, string, time.Time) error
	MarkFailed(context.Context, int64, string) error
}

// Runner executes a shell command on an operator-declared box and returns its
// combined output. The caller (serve) backs it with the sandbox transport.
type Runner func(ctx context.Context, box, shellCmd string) (string, error)

// Publisher records an activity event. *events.MemBus and the server's bus
// satisfy it; the engine needs nothing wider.
type Publisher interface {
	Publish(ev events.ActivityEvent)
}

// Engine drives the self-cleaning test lifecycle.
type Engine struct {
	store          Store
	run            Runner
	now            func() time.Time
	logger         *zap.Logger
	bus            Publisher
	canary         callbackChecker
	artifactPrefix string
	ledger         artifactledger.Recorder
}

// callbackChecker reports whether a benign callback for a marker was observed.
// The canary listener (internal/canary) satisfies it.
type callbackChecker interface {
	CalledBack(marker string) bool
}

// SetCanary makes proof evidence-based: with a checker set, a listener-needing
// test cannot be marked proven until a callback for its marker is observed.
func (e *Engine) SetCanary(c callbackChecker) { e.canary = c }

func New(store Store, run Runner, logger *zap.Logger) *Engine {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Engine{store: store, run: run, now: time.Now, logger: logger}
}

// SetBus wires the activity bus so lifecycle actions (deploy, teardown, reap,
// failure) are recorded in the hash-chained audit log. A nil bus disables
// publishing; it never changes behaviour otherwise.
func (e *Engine) SetBus(bus Publisher) { e.bus = bus }

// SetLedger wires the created-artifact ledger. Deploy refuses to create an
// artifact without a ledger entry; every deploy is recorded before it runs and
// its verified teardown updates the ledger.
func (e *Engine) SetLedger(ledger artifactledger.Recorder) { e.ledger = ledger }

// publish records a persistence-test lifecycle event. Marker, box, technique
// and ATT&CK id are not secret, so they travel in the payload.
func (e *Engine) publish(typ, source string, row pgdb.PersistenceTest, title, note string) {
	if e.bus == nil {
		return
	}
	payload := map[string]any{
		"test_id":   row.ID,
		"technique": row.TechniqueID,
		"attck":     row.ATTCK,
		"box":       row.Box,
		"marker":    row.Marker,
		"status":    row.Status,
	}
	if note != "" {
		payload["note"] = oneLine(note)
	}
	e.bus.Publish(events.ActivityEvent{
		Type:         typ,
		Source:       source,
		Status:       events.StatusCompleted,
		EngagementID: row.EngagementID,
		Title:        title,
		Payload:      payload,
	})
}

// DeployRequest describes a test to deploy.
type DeployRequest struct {
	EngagementID int64
	Box          string
	Target       string
	TechniqueID  string
	Listener     string
	TTL          time.Duration
}

// newMarker returns a fresh, opaque per-test marker. It carries no engagement
// id, target id, correlation salt or other internal identifier, so a marker
// planted on a target cannot correlate two engagements.
func newMarker() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SetArtifactPrefix configures the naming prefix for artifacts the engine
// creates. An empty prefix names an artifact by its random marker alone.
func (e *Engine) SetArtifactPrefix(prefix string) error {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		e.artifactPrefix = ""
		return nil
	}
	if !opsecprofile.ValidArtifactPrefix(prefix) {
		return fmt.Errorf("artifact prefix %q is not a safe name", prefix)
	}
	e.artifactPrefix = prefix
	return nil
}

func (e *Engine) artifactName(marker string) string {
	if e.artifactPrefix == "" {
		return marker
	}
	return e.artifactPrefix + "-" + marker
}

// Deploy registers the test (teardown command and hard deadline first), then
// deploys the benign artifact. A failed deploy is auto-cleaned immediately.
func (e *Engine) Deploy(ctx context.Context, req DeployRequest) (pgdb.PersistenceTest, error) {
	tech, ok := Lookup(req.TechniqueID)
	if !ok {
		return pgdb.PersistenceTest{}, fmt.Errorf("unknown technique %q", req.TechniqueID)
	}
	if req.EngagementID == 0 {
		return pgdb.PersistenceTest{}, fmt.Errorf("an active engagement is required to deploy a persistence test")
	}
	if strings.TrimSpace(req.Box) == "" {
		return pgdb.PersistenceTest{}, fmt.Errorf("a target box (operator-declared sandbox) is required")
	}
	if tech.NeedsListener {
		if err := ValidateListener(req.Listener); err != nil {
			return pgdb.PersistenceTest{}, fmt.Errorf("listener rejected: %w", err)
		}
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	marker := newMarker()
	if !validMarker(marker) {
		// Unreachable with newMarker's output; a hard guard so a malformed
		// marker can never be substituted into a command template.
		return pgdb.PersistenceTest{}, fmt.Errorf("internal error: generated marker is not safe to use")
	}
	name := e.artifactName(marker)
	if !validMarker(name) {
		return pgdb.PersistenceTest{}, fmt.Errorf("internal error: generated artifact name is not safe to use")
	}
	r := tech.RenderNamed(name, marker, strings.TrimSpace(req.Listener))
	now := e.now()
	if e.ledger == nil {
		return pgdb.PersistenceTest{}, fmt.Errorf("deploy refused: the created-artifact ledger is not configured, so the artifact cannot be recorded")
	}

	// Record teardown + hard deadline BEFORE deploying, so cleanup is always possible.
	row, err := e.store.Create(ctx, pgdb.PersistenceTest{
		EngagementID: req.EngagementID,
		Box:          req.Box,
		Target:       req.Target,
		TechniqueID:  tech.ID,
		ATTCK:        tech.ATTCK,
		Kind:         string(tech.Kind),
		Marker:       marker,
		TeardownCmd:  r.Teardown,
		VerifyCmd:    r.Verify,
		DeployCmd:    r.Deploy,
		Interpreter:  Interpreter(tech.OS),
		Files:        r.Files,
		Status:       "pending",
		ExpiresAt:    now.Add(ttl),
	})
	if err != nil {
		return pgdb.PersistenceTest{}, err
	}
	if _, lerr := e.ledger.Record(ctx, artifactledger.CreateInput{
		EngagementID: req.EngagementID, Kind: string(tech.Kind),
		Label: fmt.Sprintf("%s on %s", tech.ID, req.Box), Box: req.Box, Target: req.Target, Locator: name,
		Teardown: r.Teardown, Verify: r.Verify,
		RefKind: artifactledger.RefKindPersistenceTest, RefID: row.ID,
	}); lerr != nil {
		note := "artifact ledger entry failed; nothing deployed: " + oneLine(lerr.Error())
		_ = e.store.MarkFailed(ctx, row.ID, note)
		e.logger.Error("persistence test refused: created-artifact ledger entry failed",
			zap.Int64("id", row.ID), zap.String("technique", tech.ID), zap.Error(lerr))
		return pgdb.PersistenceTest{}, fmt.Errorf("deploy refused: created-artifact ledger entry failed: %w", lerr)
	}

	out, derr := e.run(ctx, req.Box, r.Deploy)
	if derr != nil {
		// Auto-clean a partial deploy, then mark failed.
		_, _ = e.run(ctx, req.Box, r.Teardown)
		note := "deploy failed, auto-cleaned: " + oneLine(derr.Error()+" "+out)
		_ = e.store.MarkFailed(ctx, row.ID, note)
		if e.ledger != nil {
			_ = e.ledger.MarkOutstandingByRef(ctx, artifactledger.RefKindPersistenceTest, row.ID, note)
		}
		e.logger.Warn("persistence test deploy failed and was auto-cleaned",
			zap.Int64("id", row.ID), zap.String("technique", tech.ID), zap.Error(derr))
		row.Status = "failed"
		e.publish(events.TypeBeaconTestFailed, events.SourceAgent, row,
			fmt.Sprintf("Persistence test %s deploy failed (auto-cleaned)", tech.ID), note)
		return pgdb.PersistenceTest{}, fmt.Errorf("deploy failed (auto-cleaned): %w", derr)
	}

	if err := e.store.MarkDeployed(ctx, row.ID, e.now()); err != nil {
		e.logger.Warn("failed to mark deployed; reaper will still clean up", zap.Int64("id", row.ID), zap.Error(err))
	}
	row.Status = "deployed"
	e.logger.Info("persistence test deployed",
		zap.Int64("id", row.ID), zap.String("technique", tech.ID), zap.String("attck", tech.ATTCK),
		zap.String("box", req.Box), zap.Time("expires_at", row.ExpiresAt))
	e.publish(events.TypeBeaconTestDeployed, events.SourceAgent, row,
		fmt.Sprintf("Persistence test %s deployed on %s", tech.ID, req.Box), "")
	return row, nil
}

// Teardown removes a test's artifact and verifies removal. status is "torn_down"
// (operator/proof-driven) or "reaped" (deadline-driven). Idempotent.
func (e *Engine) Teardown(ctx context.Context, id int64, status string) (pgdb.PersistenceTest, error) {
	row, err := e.store.Get(ctx, id)
	if err != nil {
		return pgdb.PersistenceTest{}, err
	}
	if row.Status == "torn_down" || row.Status == "reaped" {
		return row, nil
	}

	out, terr := e.run(ctx, row.Box, row.TeardownCmd)

	stillPresent := false
	if strings.TrimSpace(row.VerifyCmd) != "" {
		vout, verr := e.run(ctx, row.Box, row.VerifyCmd)
		if verr == nil && artifactPresent(vout) {
			stillPresent = true
		}
	}

	if terr != nil || stillPresent {
		note := fmt.Sprintf("teardown incomplete (manual cleanup may be needed): %s", oneLine(out))
		_ = e.store.MarkFailed(ctx, id, note)
		if e.ledger != nil {
			if lerr := e.ledger.MarkOutstandingByRef(ctx, artifactledger.RefKindPersistenceTest, id, note); lerr != nil {
				e.logger.Warn("failed to mark artifact outstanding in ledger", zap.Int64("id", id), zap.Error(lerr))
			}
		}
		e.logger.Error("persistence test teardown INCOMPLETE — manual cleanup may be required",
			zap.Int64("id", id), zap.String("box", row.Box), zap.String("marker", row.Marker), zap.Error(terr))
		row.Status = "failed"
		e.publish(events.TypeBeaconTestFailed, events.SourceSystem, row,
			fmt.Sprintf("Persistence test %s teardown incomplete", row.TechniqueID), note)
		return row, fmt.Errorf("teardown incomplete for test %d on box %q (marker %s); manual cleanup may be needed",
			id, row.Box, row.Marker)
	}

	if e.ledger != nil {
		n := "verified removed"
		if status == "reaped" {
			n = "reaped at deadline; verified removed"
		}
		if lerr := e.ledger.MarkTornDownByRef(ctx, artifactledger.RefKindPersistenceTest, id, n); lerr != nil {
			return row, fmt.Errorf("record artifact torn down in ledger: %w", lerr)
		}
	}
	if err := e.store.MarkTornDown(ctx, id, status, e.now()); err != nil {
		return row, err
	}
	row.Status = status
	e.logger.Info("persistence test torn down", zap.Int64("id", id), zap.String("status", status))
	typ, source := events.TypeBeaconTestTornDown, events.SourceAgent
	title := fmt.Sprintf("Persistence test %s torn down", row.TechniqueID)
	if status == "reaped" {
		typ, source = events.TypeBeaconTestReaped, events.SourceSystem
		title = fmt.Sprintf("Persistence test %s reaped at its deadline", row.TechniqueID)
	}
	e.publish(typ, source, row, title, "")
	return row, nil
}

// ErrNotOwned is returned when a test is acted on from an engagement that does
// not own it. It reads like "not found" on purpose: a session learns nothing
// about another engagement's tests.
var ErrNotOwned = errors.New("no such test for this engagement")

// ProveAndTeardown records that the test's point was proven (e.g. detection
// fired, or the operator confirmed the beacon) and self-destructs the artifact.
// It acts only on a test owned by engagementID; a test belonging to another
// engagement is refused as if it did not exist.
func (e *Engine) ProveAndTeardown(ctx context.Context, id, engagementID int64) (pgdb.PersistenceTest, error) {
	row, err := e.store.Get(ctx, id)
	if err != nil {
		return pgdb.PersistenceTest{}, err
	}
	if engagementID == 0 || row.EngagementID != engagementID {
		return pgdb.PersistenceTest{}, ErrNotOwned
	}
	// Evidence-based proof: when a canary listener is watching, a test whose
	// technique makes a callback must actually have called back before it can
	// be marked proven — "proven" means observed, not assumed.
	if e.canary != nil {
		if tech, ok := Lookup(row.TechniqueID); ok && tech.NeedsListener && !e.canary.CalledBack(row.Marker) {
			return row, fmt.Errorf("beacon test %d has no observed callback for its marker, so it cannot be proven", id)
		}
	}
	if err := e.store.MarkProven(ctx, id, e.now()); err != nil {
		return pgdb.PersistenceTest{}, err
	}
	return e.Teardown(ctx, id, "torn_down")
}

// ReapOnce tears down every test past its hard deadline. Returns the count reaped.
func (e *Engine) ReapOnce(ctx context.Context) int {
	expired, err := e.store.ListExpired(ctx, e.now())
	if err != nil {
		e.logger.Warn("reaper: list expired failed", zap.Error(err))
		return 0
	}
	reaped := 0
	for _, t := range expired {
		if _, err := e.Teardown(ctx, t.ID, "reaped"); err != nil {
			e.logger.Error("reaper: teardown failed", zap.Int64("id", t.ID), zap.Error(err))
			continue
		}
		reaped++
	}
	if reaped > 0 {
		e.logger.Info("reaper tore down expired persistence tests", zap.Int("count", reaped))
	}
	return reaped
}

// Reap runs the reaper loop until ctx is done. It sweeps once immediately so a
// restart cleans up anything that outlived the previous process.
func (e *Engine) Reap(ctx context.Context) {
	e.ReapOnce(ctx)
	t := time.NewTicker(reapEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.ReapOnce(ctx)
		}
	}
}

func (e *Engine) List(ctx context.Context, engagementID int64) ([]pgdb.PersistenceTest, error) {
	return e.store.ListByEngagement(ctx, engagementID)
}

// artifactPresent interprets a verify command's output: a non-empty, non-zero
// result means the artifact is still there. (grep -c prints "0" when gone;
// reg/schtasks query error when gone, handled by the caller.)
func artifactPresent(verifyOut string) bool {
	s := strings.TrimSpace(verifyOut)
	return s != "" && s != "0"
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return strings.TrimSpace(s)
}
