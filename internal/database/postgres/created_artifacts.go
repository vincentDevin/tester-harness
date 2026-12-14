package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"tester-harness/internal/artifactledger"
	"tester-harness/internal/events"

	"github.com/jackc/pgx/v5"
)

var errArtifactLedgerUnconfigured = errors.New("created-artifact ledger store: postgres not configured")

// CreatedArtifacts stores the created-artifact ledger and writes its lifecycle
// events on the hash-chained activity log in the same transaction as each
// ledger change.
type CreatedArtifacts struct {
	pool    *Pool
	publish func(events.ActivityEvent)
}

// NewCreatedArtifacts returns the store over pool, or nil without one.
func NewCreatedArtifacts(pool *Pool) *CreatedArtifacts {
	if pool == nil {
		return nil
	}
	return &CreatedArtifacts{pool: pool}
}

// SetAudit publishes ledger events after commit. Events are still persisted in
// the chained log when no publisher is set.
func (s *CreatedArtifacts) SetAudit(publish func(events.ActivityEvent)) {
	if s != nil {
		s.publish = publish
	}
}

const createdArtifactCols = `id, engagement_id, kind, label, box, target, locator, teardown, verify,
	ref_kind, ref_id, status, note, created_at, torn_down_at`

func scanCreatedArtifact(row pgx.Row) (artifactledger.Artifact, error) {
	var a artifactledger.Artifact
	err := row.Scan(&a.ID, &a.EngagementID, &a.Kind, &a.Label, &a.Box, &a.Target, &a.Locator,
		&a.Teardown, &a.Verify, &a.RefKind, &a.RefID, &a.Status, &a.Note, &a.CreatedAt, &a.TornDownAt)
	return a, err
}

func (s *CreatedArtifacts) publishAll(evs []events.ActivityEvent) {
	if s.publish == nil {
		return
	}
	for _, ev := range evs {
		s.publish(ev)
	}
}

func artifactPayload(a artifactledger.Artifact) map[string]any {
	p := map[string]any{
		events.PayloadArtifactID: a.ID, events.PayloadKind: a.Kind, events.PayloadLabel: a.Label,
		"box": a.Box, events.PayloadStatus: a.Status,
	}
	if a.Target != "" {
		p["target"] = a.Target
	}
	if a.Locator != "" {
		p["locator"] = a.Locator
	}
	if a.RefKind != "" {
		p["ref_kind"] = a.RefKind
	}
	if a.RefID != nil {
		p["ref_id"] = *a.RefID
	}
	if a.Note != "" {
		p["note"] = a.Note
	}
	return p
}

// Create inserts a created artifact (status outstanding) and writes the
// artifact_ledger_created event in the same transaction.
func (s *CreatedArtifacts) Create(ctx context.Context, in artifactledger.Artifact) (artifactledger.Artifact, error) {
	if s == nil {
		return artifactledger.Artifact{}, errArtifactLedgerUnconfigured
	}
	if in.Status == "" {
		in.Status = artifactledger.StatusOutstanding
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("create artifact ledger entry: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	art, err := scanCreatedArtifact(tx.QueryRow(ctx, `
		INSERT INTO harness.created_artifacts
			(engagement_id, kind, label, box, target, locator, teardown, verify, ref_kind, ref_id, status, note, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+createdArtifactCols,
		in.EngagementID, in.Kind, in.Label, in.Box, in.Target, in.Locator, in.Teardown, in.Verify,
		in.RefKind, in.RefID, in.Status, in.Note, in.CreatedAt))
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("create artifact ledger entry: %w", err)
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeArtifactLedgerCreated, Source: events.SourceAgent, Status: events.StatusCompleted,
		EngagementID: art.EngagementID,
		Title:        "Created artifact recorded: " + art.Kind + " " + art.Label,
		Payload:      artifactPayload(art),
	}})
	if err != nil {
		return artifactledger.Artifact{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("create artifact ledger entry: commit: %w", err)
	}
	s.publishAll(written)
	return art, nil
}

// Get returns one artifact.
func (s *CreatedArtifacts) Get(ctx context.Context, id int64) (artifactledger.Artifact, error) {
	if s == nil {
		return artifactledger.Artifact{}, errArtifactLedgerUnconfigured
	}
	art, err := scanCreatedArtifact(s.pool.QueryRow(ctx, `SELECT `+createdArtifactCols+` FROM harness.created_artifacts WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return artifactledger.Artifact{}, artifactledger.ErrNotFound
	}
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("get created artifact %d: %w", id, err)
	}
	return art, nil
}

// ByRef returns the artifact linked to a persistence test (or other ref).
func (s *CreatedArtifacts) ByRef(ctx context.Context, refKind string, refID int64) (artifactledger.Artifact, error) {
	if s == nil {
		return artifactledger.Artifact{}, errArtifactLedgerUnconfigured
	}
	art, err := scanCreatedArtifact(s.pool.QueryRow(ctx, `SELECT `+createdArtifactCols+` FROM harness.created_artifacts
		WHERE ref_kind = $1 AND ref_id = $2`, refKind, refID))
	if errors.Is(err, pgx.ErrNoRows) {
		return artifactledger.Artifact{}, artifactledger.ErrNotFound
	}
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("get created artifact by ref %s/%d: %w", refKind, refID, err)
	}
	return art, nil
}

// ListByEngagement lists the engagement's artifacts, newest first.
func (s *CreatedArtifacts) ListByEngagement(ctx context.Context, engagementID int64) ([]artifactledger.Artifact, error) {
	if s == nil {
		return nil, errArtifactLedgerUnconfigured
	}
	return collect(ctx, s.pool, "list created artifacts", scanCreatedArtifact, `
		SELECT `+createdArtifactCols+` FROM harness.created_artifacts
		WHERE engagement_id = $1 ORDER BY created_at DESC, id DESC`, engagementID)
}

// MarkTornDown records verified removal and writes artifact_torn_down in the
// same transaction. Marking an already torn-down artifact is idempotent and
// writes no duplicate event.
func (s *CreatedArtifacts) MarkTornDown(ctx context.Context, id int64, note string, at time.Time) (artifactledger.Artifact, error) {
	if s == nil {
		return artifactledger.Artifact{}, errArtifactLedgerUnconfigured
	}
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact torn down: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	cur, err := scanCreatedArtifact(tx.QueryRow(ctx, `SELECT `+createdArtifactCols+` FROM harness.created_artifacts WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return artifactledger.Artifact{}, artifactledger.ErrNotFound
	}
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact torn down: lock: %w", err)
	}
	if cur.Status == artifactledger.StatusTornDown {
		if err := tx.Commit(ctx); err != nil {
			return artifactledger.Artifact{}, fmt.Errorf("mark artifact torn down: commit: %w", err)
		}
		return cur, nil
	}
	art, err := scanCreatedArtifact(tx.QueryRow(ctx, `
		UPDATE harness.created_artifacts SET status = 'torn_down', note = $2, torn_down_at = $3
		WHERE id = $1 RETURNING `+createdArtifactCols, id, note, at))
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact torn down: %w", err)
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeArtifactTornDown, Source: events.SourceSystem, Status: events.StatusCompleted,
		EngagementID: art.EngagementID,
		Title:        "Created artifact torn down (verified): " + art.Kind + " " + art.Label,
		Payload:      artifactPayload(art),
	}})
	if err != nil {
		return artifactledger.Artifact{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact torn down: commit: %w", err)
	}
	s.publishAll(written)
	return art, nil
}

// MarkOutstanding records that an artifact could not be verified removed and
// writes artifact_outstanding on the chain. A torn-down artifact is never
// downgraded.
func (s *CreatedArtifacts) MarkOutstanding(ctx context.Context, id int64, note string) (artifactledger.Artifact, error) {
	if s == nil {
		return artifactledger.Artifact{}, errArtifactLedgerUnconfigured
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact outstanding: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	cur, err := scanCreatedArtifact(tx.QueryRow(ctx, `SELECT `+createdArtifactCols+` FROM harness.created_artifacts WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return artifactledger.Artifact{}, artifactledger.ErrNotFound
	}
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact outstanding: lock: %w", err)
	}
	if cur.Status == artifactledger.StatusTornDown {
		if err := tx.Commit(ctx); err != nil {
			return artifactledger.Artifact{}, fmt.Errorf("mark artifact outstanding: commit: %w", err)
		}
		return cur, nil
	}
	art, err := scanCreatedArtifact(tx.QueryRow(ctx, `
		UPDATE harness.created_artifacts SET note = $2 WHERE id = $1 RETURNING `+createdArtifactCols, id, note))
	if err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact outstanding: %w", err)
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeArtifactOutstanding, Source: events.SourceSystem, Status: events.StatusFailed,
		EngagementID: art.EngagementID,
		Title:        "Created artifact still outstanding: " + art.Kind + " " + art.Label,
		Payload:      artifactPayload(art),
	}})
	if err != nil {
		return artifactledger.Artifact{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return artifactledger.Artifact{}, fmt.Errorf("mark artifact outstanding: commit: %w", err)
	}
	s.publishAll(written)
	return art, nil
}

// RecordReport writes the close-out report event on the chain.
func (s *CreatedArtifacts) RecordReport(ctx context.Context, engagementID int64, report artifactledger.Report) error {
	if s == nil {
		return errArtifactLedgerUnconfigured
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("record artifact close-out report: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	items := make([]map[string]any, 0, len(report.Artifacts))
	for _, res := range report.Artifacts {
		items = append(items, map[string]any{
			events.PayloadArtifactID: res.ArtifactID, events.PayloadKind: res.Kind, events.PayloadLabel: res.Label,
			"box": res.Box, events.PayloadStatus: res.Status, "verified": res.Verified, "note": res.Note,
		})
	}
	payload := map[string]any{
		"total": report.Total, "torn_down": report.TornDown, "outstanding": report.Outstanding, "artifacts": items,
	}
	title := fmt.Sprintf("Engagement %d artifact teardown report: %d torn down, %d outstanding", engagementID, report.TornDown, report.Outstanding)
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeArtifactCloseoutReport, Source: events.SourceSystem, Status: events.StatusCompleted,
		EngagementID: engagementID, Title: title, Payload: payload,
	}})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("record artifact close-out report: commit: %w", err)
	}
	s.publishAll(written)
	return nil
}

var _ artifactledger.Store = (*CreatedArtifacts)(nil)
