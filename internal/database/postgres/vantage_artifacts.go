package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/vantage"

	"github.com/jackc/pgx/v5"
)

var errVantageUnconfigured = errors.New("vantage artifacts store: postgres not configured")

// VantageArtifacts stores captured credentials, sessions and capability URLs
// bound to the vantage where they were obtained. Only a SHA-256 digest of each
// value is kept; plaintext never reaches the database. A cross-vantage reuse
// is recorded in the hash-chained activity log, with the operator approval
// that allowed it.
type VantageArtifacts struct {
	pool    *Pool
	publish func(events.ActivityEvent)
}

// NewVantageArtifacts returns the store over pool, or nil without one.
func NewVantageArtifacts(pool *Pool) *VantageArtifacts {
	if pool == nil {
		return nil
	}
	return &VantageArtifacts{pool: pool}
}

// SetAudit makes recorded artifacts and cross-vantage uses publish their
// activity events after commit. Events are still persisted in the chained log
// when no publisher is set.
func (s *VantageArtifacts) SetAudit(publish func(events.ActivityEvent)) {
	if s != nil {
		s.publish = publish
	}
}

const vantageArtifactColumns = `id, engagement_id, kind, label, digest, vantage, source, created_at, last_used_at, use_count`

func scanVantageArtifact(row pgx.Row) (vantage.Artifact, error) {
	var a vantage.Artifact
	err := row.Scan(&a.ID, &a.EngagementID, &a.Kind, &a.Label, &a.Digest, &a.Vantage, &a.Source, &a.CreatedAt, &a.LastUsedAt, &a.UseCount)
	return a, err
}

// Record registers a captured value bound to its vantage. The value is hashed;
// re-recording the same value at the same vantage updates its label/source.
func (s *VantageArtifacts) Record(ctx context.Context, in vantage.RecordInput) (vantage.Artifact, error) {
	if s == nil {
		return vantage.Artifact{}, errVantageUnconfigured
	}
	kind := strings.TrimSpace(in.Kind)
	if !vantage.ValidKind(kind) {
		return vantage.Artifact{}, fmt.Errorf("vantage artifact kind %q must be one of %s", in.Kind, strings.Join(vantage.Kinds, ", "))
	}
	if in.EngagementID <= 0 {
		return vantage.Artifact{}, errors.New("vantage artifact needs an engagement")
	}
	if strings.TrimSpace(in.Value) == "" {
		return vantage.Artifact{}, errors.New("vantage artifact needs a value")
	}
	if len(in.Value) > 64<<10 {
		return vantage.Artifact{}, errors.New("vantage artifact value is too large")
	}
	v := strings.TrimSpace(in.Vantage)
	if v == "" {
		return vantage.Artifact{}, errors.New("vantage artifact needs its vantage")
	}
	label := strings.TrimSpace(in.Label)
	if len(label) > 200 {
		return vantage.Artifact{}, errors.New("vantage artifact label is too long")
	}
	source := strings.TrimSpace(in.Source)
	if len(source) > 200 {
		return vantage.Artifact{}, errors.New("vantage artifact source is too long")
	}
	digest := vantage.Digest(in.Value)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return vantage.Artifact{}, fmt.Errorf("record vantage artifact: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	art, err := scanVantageArtifact(tx.QueryRow(ctx, `
		INSERT INTO harness.vantage_artifacts (engagement_id, kind, label, digest, vantage, source)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (engagement_id, kind, digest, vantage) DO UPDATE SET
			label  = COALESCE(NULLIF(EXCLUDED.label, ''), harness.vantage_artifacts.label),
			source = COALESCE(NULLIF(EXCLUDED.source, ''), harness.vantage_artifacts.source)
		RETURNING `+vantageArtifactColumns, in.EngagementID, kind, label, digest, v, source))
	if err != nil {
		return vantage.Artifact{}, fmt.Errorf("record vantage artifact: %w", err)
	}
	title := "Captured " + art.Kind + " bound to vantage " + art.Vantage
	if art.Label != "" {
		title = "Captured " + art.Kind + " " + art.Label + " bound to vantage " + art.Vantage
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeVantageArtifactRecorded, Source: events.SourceAgent, Status: events.StatusCompleted,
		EngagementID: art.EngagementID, Title: title,
		Payload: map[string]any{
			events.PayloadArtifactID: art.ID, events.PayloadKind: art.Kind, events.PayloadLabel: art.Label,
			events.PayloadVantage: art.Vantage, "digest": art.Digest, "source": art.Source,
		},
	}})
	if err != nil {
		return vantage.Artifact{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return vantage.Artifact{}, fmt.Errorf("record vantage artifact: commit: %w", err)
	}
	if s.publish != nil {
		for _, ev := range written {
			s.publish(ev)
		}
	}
	return art, nil
}

// FindByDigests returns the engagement's captured artifacts whose value digest
// is among digests. An empty list finds nothing.
func (s *VantageArtifacts) FindByDigests(ctx context.Context, engagementID int64, digests []string) ([]vantage.Artifact, error) {
	if s == nil {
		return nil, errVantageUnconfigured
	}
	if engagementID <= 0 || len(digests) == 0 {
		return nil, nil
	}
	return collect(ctx, s.pool, "find vantage artifacts by digest", scanVantageArtifact, `
		SELECT `+vantageArtifactColumns+` FROM harness.vantage_artifacts
		WHERE engagement_id = $1 AND digest = ANY($2) ORDER BY id`, engagementID, digests)
}

// ListForEngagement lists the engagement's captured artifacts, newest first,
// never with a value.
func (s *VantageArtifacts) ListForEngagement(ctx context.Context, engagementID int64, kind string, limit int) ([]vantage.Artifact, error) {
	if s == nil {
		return nil, errVantageUnconfigured
	}
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	kind = strings.TrimSpace(kind)
	if kind != "" && !vantage.ValidKind(kind) {
		return nil, fmt.Errorf("vantage artifact kind %q must be one of %s", kind, strings.Join(vantage.Kinds, ", "))
	}
	return collect(ctx, s.pool, "list vantage artifacts", scanVantageArtifact, `
		SELECT `+vantageArtifactColumns+` FROM harness.vantage_artifacts
		WHERE engagement_id = $1 AND ($2 = '' OR kind = $2)
		ORDER BY created_at DESC, id DESC LIMIT $3`, engagementID, kind, limit)
}

// RecordUse records a cross-vantage reuse decision in the chained activity log
// and, when approved, stamps the artifact's last_used_at/use_count, all in one
// transaction. A use that cannot be recorded does not proceed.
func (s *VantageArtifacts) RecordUse(ctx context.Context, use vantage.Use) error {
	if s == nil {
		return errVantageUnconfigured
	}
	if use.EngagementID <= 0 || use.ArtifactID <= 0 {
		return errors.New("vantage use needs an engagement and artifact")
	}
	if strings.TrimSpace(use.ToVantage) == "" || strings.TrimSpace(use.FromVantage) == "" {
		return errors.New("vantage use needs both vantages")
	}
	at := use.At
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("record vantage use: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if use.Approved {
		tag, err := tx.Exec(ctx, `
			UPDATE harness.vantage_artifacts SET last_used_at = $3, use_count = use_count + 1
			WHERE id = $1 AND engagement_id = $2`, use.ArtifactID, use.EngagementID, at)
		if err != nil {
			return fmt.Errorf("record vantage use: update artifact: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("vantage artifact %d %w", use.ArtifactID, ErrNotFound)
		}
	}
	payload := map[string]any{
		events.PayloadArtifactID: use.ArtifactID, events.PayloadKind: use.Kind, events.PayloadLabel: use.Label,
		events.PayloadFromVantage: use.FromVantage, events.PayloadToVantage: use.ToVantage,
		"tool": use.Tool, "approved": use.Approved,
	}
	if use.ApprovalID != nil {
		payload[events.PayloadApprovalID] = *use.ApprovalID
	}
	title := "Cross-vantage reuse approved"
	source := events.SourceOperator
	status := events.StatusCompleted
	if !use.Approved {
		title = "Cross-vantage reuse refused"
		source = events.SourceAgent
		status = events.StatusFailed
	}
	if use.Label != "" {
		title += ": " + use.Kind + " " + use.Label + " (" + use.FromVantage + " -> " + use.ToVantage + ")"
	} else {
		title += ": " + use.Kind + " (" + use.FromVantage + " -> " + use.ToVantage + ")"
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeCrossVantageReuse, Source: source, Status: status,
		EngagementID: use.EngagementID, ToolName: use.Tool, Title: title, Payload: payload,
	}})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("record vantage use: commit: %w", err)
	}
	if s.publish != nil {
		for _, ev := range written {
			s.publish(ev)
		}
	}
	return nil
}
