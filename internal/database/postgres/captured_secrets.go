package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/secretvault"

	"github.com/jackc/pgx/v5"
)

var errCapturedSecretsUnconfigured = errors.New("captured secrets store: postgres not configured")

// CapturedSecrets stores encrypted captured secrets and writes their lifecycle
// events on the hash-chained activity log. The ciphertext and nonce never
// appear in an event payload.
type CapturedSecrets struct {
	pool    *Pool
	publish func(events.ActivityEvent)
}

// NewCapturedSecrets returns the store over pool, or nil without one.
func NewCapturedSecrets(pool *Pool) *CapturedSecrets {
	if pool == nil {
		return nil
	}
	return &CapturedSecrets{pool: pool}
}

// SetAudit publishes secret lifecycle events after commit.
func (s *CapturedSecrets) SetAudit(publish func(events.ActivityEvent)) {
	if s != nil {
		s.publish = publish
	}
}

const capturedSecretCols = `id, engagement_id, kind, label, source, key_id, nonce, ciphertext, status, note,
	use_count, last_used_at, created_at, destroyed_at`

func scanCapturedSecret(row pgx.Row) (secretvault.Sealed, error) {
	var s secretvault.Sealed
	err := row.Scan(&s.ID, &s.EngagementID, &s.Kind, &s.Label, &s.Source, &s.KeyID, &s.Nonce, &s.Ciphertext,
		&s.Status, &s.Note, &s.UseCount, &s.LastUsedAt, &s.CreatedAt, &s.DestroyedAt)
	return s, err
}

func (s *CapturedSecrets) publishAll(evs []events.ActivityEvent) {
	if s.publish == nil {
		return
	}
	for _, ev := range evs {
		s.publish(ev)
	}
}

func capturedSecretPayload(sec secretvault.Secret) map[string]any {
	p := map[string]any{
		events.PayloadArtifactID: sec.ID, events.PayloadKind: sec.Kind, events.PayloadLabel: sec.Label,
		events.PayloadStatus: sec.Status,
	}
	if sec.Source != "" {
		p["source"] = sec.Source
	}
	if sec.Note != "" {
		p["note"] = sec.Note
	}
	if sec.UseCount > 0 {
		p["use_count"] = sec.UseCount
	}
	return p
}

// Create inserts the encrypted secret and records created on the chain.
func (s *CapturedSecrets) Create(ctx context.Context, in secretvault.Sealed) (secretvault.Secret, error) {
	if s == nil {
		return secretvault.Secret{}, errCapturedSecretsUnconfigured
	}
	if in.Status == "" {
		in.Status = secretvault.StatusActive
	}
	if in.CreatedAt.IsZero() {
		in.CreatedAt = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("create captured secret: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sealed, err := scanCapturedSecret(tx.QueryRow(ctx, `
		INSERT INTO harness.captured_secrets
			(engagement_id, kind, label, source, key_id, nonce, ciphertext, status, note, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING `+capturedSecretCols,
		in.EngagementID, in.Kind, in.Label, in.Source, in.KeyID, in.Nonce, in.Ciphertext, in.Status, in.Note, in.CreatedAt))
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("create captured secret: %w", err)
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeCapturedSecretRecorded, Source: events.SourceAgent, Status: events.StatusCompleted,
		EngagementID: sealed.EngagementID,
		Title:        "Captured secret recorded: " + sealed.Kind + " " + sealed.Label,
		Payload:      capturedSecretPayload(sealed.Secret),
	}})
	if err != nil {
		return secretvault.Secret{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return secretvault.Secret{}, fmt.Errorf("create captured secret: commit: %w", err)
	}
	s.publishAll(written)
	return sealed.Secret, nil
}

// Get returns the sealed secret (ciphertext and nonce) for an in-process
// decrypt; callers must never return it from a tool.
func (s *CapturedSecrets) Get(ctx context.Context, id int64) (secretvault.Sealed, error) {
	if s == nil {
		return secretvault.Sealed{}, errCapturedSecretsUnconfigured
	}
	sealed, err := scanCapturedSecret(s.pool.QueryRow(ctx, `SELECT `+capturedSecretCols+` FROM harness.captured_secrets WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return secretvault.Sealed{}, secretvault.ErrNotFound
	}
	if err != nil {
		return secretvault.Sealed{}, fmt.Errorf("get captured secret %d: %w", id, err)
	}
	return sealed, nil
}

// ListByEngagement lists metadata only, newest first.
func (s *CapturedSecrets) ListByEngagement(ctx context.Context, engagementID int64) ([]secretvault.Secret, error) {
	if s == nil {
		return nil, errCapturedSecretsUnconfigured
	}
	rows, err := s.pool.Query(ctx, `SELECT `+capturedSecretCols+` FROM harness.captured_secrets
		WHERE engagement_id = $1 ORDER BY created_at DESC, id DESC`, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list captured secrets: %w", err)
	}
	defer rows.Close()
	out := make([]secretvault.Secret, 0, 8)
	for rows.Next() {
		sealed, err := scanCapturedSecret(rows)
		if err != nil {
			return nil, fmt.Errorf("list captured secrets: %w", err)
		}
		out = append(out, sealed.Secret)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list captured secrets: %w", err)
	}
	return out, nil
}

// Destroy zeroises the ciphertext and nonce, marks the secret destroyed and
// writes captured_secret_destroyed in the same transaction.
func (s *CapturedSecrets) Destroy(ctx context.Context, id int64, at time.Time, note string) (secretvault.Secret, error) {
	if s == nil {
		return secretvault.Secret{}, errCapturedSecretsUnconfigured
	}
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("destroy captured secret: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	cur, err := scanCapturedSecret(tx.QueryRow(ctx, `SELECT `+capturedSecretCols+` FROM harness.captured_secrets WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return secretvault.Secret{}, secretvault.ErrNotFound
	}
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("destroy captured secret: lock: %w", err)
	}
	if cur.Status == secretvault.StatusDestroyed {
		if err := tx.Commit(ctx); err != nil {
			return secretvault.Secret{}, fmt.Errorf("destroy captured secret: commit: %w", err)
		}
		return cur.Secret, nil
	}
	sealed, err := scanCapturedSecret(tx.QueryRow(ctx, `
		UPDATE harness.captured_secrets SET nonce = NULL, ciphertext = NULL, status = 'destroyed',
			destroyed_at = $2, note = $3 WHERE id = $1 RETURNING `+capturedSecretCols, id, at, note))
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("destroy captured secret: %w", err)
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeCapturedSecretDestroyed, Source: events.SourceSystem, Status: events.StatusCompleted,
		EngagementID: sealed.EngagementID,
		Title:        "Captured secret destroyed: " + sealed.Kind + " " + sealed.Label,
		Payload:      capturedSecretPayload(sealed.Secret),
	}})
	if err != nil {
		return secretvault.Secret{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return secretvault.Secret{}, fmt.Errorf("destroy captured secret: commit: %w", err)
	}
	s.publishAll(written)
	return sealed.Secret, nil
}

// MarkUsed records a use under an approval and writes captured_secret_used
// without the value.
func (s *CapturedSecrets) MarkUsed(ctx context.Context, id int64, approvalID *int64, tool string, at time.Time) (secretvault.Secret, error) {
	if s == nil {
		return secretvault.Secret{}, errCapturedSecretsUnconfigured
	}
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("mark captured secret used: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sealed, err := scanCapturedSecret(tx.QueryRow(ctx, `
		UPDATE harness.captured_secrets SET use_count = use_count + 1, last_used_at = $2
		WHERE id = $1 AND status = 'active' RETURNING `+capturedSecretCols, id, at))
	if errors.Is(err, pgx.ErrNoRows) {
		return secretvault.Secret{}, secretvault.ErrNotFound
	}
	if err != nil {
		return secretvault.Secret{}, fmt.Errorf("mark captured secret used: %w", err)
	}
	payload := capturedSecretPayload(sealed.Secret)
	payload["tool"] = tool
	if approvalID != nil {
		payload[events.PayloadApprovalID] = *approvalID
	}
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeCapturedSecretUsed, Source: events.SourceAgent, Status: events.StatusCompleted,
		EngagementID: sealed.EngagementID, ToolName: tool,
		Title:   "Captured secret used under operator approval: " + sealed.Kind + " " + sealed.Label,
		Payload: payload,
	}})
	if err != nil {
		return secretvault.Secret{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return secretvault.Secret{}, fmt.Errorf("mark captured secret used: commit: %w", err)
	}
	s.publishAll(written)
	return sealed.Secret, nil
}

// RecordDestroyReport writes the close-out report event.
func (s *CapturedSecrets) RecordDestroyReport(ctx context.Context, engagementID int64, report secretvault.DestroyReport) error {
	if s == nil {
		return errCapturedSecretsUnconfigured
	}
	items := make([]map[string]any, 0, len(report.Secrets))
	for _, res := range report.Secrets {
		items = append(items, map[string]any{
			events.PayloadArtifactID: res.SecretID, events.PayloadKind: res.Kind, events.PayloadLabel: res.Label,
			events.PayloadStatus: res.Status, "note": res.Note,
		})
	}
	payload := map[string]any{"total": report.Total, "destroyed": report.Destroyed, "outstanding": report.Outstanding, "secrets": items}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("record captured-secret closeout: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	written, err := recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeCapturedSecretCloseout, Source: events.SourceSystem, Status: events.StatusCompleted,
		EngagementID: engagementID,
		Title:        fmt.Sprintf("Engagement %d captured-secret close-out: %d destroyed, %d outstanding", engagementID, report.Destroyed, report.Outstanding),
		Payload:      payload,
	}})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("record captured-secret closeout: commit: %w", err)
	}
	s.publishAll(written)
	return nil
}

var _ secretvault.Store = (*CapturedSecrets)(nil)
