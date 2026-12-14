package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tester-harness/internal/events"
	"tester-harness/internal/findings"
	"tester-harness/internal/outcome"
	"tester-harness/internal/sandbox"
)

type Engagement struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	Target        string          `json:"target"`
	TargetVersion string          `json:"target_version,omitempty"`
	Scope         json.RawMessage `json:"scope,omitempty"`
	RoleID        string          `json:"role_id,omitempty"`
	Status        string          `json:"status"`
	StartedAt     time.Time       `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	Notes         string          `json:"notes,omitempty"`
	TargetID      uuid.NullUUID   `json:"target_id,omitempty"`
	TargetName    string          `json:"target_name,omitempty"`

	AuthorizationID *int64 `json:"authorization_id,omitempty"`

	// Opsec is the engagement's opsec posture preset name, "" when none is set.
	Opsec string `json:"opsec,omitempty"`

	// CurrentRoEID is the signed Rules of Engagement in force, if any, and
	// CurrentSignoffID the operator signature that put it in force (nil when
	// it was attested).
	CurrentRoEID     *int64 `json:"current_roe_id,omitempty"`
	CurrentSignoffID *int64 `json:"current_signoff_id,omitempty"`

	// HeldAt is set while the operator holds the engagement: nothing new
	// that reaches the target starts until it is released.
	HeldAt     *time.Time `json:"held_at,omitempty"`
	HoldReason string     `json:"hold_reason,omitempty"`
	HeldBy     string     `json:"held_by,omitempty"`

	// authorizationScope and authorizationUntil bound what the engagement's
	// sessions may reach and until when; read with the attached authorization.
	authorizationScope *sandbox.TargetScope
	authorizationUntil *time.Time

	// httpCapture is the evidence clause of the RoE in force.
	httpCapture bool

	// BlockingCheckpointID is the agent's open blocking checkpoint, if any:
	// the engagement is held until the operator answers it.
	BlockingCheckpointID *int64 `json:"blocking_checkpoint_id,omitempty"`

	// Audited are the events written with a change to the engagement, for
	// the bus.
	Audited []events.ActivityEvent `json:"-"`
}

// BindState is the state a session bound to the engagement takes, without
// its scope (bind from the stored scope JSON).
func (e Engagement) BindState() sandbox.EngagementState {
	st := sandbox.EngagementState{
		Planned: e.Status == EngagementPlanned,
		Held:    e.HeldAt != nil, HoldReason: e.HoldReason,
		RoE: sandbox.RoERefOf(e.CurrentRoEID, e.CurrentSignoffID),
	}
	st.RoE.HTTPCapture = e.httpCapture
	if id := e.BlockingCheckpointID; id != nil {
		waiting := fmt.Sprintf("waiting for the operator's answer to checkpoint #%d", *id)
		if st.Held {
			waiting = st.HoldReason + "; and " + waiting
		}
		st.Held, st.HoldReason = true, waiting
	}
	if e.AuthorizationID != nil {
		st.Authorization = sandbox.AuthorizationRef{ID: *e.AuthorizationID, Scope: e.authorizationScope, ValidUntil: e.authorizationUntil}
	}
	return st
}

// TargetIDString returns the linked target id, or "" when none is linked.
func (e Engagement) TargetIDString() string {
	if !e.TargetID.Valid {
		return ""
	}
	return e.TargetID.UUID.String()
}

// Engagement lifecycle: planned (created, waiting for a signed RoE), then
// in_progress until finished as complete or aborted.
const (
	EngagementPlanned    = "planned"
	EngagementInProgress = "in_progress"
	EngagementAborted    = "aborted"
)

// ValidEngagementStatuses are the statuses an engagement can be finished with.
var ValidEngagementStatuses = []string{"in_progress", "complete", "aborted"}

// ErrEngagementFinished is returned for a change a finished engagement no
// longer accepts.
var ErrEngagementFinished = errors.New("is finished")

// ErrEngagementNotClosed is a recompute of an engagement that has not closed:
// its ledger is a product of a closed engagement's facts, and recomputing an
// open one would mint a row a later close must not inherit.
var ErrEngagementNotClosed = errors.New("is not closed")

func isValidEngagementStatus(s string) bool {
	for _, v := range ValidEngagementStatuses {
		if v == s {
			return true
		}
	}
	return false
}

type Engagements struct {
	pool     *Pool
	targets  *Targets
	outcomes *EngagementOutcomes
}

func NewEngagements(pool *Pool) *Engagements {
	if pool == nil {
		return nil
	}
	return &Engagements{pool: pool}
}

func (e *Engagements) SetTargets(t *Targets) {
	if e == nil {
		return
	}
	e.targets = t
}

// SetOutcomes makes aborts write the engagement's outcome ledger in the same
// transaction. The tool's finish path passes its store explicitly.
func (e *Engagements) SetOutcomes(s *EngagementOutcomes) {
	if e == nil {
		return
	}
	e.outcomes = s
}

const (
	engagementSelectColumns = `e.id, e.name, e.target, COALESCE(e.target_version, ''), e.scope, COALESCE(e.role_id, ''), e.status, e.started_at, e.finished_at, COALESCE(e.notes, ''), e.target_id, COALESCE(t.name, ''), e.authorization_id, e.opsec, e.current_roe_id, (SELECT r.signoff_id FROM harness.roe_documents r WHERE r.id = e.current_roe_id), ` +
		`COALESCE((SELECT r.document->'evidence'->>'http_capture' = 'true' FROM harness.roe_documents r WHERE r.id = e.current_roe_id), false), ` +
		`e.held_at, e.hold_reason, e.held_by, ` +
		`(SELECT a.scope FROM harness.authorizations a WHERE a.id = e.authorization_id), ` +
		`(SELECT a.valid_until FROM harness.authorizations a WHERE a.id = e.authorization_id), ` +
		`(SELECT min(c.id) FROM harness.operator_checkpoints c WHERE c.engagement_id = e.id AND c.blocking AND c.status = 'open')`
	engagementSelectFrom = `harness.engagements e LEFT JOIN harness.targets t ON t.id = e.target_id`
)

// engagementRow is scanEngagement for collect.
func engagementRow(row pgx.Row) (ob Engagement, err error) {
	err = scanEngagement(row, &ob)
	return ob, err
}

// scanEngagement reads an engagement row. An attached authorization's scope
// that does not parse fails the read: binding without it would lift the bound.
func scanEngagement(row pgx.Row, out *Engagement) error {
	var authScope []byte
	if err := row.Scan(
		&out.ID, &out.Name, &out.Target, &out.TargetVersion, &out.Scope,
		&out.RoleID, &out.Status, &out.StartedAt, &out.FinishedAt, &out.Notes,
		&out.TargetID, &out.TargetName, &out.AuthorizationID, &out.Opsec, &out.CurrentRoEID, &out.CurrentSignoffID,
		&out.httpCapture, &out.HeldAt, &out.HoldReason, &out.HeldBy, &authScope, &out.authorizationUntil, &out.BlockingCheckpointID,
	); err != nil {
		return err
	}
	out.authorizationScope = nil
	if authScope != nil {
		t, err := sandbox.ParseTargetScope(authScope)
		if err != nil {
			return fmt.Errorf("engagement %d: its authorization's scope: %w", out.ID, err)
		}
		out.authorizationScope = &t
	}
	return nil
}

func (e *Engagements) Start(ctx context.Context, in Engagement) (Engagement, error) {
	if e == nil {
		return Engagement{}, errors.New("engagements store: postgres not configured")
	}
	if e.targets == nil {
		return Engagement{}, errors.New("engagements store: targets dependency not wired (call SetTargets at bootstrap)")
	}
	if strings.TrimSpace(in.Name) == "" {
		return Engagement{}, errors.New("name is required")
	}

	var target Target
	switch {
	case in.TargetID.Valid:
		t, err := e.targets.Get(ctx, in.TargetID.UUID)
		if err != nil {
			return Engagement{}, fmt.Errorf("target_id %s: %w", in.TargetID.UUID, err)
		}
		if t.DeletedAt != nil {
			return Engagement{}, fmt.Errorf("target %s is soft-deleted", t.ID)
		}
		target = t
		in.Target = t.PrimaryIdentifier
	case strings.TrimSpace(in.Target) != "":
		t, err := e.targets.FindOrCreateByName(ctx, strings.TrimSpace(in.Target))
		if err != nil {
			return Engagement{}, fmt.Errorf("find-or-create target %q: %w", in.Target, err)
		}
		target = t
		in.Target = t.PrimaryIdentifier
		in.TargetID = uuid.NullUUID{UUID: t.ID, Valid: true}
	default:
		return Engagement{}, errors.New("target or target_id is required")
	}

	const q = `
		INSERT INTO harness.engagements
			(name, target, target_version, scope, role_id, status, notes, target_id, authorization_id, opsec)
		VALUES ($1, $2, $3, $4, $5, $10, $6, $7, $8, $9)
		RETURNING id, name, target, COALESCE(target_version, ''), scope, COALESCE(role_id, ''), status, started_at, finished_at, COALESCE(notes, ''), target_id, authorization_id, opsec, current_roe_id
	`
	status := EngagementInProgress
	if in.Status == EngagementPlanned {
		status = EngagementPlanned
	}
	var out Engagement
	row := e.pool.QueryRow(ctx, q,
		in.Name, in.Target, nullString(in.TargetVersion), nullJSON(in.Scope),
		nullString(in.RoleID), nullString(in.Notes), target.ID, in.AuthorizationID,
		normalizeOpsec(in.Opsec), status,
	)
	if err := row.Scan(
		&out.ID, &out.Name, &out.Target, &out.TargetVersion, &out.Scope,
		&out.RoleID, &out.Status, &out.StartedAt, &out.FinishedAt, &out.Notes,
		&out.TargetID, &out.AuthorizationID, &out.Opsec, &out.CurrentRoEID,
	); err != nil {
		return Engagement{}, fmt.Errorf("insert engagement: %w", err)
	}

	out.TargetName = target.Name
	return out, nil
}

// normalizeOpsec trims and lowercases a posture name. Validating it against
// the presets is the caller's job (the store doesn't know them).
func normalizeOpsec(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// SetOpsec sets an engagement's opsec posture and returns the previous one.
func (e *Engagements) SetOpsec(ctx context.Context, id int64, posture string) (previous string, err error) {
	if e == nil {
		return "", errors.New("engagements store: postgres not configured")
	}
	const q = `
		UPDATE harness.engagements n SET opsec = $2
		FROM harness.engagements o
		WHERE n.id = $1 AND o.id = n.id
		RETURNING o.opsec
	`
	err = e.pool.QueryRow(ctx, q, id, normalizeOpsec(posture)).Scan(&previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("set engagement opsec: %w", err)
	}
	return previous, nil
}

// OpsecFor returns the engagement's opsec posture and role id: the light
// lookup run before every gated tool call.
func (e *Engagements) OpsecFor(ctx context.Context, id int64) (opsec, roleID string, err error) {
	if e == nil {
		return "", "", errors.New("engagements store: postgres not configured")
	}
	err = e.pool.QueryRow(ctx, `SELECT opsec, COALESCE(role_id, '') FROM harness.engagements WHERE id = $1`, id).Scan(&opsec, &roleID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	return opsec, roleID, err
}

func (e *Engagements) Finish(ctx context.Context, id int64, status string, notes *string) (Engagement, error) {
	return e.finishWith(ctx, id, status, notes, nil)
}

// FinishWithOutcome finishes the engagement like Finish and writes its outcome
// ledger in the same transaction: the close and its record commit together.
// The outcome comes back for the event the caller publishes.
func (e *Engagements) FinishWithOutcome(ctx context.Context, id int64, status string, notes *string, outcomes *EngagementOutcomes) (Engagement, outcome.Outcome, error) {
	var written outcome.Outcome
	var hook finishHook
	if outcomes != nil {
		// The grid reads through the pool; read it before the transaction so
		// the close never waits on a second connection.
		coverage := outcomes.CoverageFor(ctx, id)
		hook = func(ctx context.Context, tx pgx.Tx, finished Engagement) error {
			o, err := outcomes.WriteTx(ctx, tx, finished, coverage)
			if err != nil {
				return err
			}
			written = o
			return nil
		}
	}
	eng, err := e.finishWith(ctx, id, status, notes, hook)
	if err != nil {
		return Engagement{}, outcome.Outcome{}, err
	}
	return eng, written, nil
}

// finishHook runs inside Finish's transaction, after the engagement is marked
// finished. Returning an error rolls the finish back.
type finishHook func(ctx context.Context, tx pgx.Tx, finished Engagement) error

func (e *Engagements) finishWith(ctx context.Context, id int64, status string, notes *string, hook finishHook) (Engagement, error) {
	if e == nil {
		return Engagement{}, errors.New("engagements store: postgres not configured")
	}
	if status == "" {
		status = "complete"
	}
	if !isValidEngagementStatus(status) {
		return Engagement{}, fmt.Errorf("invalid status %q (allowed: %s)", status, strings.Join(ValidEngagementStatuses, ", "))
	}

	setNotesClause := ""
	args := []any{status}
	if notes != nil {
		setNotesClause = `, notes = COALESCE(notes || E'\n\n', '') || $2`
		args = append(args, *notes)
	}
	args = append(args, id)

	q := fmt.Sprintf(`
		WITH updated AS (
			UPDATE harness.engagements
			SET status = $1, finished_at = now()%s
			WHERE id = $%d AND status <> 'aborted'
			RETURNING *
		)
		SELECT %s
		FROM updated e
		LEFT JOIN harness.targets t ON t.id = e.target_id
	`, setNotesClause, len(args), engagementSelectColumns)

	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return Engagement{}, fmt.Errorf("finish engagement %d: begin: %w", id, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var out Engagement
	err = scanEngagement(tx.QueryRow(ctx, q, args...), &out)
	if errors.Is(err, pgx.ErrNoRows) {
		// Nothing was updated: the engagement is aborted, missing, or the
		// status read that says which failed. Aborted is final: nothing
		// re-finishes it. A transient read error passes through, never
		// masquerading as a missing engagement.
		var cur string
		gerr := tx.QueryRow(ctx, `SELECT status FROM harness.engagements WHERE id = $1`, id).Scan(&cur)
		switch {
		case errors.Is(gerr, pgx.ErrNoRows):
			return Engagement{}, fmt.Errorf("engagement %d %w", id, ErrNotFound)
		case gerr != nil:
			return Engagement{}, fmt.Errorf("finish engagement %d: read status: %w", id, gerr)
		default:
			return Engagement{}, fmt.Errorf("engagement %d %w (status %s)", id, ErrEngagementFinished, cur)
		}
	}
	if err != nil {
		return Engagement{}, fmt.Errorf("finish engagement %d: %w", id, err)
	}
	if hook != nil {
		if err := hook(ctx, tx, out); err != nil {
			return Engagement{}, fmt.Errorf("finish engagement %d: %w", id, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Engagement{}, fmt.Errorf("finish engagement %d: commit: %w", id, err)
	}
	return out, nil
}

// SetAuthorization attaches an authorization to a planned or in-progress
// engagement whose scope it admits, and returns the engagement with the
// authorization it replaced (nil if none). The engagement is locked, so an
// RoE signed meanwhile is checked against one authorization or the other.
// SetAuthorization attaches an authorization to an engagement and returns
// the one it replaced. audit builds the events that record it, written in the
// same transaction; they come back on the engagement's Audited.
func (e *Engagements) SetAuthorization(ctx context.Context, id, authorizationID int64,
	audit func(previous *int64) []events.ActivityEvent) (Engagement, *int64, error) {
	if e == nil {
		return Engagement{}, nil, errors.New("engagements store: postgres not configured")
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return Engagement{}, nil, fmt.Errorf("begin set authorization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var (
		previous *int64
		status   string
		rawScope []byte
	)
	err = tx.QueryRow(ctx, `SELECT status, authorization_id, scope FROM harness.engagements WHERE id = $1 FOR UPDATE`, id).
		Scan(&status, &previous, &rawScope)
	if errors.Is(err, pgx.ErrNoRows) {
		return Engagement{}, nil, fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Engagement{}, nil, fmt.Errorf("lock engagement %d: %w", id, err)
	}
	if status != EngagementInProgress && status != EngagementPlanned {
		return Engagement{}, nil, fmt.Errorf("engagement %d %w (status %s)", id, ErrNotInProgress, status)
	}
	auth, err := loadAuthorization(ctx, tx, authorizationID)
	if err != nil {
		return Engagement{}, nil, err
	}
	var scope sandbox.Scope
	if len(rawScope) > 0 {
		if err := json.Unmarshal(rawScope, &scope); err != nil {
			return Engagement{}, nil, fmt.Errorf("engagement %d scope is unreadable: %w", id, err)
		}
	}
	if err := auth.Admits(scope, status == EngagementPlanned); err != nil {
		return Engagement{}, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE harness.engagements SET authorization_id = $2 WHERE id = $1`, id, authorizationID); err != nil {
		return Engagement{}, nil, fmt.Errorf("set engagement authorization: %w", err)
	}
	var written []events.ActivityEvent
	if audit != nil {
		if written, err = recordAudit(ctx, tx, audit(previous)); err != nil {
			return Engagement{}, nil, err
		}
	}
	out, err := getEngagement(ctx, tx, id)
	if err != nil {
		return Engagement{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Engagement{}, nil, fmt.Errorf("commit set authorization: %w", err)
	}
	out.Audited = written
	return out, previous, nil
}

// OpenUnderAuthorization lists the planned and in-progress engagements the
// authorization is attached to.
func (e *Engagements) OpenUnderAuthorization(ctx context.Context, authorizationID int64) ([]int64, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	return collect(ctx, e.pool, fmt.Sprintf("engagements under authorization %d", authorizationID), func(r pgx.Row) (id int64, err error) {
		err = r.Scan(&id)
		return id, err
	}, `SELECT id FROM harness.engagements
		WHERE authorization_id = $1 AND status IN ('planned', 'in_progress') ORDER BY id`, authorizationID)
}

func (e *Engagements) Get(ctx context.Context, id int64) (Engagement, error) {
	if e == nil {
		return Engagement{}, errors.New("engagements store: postgres not configured")
	}
	return getEngagement(ctx, e.pool, id)
}

// getEngagement reads engagement id from the pool or a transaction.
func getEngagement(ctx context.Context, q rowQuerier, id int64) (Engagement, error) {
	const sql = `
		SELECT ` + engagementSelectColumns + `
		FROM ` + engagementSelectFrom + `
		WHERE e.id = $1
	`
	var out Engagement
	err := scanEngagement(q.QueryRow(ctx, sql, id), &out)
	if errors.Is(err, pgx.ErrNoRows) {
		return Engagement{}, fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Engagement{}, fmt.Errorf("get engagement %d: %w", id, err)
	}
	return out, nil
}

func (e *Engagements) List(ctx context.Context, target, status string, targetID *uuid.UUID, limit, offset int) ([]Engagement, int, error) {
	if e == nil {
		return nil, 0, errors.New("engagements store: postgres not configured")
	}

	where := []string{}
	args := []any{}
	if strings.TrimSpace(target) != "" {
		args = append(args, target)
		where = append(where, fmt.Sprintf("e.target = $%d", len(args)))
	}
	if strings.TrimSpace(status) != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("e.status = $%d", len(args)))
	}
	if targetID != nil {
		args = append(args, *targetID)
		where = append(where, fmt.Sprintf("e.target_id = $%d", len(args)))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := e.pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM harness.engagements e"+whereSQL, args...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count engagements: %w", err)
	}

	q := `
		SELECT ` + engagementSelectColumns + `
		FROM ` + engagementSelectFrom + whereSQL + `
		ORDER BY e.started_at DESC`
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		q += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	out, err := collect(ctx, e.pool, "list engagements", engagementRow, q, args...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (e *Engagements) ListFindings(ctx context.Context, engagementID int64) ([]EngagementFinding, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	const q = `
		SELECT id, engagement_id, fingerprint, title, severity, COALESCE(evidence_grade, 'reported'), COALESCE(cwe, ''), created_at
		FROM harness.vulnerabilities
		WHERE engagement_id = $1
		ORDER BY created_at DESC, id DESC
	`
	return collect(ctx, e.pool, "list findings", func(r pgx.Row) (f EngagementFinding, err error) {
		err = r.Scan(&f.ID, &f.EngagementID, &f.Fingerprint, &f.Title, &f.Severity, &f.EvidenceGrade, &f.CWE, &f.CreatedAt)
		return f, err
	}, q, engagementID)
}

type RecordFindingInput struct {
	EngagementID  int64
	TargetID      uuid.NullUUID
	Title         string
	Severity      string
	CWE           string
	Fingerprint   string
	Evidence      map[string]any
	Confirmations []any

	Status                string
	EvidenceGrade         string
	Owner                 string
	CVSSVector            string
	CVSSScore             *float64
	ATTCKTechniqueID      string
	Remediation           string
	AcceptedRiskRationale string
	DueDate               *time.Time
	// RecordedByConn and RecordedByKey name the session and client key that
	// recorded the finding first; recording it again keeps them.
	RecordedByConn, RecordedByKey string
}

func (e *Engagements) RecordFinding(ctx context.Context, in RecordFindingInput) (int64, time.Time, error) {
	r, err := e.RecordFindingOutcome(ctx, in)
	return r.ID, r.CreatedAt, err
}

// RecordedFinding is what recording a finding did.
type RecordedFinding struct {
	ID        int64
	CreatedAt time.Time
	// Created is false when the engagement already had a finding with this
	// fingerprint: its confirmations were added to that one.
	Created bool
}

// RecordFindingOutcome records a finding once per (engagement, fingerprint).
// Recording the same fingerprint again adds its confirmations to the existing
// finding and keeps its title, severity and evidence; a different severity is
// noted on the finding's history.
func (e *Engagements) RecordFindingOutcome(ctx context.Context, in RecordFindingInput) (RecordedFinding, error) {
	if e == nil {
		return RecordedFinding{}, errors.New("engagements store: postgres not configured")
	}
	if strings.TrimSpace(in.Title) == "" {
		return RecordedFinding{}, errors.New("title is required")
	}
	if strings.TrimSpace(in.Fingerprint) == "" {
		return RecordedFinding{}, errors.New("fingerprint is required")
	}

	if !in.TargetID.Valid {
		return RecordedFinding{}, errors.New("target_id is required (active engagement has no resolved target)")
	}

	var evidenceJSON, confirmationsJSON []byte
	if len(in.Evidence) > 0 {
		if b, err := json.Marshal(in.Evidence); err == nil {
			evidenceJSON = b
		}
	}
	if len(in.Confirmations) > 0 {
		if b, err := json.Marshal(in.Confirmations); err == nil {
			confirmationsJSON = b
		}
	}

	status := in.Status
	if strings.TrimSpace(status) == "" {
		status = "open"
	}
	grade := strings.ToLower(strings.TrimSpace(in.EvidenceGrade))
	if grade == "" {
		grade = findings.GradeReported
	}
	if !findings.ValidEvidenceGrade(grade) {
		return RecordedFinding{}, fmt.Errorf("invalid evidence_grade %q (allowed: %s)", in.EvidenceGrade, strings.Join(findings.EvidenceGrades, ", "))
	}
	attckID, err := validateFindingFields(status, in.ATTCKTechniqueID, in.CVSSVector, in.CVSSScore, in.AcceptedRiskRationale)
	if err != nil {
		return RecordedFinding{}, err
	}

	const q = `
		INSERT INTO harness.vulnerabilities
			(engagement_id, target_id, fingerprint, title, severity, cwe, evidence, confirmations,
			 status, owner, cvss_vector, cvss_score, attck_technique_id, remediation,
			 accepted_risk_rationale, due_date, recorded_by_conn, recorded_by_key, evidence_grade)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8,
			 $9, NULLIF($10, ''), NULLIF($11, ''), $12, NULLIF($13, ''), NULLIF($14, ''),
			 NULLIF($15, ''), $16, NULLIF($17, ''), NULLIF($18, ''), $19)
		ON CONFLICT (engagement_id, fingerprint) DO UPDATE SET
			confirmations = COALESCE(vulnerabilities.confirmations, '[]'::jsonb) || COALESCE(EXCLUDED.confirmations, '[]'::jsonb),
			evidence_grade = CASE
				WHEN vulnerabilities.evidence_grade = 'verified' OR EXCLUDED.evidence_grade = 'verified' THEN 'verified'
				WHEN vulnerabilities.evidence_grade = 'correlated' OR EXCLUDED.evidence_grade = 'correlated' THEN 'correlated'
				WHEN vulnerabilities.evidence_grade = 'reported' OR EXCLUDED.evidence_grade = 'reported' THEN 'reported'
				ELSE 'not_established' END,
			updated_at = now()
		RETURNING id, created_at, xmax = 0, severity, status
	`
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return RecordedFinding{}, fmt.Errorf("insert finding: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var (
		r                     RecordedFinding
		storedSev, storedStat string
	)
	if err := tx.QueryRow(ctx, q,
		in.EngagementID, in.TargetID.UUID, in.Fingerprint, in.Title, in.Severity, in.CWE,
		nullJSON(evidenceJSON), nullJSON(confirmationsJSON),
		status, in.Owner, in.CVSSVector, in.CVSSScore, attckID, in.Remediation,
		in.AcceptedRiskRationale, in.DueDate, in.RecordedByConn, in.RecordedByKey, grade,
	).Scan(&r.ID, &r.CreatedAt, &r.Created, &storedSev, &storedStat); err != nil {
		return RecordedFinding{}, fmt.Errorf("insert finding: %w", err)
	}
	if r.Created {
		if err := inheritDismissal(ctx, tx, r.ID, in); err != nil {
			return RecordedFinding{}, err
		}
	}
	if !r.Created && !strings.EqualFold(storedSev, in.Severity) {
		if _, err := insertFindingEvent(ctx, tx, FindingEvent{FindingID: r.ID, EngagementID: in.EngagementID, Kind: FindingEventReRecorded,
			FromStatus: storedStat, ToStatus: storedStat, ActorKind: FindingActorRecord, Actor: "record",
			Note: fmt.Sprintf("re-recorded as %s; the recorded severity %s stands", in.Severity, storedSev)}); err != nil {
			return RecordedFinding{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return RecordedFinding{}, fmt.Errorf("insert finding: commit: %w", err)
	}
	return r, nil
}

// inheritDismissal carries a decision over to a newly recorded finding: when
// the most recent finding with the same fingerprint on the same target, in an
// earlier engagement, was set aside as a false positive or an accepted risk,
// the new one starts that way too, and its history names the source. A fix is
// never carried over: it has to be seen again.
func inheritDismissal(ctx context.Context, tx pgx.Tx, findingID int64, in RecordFindingInput) error {
	var srcID, srcEng int64
	var status, rationale string
	var signoffID *int64
	// The sign-off behind the source's status is on the event that set it.
	err := tx.QueryRow(ctx, `
		SELECT v.id, v.engagement_id, v.status, COALESCE(v.accepted_risk_rationale, ''),
			(SELECT ev.signoff_id FROM harness.finding_events ev
			  WHERE ev.finding_id = v.id AND ev.to_status = v.status AND ev.kind IN ('status_changed', 'inherited')
			  ORDER BY ev.id DESC LIMIT 1)
		FROM harness.vulnerabilities v
		WHERE v.target_id = $1 AND v.fingerprint = $2 AND v.engagement_id <> $3
		ORDER BY v.updated_at DESC, v.id DESC LIMIT 1`, in.TargetID.UUID, in.Fingerprint, in.EngagementID).
		Scan(&srcID, &srcEng, &status, &rationale, &signoffID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !findings.Dismissed(status)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up an earlier decision: %w", err)
	}
	note := fmt.Sprintf("carried over from finding #%d of engagement #%d", srcID, srcEng)
	if _, err := tx.Exec(ctx, `UPDATE harness.vulnerabilities SET status = $2,
		accepted_risk_rationale = CASE WHEN $2 = 'accepted_risk' THEN $3 ELSE accepted_risk_rationale END WHERE id = $1`,
		findingID, status, note+": "+rationale); err != nil {
		return fmt.Errorf("inherit %s: %w", status, err)
	}
	_, err = insertFindingEvent(ctx, tx, FindingEvent{FindingID: findingID, EngagementID: in.EngagementID, Kind: FindingEventInherited,
		FromStatus: findings.Open, ToStatus: status, ActorKind: FindingActorRecord, Actor: "record", Note: note,
		SignoffID: signoffID, SourceFindingID: &srcID})
	return err
}

type EngagementFinding struct {
	ID            int64     `json:"id"`
	EngagementID  int64     `json:"engagement_id"`
	Fingerprint   string    `json:"fingerprint"`
	Title         string    `json:"title"`
	Severity      string    `json:"severity"`
	EvidenceGrade string    `json:"evidence_grade"`
	CWE           string    `json:"cwe,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	Pinned        bool      `json:"pinned"`
}

func (e *Engagements) History(ctx context.Context, target string, limit int) ([]Engagement, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	q := `
		SELECT ` + engagementSelectColumns + `
		FROM ` + engagementSelectFrom + `
		WHERE e.target = $1
		ORDER BY e.started_at DESC
	`
	args := []any{target}
	if limit > 0 {
		q += " LIMIT $2"
		args = append(args, limit)
	}
	return collect(ctx, e.pool, "history", engagementRow, q, args...)
}

func (e *Engagements) LinkFindings(ctx context.Context, engagementID, fromFindingID, toFindingID int64, relation, notes string) (int64, error) {
	if e == nil {
		return 0, errors.New("engagements store: postgres not configured")
	}
	relation = strings.TrimSpace(relation)
	if relation == "" {
		return 0, errors.New("relation is required")
	}

	const checkQ = `
		SELECT
			(SELECT COUNT(*) FROM harness.vulnerabilities WHERE id = $1 AND engagement_id = $3) +
			(SELECT COUNT(*) FROM harness.vulnerabilities WHERE id = $2 AND engagement_id = $3)
	`
	var matched int
	if err := e.pool.QueryRow(ctx, checkQ, fromFindingID, toFindingID, engagementID).Scan(&matched); err != nil {
		return 0, fmt.Errorf("validate findings: %w", err)
	}
	if matched != 2 {
		return 0, fmt.Errorf("both findings (%d, %d) must exist in engagement %d", fromFindingID, toFindingID, engagementID)
	}

	const insertQ = `
		INSERT INTO harness.kill_chain_edges
			(engagement_id, from_finding_id, to_finding_id, relation, notes)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id
	`
	var id int64
	if err := e.pool.QueryRow(ctx, insertQ, engagementID, fromFindingID, toFindingID, relation, nullString(notes)).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert edge: %w", err)
	}
	return id, nil
}

func nullJSON(j json.RawMessage) any {
	if len(j) == 0 || string(j) == "null" {
		return nil
	}
	return j
}

type KillChainEdge struct {
	ID            int64  `json:"id"`
	EngagementID  int64  `json:"engagement_id"`
	FromFindingID int64  `json:"from_finding_id"`
	ToFindingID   int64  `json:"to_finding_id"`
	Relation      string `json:"relation"`
	Notes         string `json:"notes,omitempty"`
}

func (e *Engagements) ListKillChainEdges(ctx context.Context, engagementID int64) ([]KillChainEdge, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	return collect(ctx, e.pool, "list kill chain edges", func(r pgx.Row) (k KillChainEdge, err error) {
		err = r.Scan(&k.ID, &k.EngagementID, &k.FromFindingID, &k.ToFindingID, &k.Relation, &k.Notes)
		return k, err
	}, `
		SELECT id, engagement_id, from_finding_id, to_finding_id, relation, COALESCE(notes, '')
		FROM harness.kill_chain_edges
		WHERE engagement_id = $1
		ORDER BY id`, engagementID)
}
