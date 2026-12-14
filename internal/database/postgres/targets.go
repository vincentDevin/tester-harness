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
	"github.com/jackc/pgx/v5/pgconn"
)

type Target struct {
	ID                uuid.UUID
	Name              string
	Kind              string
	PrimaryIdentifier string
	Metadata          json.RawMessage
	ParentTargetID    uuid.NullUUID
	Tags              json.RawMessage
	CreatedAt         time.Time
	UpdatedAt         time.Time
	DeletedAt         *time.Time
}

var ValidTargetKinds = []string{"host", "domain", "org", "app", "endpoint"}

func isValidTargetKind(s string) bool {
	for _, v := range ValidTargetKinds {
		if v == s {
			return true
		}
	}
	return false
}

type Targets struct {
	pool *Pool
}

func NewTargets(pool *Pool) *Targets {
	if pool == nil {
		return nil
	}
	return &Targets{pool: pool}
}

type CreateTargetInput struct {
	Name              string
	Kind              string
	PrimaryIdentifier string
	Metadata          json.RawMessage
	Tags              json.RawMessage
	ParentTargetID    uuid.NullUUID
}

type UpdateTargetInput struct {
	Name           *string
	Metadata       json.RawMessage
	Tags           json.RawMessage
	ParentTargetID *uuid.NullUUID
}

type TargetFilter struct {
	Kind           string
	ParentID       string
	Search         string
	IncludeDeleted bool
	Limit          int
	Offset         int
}

func (t *Targets) Get(ctx context.Context, id uuid.UUID) (Target, error) {
	if t == nil {
		return Target{}, errors.New("targets store: postgres not configured")
	}
	const q = `
		SELECT id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
		FROM harness.targets
		WHERE id = $1
	`
	var out Target
	err := t.pool.QueryRow(ctx, q, id).Scan(
		&out.ID, &out.Name, &out.Kind, &out.PrimaryIdentifier,
		&out.Metadata, &out.ParentTargetID, &out.Tags,
		&out.CreatedAt, &out.UpdatedAt, &out.DeletedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, fmt.Errorf("target %s %w", id, ErrNotFound)
	}
	if err != nil {
		return Target{}, fmt.Errorf("get target %s: %w", id, err)
	}
	return out, nil
}

func (t *Targets) Create(ctx context.Context, in CreateTargetInput) (Target, error) {
	if t == nil {
		return Target{}, errors.New("targets store: postgres not configured")
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Kind = strings.TrimSpace(in.Kind)
	in.PrimaryIdentifier = strings.TrimSpace(in.PrimaryIdentifier)
	if in.Name == "" {
		return Target{}, errors.New("name is required")
	}
	if !isValidTargetKind(in.Kind) {
		return Target{}, fmt.Errorf("invalid kind %q (allowed: %s)", in.Kind, strings.Join(ValidTargetKinds, ", "))
	}
	if in.PrimaryIdentifier == "" {
		return Target{}, errors.New("primary_identifier is required")
	}
	if in.ParentTargetID.Valid {
		if err := t.assertActiveParent(ctx, in.ParentTargetID.UUID); err != nil {
			return Target{}, err
		}
	}

	const q = `
		INSERT INTO harness.targets
			(name, kind, primary_identifier, metadata, tags, parent_target_id)
		VALUES ($1, $2, $3, COALESCE($4, '{}'::jsonb), COALESCE($5, '[]'::jsonb), $6)
		RETURNING id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
	`
	var out Target
	err := t.pool.QueryRow(ctx, q,
		in.Name, in.Kind, in.PrimaryIdentifier,
		nullJSON(in.Metadata), nullJSON(in.Tags),
		nullableUUID(in.ParentTargetID),
	).Scan(
		&out.ID, &out.Name, &out.Kind, &out.PrimaryIdentifier,
		&out.Metadata, &out.ParentTargetID, &out.Tags,
		&out.CreatedAt, &out.UpdatedAt, &out.DeletedAt,
	)
	if err != nil {

		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Target{}, fmt.Errorf("a target with primary_identifier %q already exists", in.PrimaryIdentifier)
		}
		return Target{}, fmt.Errorf("insert target: %w", err)
	}
	return out, nil
}

func (t *Targets) Update(ctx context.Context, id uuid.UUID, in UpdateTargetInput) (Target, error) {
	if t == nil {
		return Target{}, errors.New("targets store: postgres not configured")
	}
	if in.ParentTargetID != nil && in.ParentTargetID.Valid {

		if in.ParentTargetID.UUID == id {
			return Target{}, errors.New("a target cannot be its own parent")
		}
		if err := t.assertActiveParent(ctx, in.ParentTargetID.UUID); err != nil {
			return Target{}, err
		}
	}

	sets := []string{}
	args := []any{}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return Target{}, errors.New("name cannot be empty")
		}
		args = append(args, name)
		sets = append(sets, fmt.Sprintf("name = $%d", len(args)))
	}
	if in.Metadata != nil {
		args = append(args, nullJSON(in.Metadata))
		sets = append(sets, fmt.Sprintf("metadata = COALESCE($%d::jsonb, metadata)", len(args)))
	}
	if in.Tags != nil {
		args = append(args, nullJSON(in.Tags))
		sets = append(sets, fmt.Sprintf("tags = COALESCE($%d::jsonb, tags)", len(args)))
	}
	if in.ParentTargetID != nil {

		args = append(args, nullableUUID(*in.ParentTargetID))
		sets = append(sets, fmt.Sprintf("parent_target_id = $%d", len(args)))
	}
	if len(sets) == 0 {

		return t.Get(ctx, id)
	}
	sets = append(sets, "updated_at = now()")
	args = append(args, id)

	q := fmt.Sprintf(`
		UPDATE harness.targets
		SET %s
		WHERE id = $%d AND deleted_at IS NULL
		RETURNING id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
	`, strings.Join(sets, ", "), len(args))

	var out Target
	err := t.pool.QueryRow(ctx, q, args...).Scan(
		&out.ID, &out.Name, &out.Kind, &out.PrimaryIdentifier,
		&out.Metadata, &out.ParentTargetID, &out.Tags,
		&out.CreatedAt, &out.UpdatedAt, &out.DeletedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Target{}, fmt.Errorf("target %s %w", id, ErrNotFound)
	}
	if err != nil {
		return Target{}, fmt.Errorf("update target %s: %w", id, err)
	}
	return out, nil
}

func (t *Targets) SoftDelete(ctx context.Context, id uuid.UUID) error {
	if t == nil {
		return errors.New("targets store: postgres not configured")
	}
	cmd, err := t.pool.Exec(ctx, `
		UPDATE harness.targets
		SET deleted_at = now(), updated_at = now()
		WHERE id = $1 AND deleted_at IS NULL
	`, id)
	if err != nil {
		return fmt.Errorf("soft-delete target %s: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("target %s %w", id, ErrNotFound)
	}
	return nil
}

func (t *Targets) List(ctx context.Context, filter TargetFilter) ([]Target, int, error) {
	if t == nil {
		return nil, 0, errors.New("targets store: postgres not configured")
	}

	where := []string{}
	args := []any{}
	if !filter.IncludeDeleted {
		where = append(where, "deleted_at IS NULL")
	}
	if k := strings.TrimSpace(filter.Kind); k != "" {
		args = append(args, k)
		where = append(where, fmt.Sprintf("kind = $%d", len(args)))
	}
	switch strings.ToLower(strings.TrimSpace(filter.ParentID)) {
	case "":

	case "null":
		where = append(where, "parent_target_id IS NULL")
	default:
		pid, err := uuid.Parse(filter.ParentID)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid parent_id: %w", err)
		}
		args = append(args, pid)
		where = append(where, fmt.Sprintf("parent_target_id = $%d", len(args)))
	}
	if s := strings.TrimSpace(filter.Search); s != "" {
		args = append(args, "%"+s+"%")
		where = append(where, fmt.Sprintf("(name ILIKE $%d OR primary_identifier ILIKE $%d)", len(args), len(args)))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := t.pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM harness.targets"+whereSQL, args...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count targets: %w", err)
	}

	q := `
		SELECT id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
		FROM harness.targets` + whereSQL + `
		ORDER BY created_at DESC, id DESC`
	if filter.Limit > 0 {
		args = append(args, filter.Limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if filter.Offset > 0 {
		args = append(args, filter.Offset)
		q += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	out, err := collect(ctx, t.pool, "list targets", func(r pgx.Row) (ob Target, err error) {
		err = r.Scan(
			&ob.ID, &ob.Name, &ob.Kind, &ob.PrimaryIdentifier,
			&ob.Metadata, &ob.ParentTargetID, &ob.Tags,
			&ob.CreatedAt, &ob.UpdatedAt, &ob.DeletedAt,
		)
		return ob, err
	}, q, args...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (t *Targets) GetByPrimaryIdentifier(ctx context.Context, ident string) (Target, error) {
	if t == nil {
		return Target{}, errors.New("targets store: postgres not configured")
	}
	ident = strings.TrimSpace(ident)
	if ident == "" {
		return Target{}, errors.New("primary_identifier is required")
	}
	const q = `
		SELECT id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
		FROM harness.targets
		WHERE primary_identifier = $1 AND deleted_at IS NULL
		LIMIT 1
	`
	var out Target
	err := t.pool.QueryRow(ctx, q, ident).Scan(
		&out.ID, &out.Name, &out.Kind, &out.PrimaryIdentifier,
		&out.Metadata, &out.ParentTargetID, &out.Tags,
		&out.CreatedAt, &out.UpdatedAt, &out.DeletedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {

		return Target{}, fmt.Errorf("target with primary_identifier %q not found: %w", ident, err)
	}
	if err != nil {
		return Target{}, fmt.Errorf("get target by identifier: %w", err)
	}
	return out, nil
}

func (t *Targets) FindOrCreateByName(ctx context.Context, name string) (Target, error) {
	if t == nil {
		return Target{}, errors.New("targets store: postgres not configured")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Target{}, errors.New("name is required")
	}

	existing, err := t.GetByPrimaryIdentifier(ctx, name)
	if err == nil {
		return existing, nil
	}

	if !errors.Is(err, pgx.ErrNoRows) {
		return Target{}, err
	}

	const q = `
		INSERT INTO harness.targets (name, kind, primary_identifier)
		VALUES ($1, 'host', $1)
		ON CONFLICT (primary_identifier) WHERE deleted_at IS NULL
		DO NOTHING
		RETURNING id, name, kind, primary_identifier, metadata, parent_target_id, tags, created_at, updated_at, deleted_at
	`
	var out Target
	err = t.pool.QueryRow(ctx, q, name).Scan(
		&out.ID, &out.Name, &out.Kind, &out.PrimaryIdentifier,
		&out.Metadata, &out.ParentTargetID, &out.Tags,
		&out.CreatedAt, &out.UpdatedAt, &out.DeletedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {

		return t.GetByPrimaryIdentifier(ctx, name)
	}
	if err != nil {
		return Target{}, fmt.Errorf("find-or-create target %q: %w", name, err)
	}
	return out, nil
}

func (t *Targets) MaxFindingCreatedAt(ctx context.Context, id uuid.UUID) (time.Time, error) {
	if t == nil {
		return time.Time{}, errors.New("targets store: postgres not configured")
	}
	var out *time.Time
	if err := t.pool.QueryRow(ctx,
		`SELECT MAX(created_at) FROM harness.vulnerabilities WHERE target_id = $1`, id,
	).Scan(&out); err != nil {
		return time.Time{}, fmt.Errorf("max finding created_at for target %s: %w", id, err)
	}
	if out == nil {
		return time.Time{}, nil
	}
	return *out, nil
}

func (t *Targets) assertActiveParent(ctx context.Context, parentID uuid.UUID) error {
	var exists bool
	err := t.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM harness.targets WHERE id = $1 AND deleted_at IS NULL)`,
		parentID,
	).Scan(&exists)
	if err != nil {
		return fmt.Errorf("check parent target: %w", err)
	}
	if !exists {
		return fmt.Errorf("parent target %s %w or soft-deleted", parentID, ErrNotFound)
	}
	return nil
}

func nullableUUID(u uuid.NullUUID) any {
	if !u.Valid {
		return nil
	}
	return u.UUID
}
