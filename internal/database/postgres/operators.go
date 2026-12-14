package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"tester-harness/internal/events"

	"github.com/jackc/pgx/v5"
)

var errUnconfiguredOperators = errors.New("operators store: postgres not configured")

// operatorHandle is a lowercase slug — what a sign-off's `operator` field
// resolves to.
var operatorHandle = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Operators is the registry of the humans who approve actions and the public
// keys that speak for them. Keys are never deleted, only revoked, so a sign-off
// made under an old key stays verifiable.
type Operators struct {
	pool    *Pool
	publish func(events.ActivityEvent)
}

// SetAudit makes every change to who may sign (an operator created or
// disabled, a key enrolled or revoked) write its record in the change's own
// transaction, and publish it after commit: a change whose record cannot be
// written does not happen. Call it before the store is used.
func (s *Operators) SetAudit(publish func(events.ActivityEvent)) {
	if s != nil {
		s.publish = publish
	}
}

// change runs write in a transaction and, when audited, writes the record it
// returns there too.
func (s *Operators) change(ctx context.Context, write func(pgx.Tx) (*events.ActivityEvent, error)) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin operator change: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ev, err := write(tx)
	if err != nil {
		return err
	}
	var written []events.ActivityEvent
	if ev != nil && s.publish != nil {
		ev.Source, ev.Status = events.SourceOperator, events.StatusCompleted
		if written, err = recordAudit(ctx, tx, []events.ActivityEvent{*ev}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit operator change: %w", err)
	}
	for _, ev := range written {
		s.publish(ev)
	}
	return nil
}

// NewOperators returns a store over pool, or nil when pool is nil.
func NewOperators(pool *Pool) *Operators {
	if pool == nil {
		return nil
	}
	return &Operators{pool: pool}
}

// Operator is a registered approver. Keys is populated by Get and List.
type Operator struct {
	ID          int64         `json:"id"`
	Handle      string        `json:"handle"`
	DisplayName string        `json:"display_name,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	DisabledAt  *time.Time    `json:"disabled_at,omitempty"`
	Keys        []OperatorKey `json:"keys"`
}

// Enabled reports whether the operator may still sign new statements.
func (o Operator) Enabled() bool { return o.DisabledAt == nil }

// OperatorKey is one public key enrolled for an operator.
type OperatorKey struct {
	ID               int64      `json:"id"`
	OperatorID       int64      `json:"operator_id"`
	Alg              string     `json:"alg"`
	PublicKey        []byte     `json:"public_key"`
	KeyID            string     `json:"key_id"`
	Label            string     `json:"label,omitempty"`
	EnrolledAt       time.Time  `json:"enrolled_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokeReason     string     `json:"revoke_reason,omitempty"`
	CompromisedSince *time.Time `json:"compromised_since,omitempty"`
}

// Active reports whether the key may still sign new statements.
func (k OperatorKey) Active() bool { return k.RevokedAt == nil }

const (
	operatorColumns    = `id, handle, COALESCE(display_name, ''), created_at, disabled_at`
	operatorKeyColumns = `id, operator_id, alg, public_key, key_id, COALESCE(label, ''), enrolled_at, revoked_at, COALESCE(revoke_reason, ''), compromised_since`
)

// Create registers an operator. handle must be a lowercase slug and is unique.
func (s *Operators) Create(ctx context.Context, handle, displayName string) (Operator, error) {
	if s == nil {
		return Operator{}, errUnconfiguredOperators
	}
	handle = strings.TrimSpace(handle)
	if !operatorHandle.MatchString(handle) {
		return Operator{}, fmt.Errorf("operator handle %q must be 1-64 of a-z 0-9 . _ - and start with a letter or digit", handle)
	}
	var op Operator
	err := s.change(ctx, func(tx pgx.Tx) (*events.ActivityEvent, error) {
		var err error
		op, err = scanOperator(tx.QueryRow(ctx, `
			INSERT INTO harness.operators (handle, display_name)
			VALUES ($1, $2)
			ON CONFLICT (handle) DO NOTHING
			RETURNING `+operatorColumns, handle, strings.TrimSpace(displayName)))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("operator %q already exists", handle)
		}
		if err != nil {
			return nil, fmt.Errorf("create operator: %w", err)
		}
		return &events.ActivityEvent{Type: events.TypeOperatorCreated, Title: "Operator " + op.Handle + " created",
			Payload: map[string]any{events.PayloadHandle: op.Handle}}, nil
	})
	if err != nil {
		return Operator{}, err
	}
	op.Keys = []OperatorKey{}
	return op, nil
}

// Get returns an operator and its keys.
func (s *Operators) Get(ctx context.Context, id int64) (Operator, error) {
	if s == nil {
		return Operator{}, errUnconfiguredOperators
	}
	op, err := scanOperator(s.pool.QueryRow(ctx, `SELECT `+operatorColumns+` FROM harness.operators WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Operator{}, fmt.Errorf("operator %d %w", id, ErrNotFound)
		}
		return Operator{}, fmt.Errorf("get operator %d: %w", id, err)
	}
	if op.Keys, err = s.keysFor(ctx, op.ID); err != nil {
		return Operator{}, err
	}
	return op, nil
}

// List returns every operator with its keys, ordered by handle.
func (s *Operators) List(ctx context.Context) ([]Operator, error) {
	if s == nil {
		return nil, errUnconfiguredOperators
	}
	out, err := collect(ctx, s.pool, "list operators", scanOperator, `SELECT `+operatorColumns+` FROM harness.operators ORDER BY handle`)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Keys, err = s.keysFor(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Disable marks an operator unable to sign new statements. Their earlier
// sign-offs still load and verify.
func (s *Operators) Disable(ctx context.Context, id int64) error {
	if s == nil {
		return errUnconfiguredOperators
	}
	disabled := false
	err := s.change(ctx, func(tx pgx.Tx) (*events.ActivityEvent, error) {
		var handle string
		err := tx.QueryRow(ctx, `UPDATE harness.operators SET disabled_at = now() WHERE id = $1 AND disabled_at IS NULL
			RETURNING handle`, id).Scan(&handle)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("disable operator %d: %w", id, err)
		}
		disabled = true
		return &events.ActivityEvent{Type: events.TypeOperatorDisabled, Title: "Operator " + handle + " disabled",
			Payload: map[string]any{events.PayloadHandle: handle}}, nil
	})
	if err != nil || disabled {
		return err
	}
	// Either no such operator, or already disabled; distinguish for the caller.
	_, err = s.Get(ctx, id)
	return err
}

// EnrolKey adds an enrolled public key to an operator. keyID is the caller's
// attest.KeyID of publicKey (the store does not depend on the signing package);
// checking the proof of possession is the caller's responsibility, and proof,
// the signed envelope it checked, is kept so the binding can be checked
// offline. The key_id is unique, so a key cannot be enrolled twice.
func (s *Operators) EnrolKey(ctx context.Context, operatorID int64, alg string, publicKey []byte, keyID, label string, proof json.RawMessage) (OperatorKey, error) {
	if s == nil {
		return OperatorKey{}, errUnconfiguredOperators
	}
	if alg != "ed25519" {
		return OperatorKey{}, fmt.Errorf("unsupported key algorithm %q (only ed25519)", alg)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return OperatorKey{}, fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(publicKey))
	}
	if strings.TrimSpace(keyID) == "" {
		return OperatorKey{}, errors.New("key_id is required")
	}
	var key OperatorKey
	err := s.change(ctx, func(tx pgx.Tx) (*events.ActivityEvent, error) {
		var err error
		key, err = scanOperatorKey(tx.QueryRow(ctx, `
			INSERT INTO harness.operator_keys (operator_id, alg, public_key, key_id, label, enrol_envelope)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (key_id) DO NOTHING
			RETURNING `+operatorKeyColumns, operatorID, alg, publicKey, keyID, strings.TrimSpace(label), proof))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("key %s is already enrolled", keyID)
		}
		if err != nil {
			return nil, fmt.Errorf("enrol key: %w", err)
		}
		return &events.ActivityEvent{Type: events.TypeOperatorKeyEnrolled, Title: "Operator key " + keyID + " enrolled",
			Payload: map[string]any{events.PayloadKeyID: keyID, events.PayloadLabel: key.Label}}, nil
	})
	if err != nil {
		return OperatorKey{}, err
	}
	return key, nil
}

// RevokeKey revokes a key by its key_id. An already-revoked or unknown key is
// reported as not found.
func (s *Operators) RevokeKey(ctx context.Context, keyID, reason string, compromisedSince *time.Time) error {
	if s == nil {
		return errUnconfiguredOperators
	}
	return s.change(ctx, func(tx pgx.Tx) (*events.ActivityEvent, error) {
		tag, err := tx.Exec(ctx, `
			UPDATE harness.operator_keys
			SET revoked_at = now(), revoke_reason = $2, compromised_since = $3
			WHERE key_id = $1 AND revoked_at IS NULL`,
			keyID, strings.TrimSpace(reason), compromisedSince)
		if err != nil {
			return nil, fmt.Errorf("revoke key %s: %w", keyID, err)
		}
		if tag.RowsAffected() == 0 {
			return nil, fmt.Errorf("active key %s %w", keyID, ErrNotFound)
		}
		return &events.ActivityEvent{Type: events.TypeOperatorKeyRevoked, Title: "Operator key " + keyID + " revoked",
			Payload: map[string]any{events.PayloadKeyID: keyID, events.PayloadReason: strings.TrimSpace(reason)}}, nil
	})
}

// ResolveKey returns the active key and its enabled operator for keyID, for
// verifying a new sign-off. A revoked key or a disabled operator does not
// resolve (ErrNotFound), so neither can authorise new actions.
func (s *Operators) ResolveKey(ctx context.Context, keyID string) (OperatorKey, Operator, error) {
	if s == nil {
		return OperatorKey{}, Operator{}, errUnconfiguredOperators
	}
	return resolveKey(ctx, s.pool, keyID, "")
}

// resolveKey is ResolveKey over q. lock is "" or " FOR SHARE": inside a
// transaction, FOR SHARE holds the key and operator rows so a concurrent
// revoke or disable waits until the verified sign-off has committed.
func resolveKey(ctx context.Context, q rowQuerier, keyID, lock string) (OperatorKey, Operator, error) {
	key, err := scanOperatorKey(q.QueryRow(ctx, `
		SELECT `+operatorKeyColumns+`
		FROM harness.operator_keys
		WHERE key_id = $1 AND revoked_at IS NULL`+lock, keyID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OperatorKey{}, Operator{}, fmt.Errorf("active key %s %w", keyID, ErrNotFound)
		}
		return OperatorKey{}, Operator{}, fmt.Errorf("resolve key %s: %w", keyID, err)
	}
	op, err := scanOperator(q.QueryRow(ctx, `SELECT `+operatorColumns+` FROM harness.operators WHERE id = $1`+lock, key.OperatorID))
	if err != nil {
		return OperatorKey{}, Operator{}, fmt.Errorf("resolve operator of key %s: %w", keyID, err)
	}
	if !op.Enabled() {
		return OperatorKey{}, Operator{}, fmt.Errorf("active key %s %w", keyID, ErrNotFound)
	}
	return key, op, nil
}

func (s *Operators) keysFor(ctx context.Context, operatorID int64) ([]OperatorKey, error) {
	return collect(ctx, s.pool, "list operator keys", scanOperatorKey,
		`SELECT `+operatorKeyColumns+` FROM harness.operator_keys WHERE operator_id = $1 ORDER BY enrolled_at, id`, operatorID)
}

func scanOperator(row pgx.Row) (Operator, error) {
	var o Operator
	if err := row.Scan(&o.ID, &o.Handle, &o.DisplayName, &o.CreatedAt, &o.DisabledAt); err != nil {
		return Operator{}, err
	}
	return o, nil
}

func scanOperatorKey(row pgx.Row) (OperatorKey, error) {
	var k OperatorKey
	if err := row.Scan(&k.ID, &k.OperatorID, &k.Alg, &k.PublicKey, &k.KeyID, &k.Label, &k.EnrolledAt, &k.RevokedAt, &k.RevokeReason, &k.CompromisedSince); err != nil {
		return OperatorKey{}, err
	}
	return k, nil
}
