package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
)

// signoffSkew bounds the distance between a statement's issued_at and the
// server's clock at sign-off.
const signoffSkew = 10 * time.Minute

var (
	// ErrSignoffRefused is a sign-off that does not verify: a bad signature, an
	// unknown, revoked or disabled identity, a statement for something else, or
	// a broken chain anchor.
	ErrSignoffRefused = errors.New("sign-off refused")
	// ErrSignoffStale is a statement that no longer matches what is being
	// signed (it changed after the statement was prepared), or one outside the
	// time window. Prepare and sign again.
	ErrSignoffStale = errors.New("sign-off is stale")
)

// PreparedSignoff is a statement to sign, with the exact bytes to sign.
type PreparedSignoff struct {
	Statement attest.Statement
	Canonical []byte
	SHA256    string
	Summary   string
}

// statementRequest is what a prepared statement says, before it is anchored.
type statementRequest struct {
	Operator     string
	KeyID        string
	Attestation  string
	Kind         string
	EngagementID int64
	Subject      any
	At           time.Time
}

// prepareStatement resolves the operator's active key, anchors the statement
// to the newest sealed audit row read through q, and returns its canonical
// bytes. It stores nothing.
func prepareStatement(ctx context.Context, q rowQuerier, ops *Operators, r statementRequest) (PreparedSignoff, error) {
	r.Attestation = strings.TrimSpace(r.Attestation)
	if r.Attestation == "" {
		return PreparedSignoff{}, fmt.Errorf("%w: a sign-off needs an attestation", ErrSignoffRefused)
	}
	if r.At.IsZero() {
		r.At = time.Now()
	}
	key, op, err := ops.ResolveKey(ctx, r.KeyID)
	if err != nil {
		return PreparedSignoff{}, fmt.Errorf("%w: %w", ErrSignoffRefused, err)
	}
	if op.Handle != strings.TrimSpace(r.Operator) {
		return PreparedSignoff{}, fmt.Errorf("%w: key %s does not belong to operator %q", ErrSignoffRefused, r.KeyID, r.Operator)
	}
	anchor, err := newestChainAnchor(ctx, q)
	if err != nil {
		return PreparedSignoff{}, err
	}
	subject, err := json.Marshal(r.Subject)
	if err != nil {
		return PreparedSignoff{}, err
	}
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: r.Kind, Operator: op.Handle, KeyID: key.KeyID,
		EngagementID: r.EngagementID, Subject: subject, Attestation: r.Attestation,
		ChainHead: anchor.Hash, ChainRowID: anchor.RowID, IssuedAt: r.At.UTC().Format(time.RFC3339),
	}
	canon, err := stmt.Canonical()
	if err != nil {
		return PreparedSignoff{}, err
	}
	sum := sha256.Sum256(canon)
	return PreparedSignoff{Statement: stmt, Canonical: canon, SHA256: hex.EncodeToString(sum[:])}, nil
}

// verifiedSignoff is an envelope that passed every check, ready to store.
type verifiedSignoff struct {
	statement attest.Statement
	payload   []byte
	operator  Operator
	key       OperatorKey
}

// verifySignoff checks an operator's signed statement of the given kind
// against what is being signed (want, recomputed by the caller inside tx), the
// operator registry and the audit chain. The key and operator rows are read
// FOR SHARE, so a concurrent revoke or disable orders after the sign-off.
func verifySignoff[S comparable](ctx context.Context, tx pgx.Tx, env attest.Envelope, kind string, engagementID int64, want S, at time.Time) (verifiedSignoff, error) {
	refuse := func(format string, args ...any) (verifiedSignoff, error) {
		return verifiedSignoff{}, fmt.Errorf("%w: %s", ErrSignoffRefused, fmt.Sprintf(format, args...))
	}
	if len(env.Signatures) != 1 {
		return refuse("a sign-off carries exactly one signature, got %d", len(env.Signatures))
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return refuse("payload is not base64")
	}
	stmt, err := attest.ParseStatement(payload)
	if err != nil {
		return refuse("%v", err)
	}
	if stmt.KeyID != env.Signatures[0].KeyID {
		return refuse("the statement names key %s but is signed by %s", stmt.KeyID, env.Signatures[0].KeyID)
	}
	key, op, err := resolveKey(ctx, tx, stmt.KeyID, " FOR SHARE")
	if errors.Is(err, ErrNotFound) {
		return refuse("%v", err)
	}
	if err != nil {
		return verifiedSignoff{}, err
	}
	if _, err := attest.Verify(env, func(kid string) (ed25519.PublicKey, bool) {
		return ed25519.PublicKey(key.PublicKey), kid == key.KeyID
	}); err != nil {
		return refuse("%v", err)
	}

	switch {
	case stmt.Type != attest.StatementType:
		return refuse("statement type %q is not %q", stmt.Type, attest.StatementType)
	case stmt.Kind != kind:
		return refuse("statement kind %q is not %q", stmt.Kind, kind)
	case stmt.EngagementID != engagementID:
		return refuse("the statement is for engagement %d, not %d", stmt.EngagementID, engagementID)
	case stmt.Operator != op.Handle:
		return refuse("the statement names operator %q but key %s belongs to %q", stmt.Operator, key.KeyID, op.Handle)
	case strings.TrimSpace(stmt.Attestation) == "":
		return refuse("the statement has no attestation")
	}

	var got S
	dec := json.NewDecoder(bytes.NewReader(stmt.Subject))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		return refuse("subject: %v", err)
	}
	if got != want {
		return verifiedSignoff{}, fmt.Errorf("%w: what was signed has changed (signed %+v, now %+v)", ErrSignoffStale, got, want)
	}

	issued, err := time.Parse(time.RFC3339, stmt.IssuedAt)
	if err != nil {
		return refuse("issued_at %q is not RFC 3339", stmt.IssuedAt)
	}
	if d := at.Sub(issued); d > signoffSkew || d < -signoffSkew {
		return verifiedSignoff{}, fmt.Errorf("%w: issued_at %s is more than %s from the server's clock", ErrSignoffStale, stmt.IssuedAt, signoffSkew)
	}

	refusal, err := checkChainAnchor(ctx, tx, stmt.ChainRowID, stmt.ChainHead)
	if err != nil {
		return verifiedSignoff{}, err
	}
	if refusal != "" {
		return refuse("%s", refusal)
	}
	return verifiedSignoff{statement: stmt, payload: payload, operator: op, key: key}, nil
}

// checkChainAnchor confirms a statement's anchor names a sealed audit row by
// its stored hash. An empty anchor is accepted only while nothing is sealed. It
// returns why the anchor does not hold, or the error reading the chain.
func checkChainAnchor(ctx context.Context, q rowQuerier, rowID int64, head string) (refusal string, err error) {
	if rowID == 0 {
		if head != "" {
			return "chain_head is set without chain_row_id", nil
		}
		newest, err := newestChainAnchor(ctx, q)
		if err != nil {
			return "", err
		}
		if newest.RowID != 0 {
			return "the statement names no chain anchor but the audit chain is sealed; prepare it again", nil
		}
		return "", nil
	}
	hash, err := sealedRowHash(ctx, q, rowID)
	if errors.Is(err, ErrNotFound) {
		return err.Error(), nil
	}
	if err != nil {
		return "", err
	}
	if hash != head {
		return fmt.Sprintf("chain_head does not match sealed audit row %d", rowID), nil
	}
	return "", nil
}

// input is the signoffs row for a verified sign-off.
func (v verifiedSignoff) input(env attest.Envelope) (SignoffInput, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return SignoffInput{}, err
	}
	sum := sha256.Sum256(v.payload)
	in := SignoffInput{
		Kind: v.statement.Kind, Subject: v.statement.Subject,
		Statement: v.payload, StatementSHA256: hex.EncodeToString(sum[:]), Envelope: raw,
		OperatorID: v.operator.ID, KeyID: v.key.KeyID, ChainHead: v.statement.ChainHead,
	}
	if v.statement.EngagementID != 0 {
		in.EngagementID = &v.statement.EngagementID
	}
	if v.statement.ChainRowID != 0 {
		in.ChainRowID = &v.statement.ChainRowID
	}
	return in, nil
}
