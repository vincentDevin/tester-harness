package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/events"
	"tester-harness/internal/subject"
)

// SignoffKindTerminalSend is the statement kind of an operator's signed send
// to one of an engagement's tmux sessions.
const SignoffKindTerminalSend = "terminal_send"

// TerminalSendSubject is what an operator signs to send a command line.
type TerminalSendSubject = subject.TerminalSend

// TerminalSends records what operators send to engagements' tmux sessions.
// A send is recorded, and its signature kept, before it runs.
type TerminalSends struct{ pool *Pool }

// NewTerminalSends returns the store over pool, or nil without one.
func NewTerminalSends(pool *Pool) *TerminalSends {
	if pool == nil {
		return nil
	}
	return &TerminalSends{pool: pool}
}

var errTerminalSendsUnconfigured = errors.New("terminal sends: postgres not configured")

// TerminalSendInput is a command line an operator sends to a session. Line
// is what is sent; Masked is how the record shows it. A send is signed by
// Envelope or attested by By.
type TerminalSendInput struct {
	EngagementID int64
	Session      string
	Line         string
	Masked       string
	Enter        bool
	By           string
	Envelope     *attest.Envelope
	At           time.Time
}

// TerminalSend is a recorded send: who sent it, under which sign-off, and
// the event that records it, for the bus. OperatorID is the signer of a
// signed send, zero for one attested by name.
type TerminalSend struct {
	EngagementID int64
	Session      string
	By           string
	OperatorID   int64
	SignoffID    int64
	Audited      []events.ActivityEvent
}

// Record checks the engagement is not finished, verifies and keeps a signed
// send's sign-off, and writes the operator_terminal_command event, in one
// transaction. A signature is good for one send. A planned engagement is
// left to the gate, which refuses what its unsigned rules do not allow.
func (s *TerminalSends) Record(ctx context.Context, in TerminalSendInput) (TerminalSend, error) {
	if s == nil {
		return TerminalSend{}, errTerminalSendsUnconfigured
	}
	if in.At.IsZero() {
		in.At = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TerminalSend{}, fmt.Errorf("begin terminal send: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status string
	err = tx.QueryRow(ctx, `SELECT status FROM harness.engagements WHERE id = $1 FOR SHARE`, in.EngagementID).Scan(&status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return TerminalSend{}, fmt.Errorf("engagement %d %w", in.EngagementID, ErrNotFound)
	case err != nil:
		return TerminalSend{}, fmt.Errorf("load engagement %d: %w", in.EngagementID, err)
	case status != EngagementInProgress && status != EngagementPlanned:
		return TerminalSend{}, fmt.Errorf("engagement %d %w (%s)", in.EngagementID, ErrEngagementFinished, status)
	}

	out := TerminalSend{EngagementID: in.EngagementID, Session: in.Session, By: in.By}
	if in.Envelope != nil {
		sf, op, err := s.signed(ctx, tx, in)
		if err != nil {
			return TerminalSend{}, err
		}
		out.SignoffID, out.By, out.OperatorID = sf.ID, op.Handle, op.ID
	}
	payload := map[string]any{
		"session": in.Session, "command": in.Masked, "line_sha256": subject.LineDigest(in.Line),
		"enter": in.Enter, "by": out.By,
	}
	if out.SignoffID != 0 {
		payload["signoff_id"] = out.SignoffID
	}
	out.Audited, err = recordAudit(ctx, tx, []events.ActivityEvent{{
		Type: events.TypeOperatorTerminalCommand, Source: events.SourceOperator, Status: events.StatusCompleted,
		EngagementID: in.EngagementID, Title: fmt.Sprintf("%s sent a command to %s", out.By, in.Session), Payload: payload,
	}})
	if err != nil {
		return TerminalSend{}, err
	}
	return out, tx.Commit(ctx)
}

// signed verifies a send's signature and keeps it, refusing one already used.
func (s *TerminalSends) signed(ctx context.Context, tx pgx.Tx, in TerminalSendInput) (Signoff, Operator, error) {
	payload, err := base64.StdEncoding.DecodeString(in.Envelope.Payload)
	if err != nil {
		return Signoff{}, Operator{}, fmt.Errorf("%w: payload is not base64", ErrSignoffRefused)
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "terminal_send:"+digest); err != nil {
		return Signoff{}, Operator{}, fmt.Errorf("lock the signed send: %w", err)
	}
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM harness.signoffs WHERE statement_sha256 = $1)`, digest).Scan(&used); err != nil {
		return Signoff{}, Operator{}, fmt.Errorf("look up the signed send: %w", err)
	}
	if used {
		return Signoff{}, Operator{}, fmt.Errorf("%w: this signed send was already used; sign the line again to send it again", ErrSignoffRefused)
	}
	want := subject.NewTerminalSend(in.EngagementID, in.Session, in.Line)
	v, err := verifySignoff(ctx, tx, *in.Envelope, SignoffKindTerminalSend, in.EngagementID, want, in.At)
	if err != nil {
		return Signoff{}, Operator{}, err
	}
	row, err := v.input(*in.Envelope)
	if err != nil {
		return Signoff{}, Operator{}, err
	}
	sf, err := NewSignoffs(s.pool).Insert(ctx, tx, row)
	if err != nil {
		return Signoff{}, Operator{}, err
	}
	return sf, v.operator, nil
}

// PrepareTerminalSendInput asks for the statement an operator signs to send
// a command line to a session.
type PrepareTerminalSendInput struct {
	EngagementID int64
	Session      string
	Line         string
	Operator     string
	KeyID        string
	Attestation  string
	At           time.Time
}

// Prepare builds the statement that sends a command line. It stores nothing.
func (s *TerminalSends) Prepare(ctx context.Context, in PrepareTerminalSendInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errTerminalSendsUnconfigured
	}
	sub := subject.NewTerminalSend(in.EngagementID, in.Session, in.Line)
	attestation := strings.TrimSpace(in.Attestation)
	if attestation == "" {
		attestation = fmt.Sprintf("command line sent to %s on engagement %d", in.Session, in.EngagementID)
	}
	p, err := prepareStatement(ctx, s.pool, NewOperators(s.pool), statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: attestation, Kind: SignoffKindTerminalSend,
		EngagementID: in.EngagementID, Subject: sub, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Command line sent to %s on engagement %d (line sha256 %s), signed by %s with key %s",
		in.Session, in.EngagementID, sub.LineSHA256, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// terminalSendSubjectFor recomputes a send's subject from the event that
// recorded it.
func (s *Signoffs) terminalSendSubjectFor(ctx context.Context, signoffID, engagementID int64) (TerminalSendSubject, error) {
	var (
		eng           *int64
		session, line string
	)
	err := s.pool.QueryRow(ctx, `SELECT engagement_id, payload->>'session', payload->>'line_sha256'
		FROM harness.activity_events WHERE event_type = $1 AND payload->>'signoff_id' = $2`,
		events.TypeOperatorTerminalCommand, strconv.FormatInt(signoffID, 10)).Scan(&eng, &session, &line)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return TerminalSendSubject{}, errors.New("no recorded send references this sign-off")
	case err != nil:
		return TerminalSendSubject{}, fmt.Errorf("load the recorded send: %w", err)
	case eng == nil || *eng != engagementID:
		return TerminalSendSubject{}, fmt.Errorf("the send this sign-off recorded is not on engagement %d", engagementID)
	}
	return TerminalSendSubject{EngagementID: engagementID, Session: session, LineSHA256: line}, nil
}
