package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/events"
	"tester-harness/internal/subject"
)

// SignoffKindCheckpoint is the statement kind of a signed answer to an
// agent's checkpoint.
const SignoffKindCheckpoint = "checkpoint"

// CheckpointSubject is what an operator signs to answer a checkpoint: this
// checkpoint, what it asked (the snapshot as shown), and this answer.
type CheckpointSubject = subject.Checkpoint

func checkpointSubject(c Checkpoint, answer, choice string) (CheckpointSubject, error) {
	q, err := subject.QuestionDigest(c.Title, c.Question, c.Context, c.Options)
	if err != nil {
		return CheckpointSubject{}, fmt.Errorf("canonicalise checkpoint %d: %w", c.ID, err)
	}
	return subject.NewCheckpoint(c.ID, c.EngagementID, q, answer, choice), nil
}

// PrepareAnswerInput asks for the statement an operator signs to answer a
// checkpoint.
type PrepareAnswerInput struct {
	ID          int64
	Operator    string
	KeyID       string
	Attestation string
	Answer      string
	Choice      string
	At          time.Time
}

// PrepareAnswer builds the statement that answers an open checkpoint. It
// stores nothing.
func (s *Checkpoints) PrepareAnswer(ctx context.Context, in PrepareAnswerInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errCheckpointsUnconfigured
	}
	c, err := s.Get(ctx, in.ID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	if c.Status != CheckpointOpen {
		return PreparedSignoff{}, fmt.Errorf("checkpoint %d is %s: %w", c.ID, c.Status, ErrCheckpointClosed)
	}
	subject, err := checkpointSubject(c, in.Answer, in.Choice)
	if err != nil {
		return PreparedSignoff{}, err
	}
	attestation := strings.TrimSpace(in.Attestation)
	if attestation == "" {
		attestation = fmt.Sprintf("answer to checkpoint #%d", c.ID)
	}
	p, err := prepareStatement(ctx, s.pool, NewOperators(s.pool), statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: attestation, Kind: SignoffKindCheckpoint,
		EngagementID: c.EngagementID, Subject: subject, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Answer to checkpoint #%d %q on engagement %d (answer sha256 %s), signed by %s with key %s",
		c.ID, c.Title, c.EngagementID, subject.AnswerSHA256, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// AnswerSigned answers an open checkpoint with an operator's signed
// statement, in one transaction with the stored sign-off. The answerer is
// the verified operator.
func (s *Checkpoints) AnswerSigned(ctx context.Context, id int64, answer, choice string, env attest.Envelope, at time.Time,
	audit func(Checkpoint) []events.ActivityEvent) (Checkpoint, error) {
	if s == nil {
		return Checkpoint{}, errCheckpointsUnconfigured
	}
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("begin signed answer: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	c, err := scanCheckpoint(tx.QueryRow(ctx, `SELECT `+checkpointColumns+` FROM harness.operator_checkpoints WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fmt.Errorf("checkpoint %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("lock checkpoint %d: %w", id, err)
	}
	if c.Status != CheckpointOpen {
		return Checkpoint{}, fmt.Errorf("checkpoint %d is %s: %w", id, c.Status, ErrCheckpointClosed)
	}
	want, err := checkpointSubject(c, answer, choice)
	if err != nil {
		return Checkpoint{}, err
	}
	v, err := verifySignoff(ctx, tx, env, SignoffKindCheckpoint, c.EngagementID, want, at)
	if err != nil {
		return Checkpoint{}, err
	}
	row, err := v.input(env)
	if err != nil {
		return Checkpoint{}, err
	}
	sf, err := NewSignoffs(s.pool).Insert(ctx, tx, row)
	if err != nil {
		return Checkpoint{}, err
	}
	out, err := s.answer(ctx, tx, AnswerCheckpointInput{ID: id, Answer: answer, Choice: choice, AnsweredBy: v.operator.Handle, SignoffID: &sf.ID,
		Audit: audit})
	if err != nil {
		return Checkpoint{}, err
	}
	return out, tx.Commit(ctx)
}
