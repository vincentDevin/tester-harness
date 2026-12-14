package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/subject"
)

func TestTerminalSendRecorded(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "terminal-send")
	ctx := context.Background()
	store := NewTerminalSends(f.pool)
	session := fmt.Sprintf("engagement-%d", f.eng.ID)

	// Attested by name: the event, and no sign-off.
	typed, err := store.Record(ctx, TerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "id",
		Masked: "id", Enter: true, By: "bob"})
	if err != nil || typed.SignoffID != 0 || typed.By != "bob" || len(typed.Audited) != 1 {
		t.Fatalf("typed send = %+v, %v", typed, err)
	}
	if ev := typed.Audited[0]; ev.Type != events.TypeOperatorTerminalCommand || !ev.Persisted ||
		ev.Payload["line_sha256"] != subject.LineDigest("id") || ev.Payload["by"] != "bob" {
		t.Errorf("event = %+v", ev)
	}

	// Signed: the operator, the sign-off, and a signature good for one send.
	p, err := store.Prepare(ctx, PrepareTerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "export TOKEN=s3cret",
		Operator: "alice", KeyID: f.keyID})
	if err != nil {
		t.Fatal(err)
	}
	env := mustSign(t, f.priv, p.Statement)
	in := TerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "export TOKEN=s3cret", Masked: "export TOKEN=[REDACTED]",
		Envelope: &env}
	signed, err := store.Record(ctx, in)
	if err != nil || signed.By != "alice" || signed.SignoffID == 0 || signed.Audited[0].Payload["signoff_id"] != signed.SignoffID {
		t.Fatalf("signed send = %+v, %v", signed, err)
	}
	if v := verifyOK(t, NewSignoffs(f.pool), signed.SignoffID); !v.Valid || v.Kind != SignoffKindTerminalSend {
		t.Errorf("verify = %v", v.Failed())
	}
	if _, err := store.Record(ctx, in); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("a replayed signature = %v", err)
	}
	p, err = store.Prepare(ctx, PrepareTerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "whoami",
		Operator: "alice", KeyID: f.keyID, Attestation: "checked the session first"})
	if err != nil {
		t.Fatal(err)
	}
	whoami := mustSign(t, f.priv, p.Statement)
	if _, err := store.Record(ctx, TerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "id", Envelope: &whoami}); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("a line other than the signed one = %v", err)
	}

	// The record is what the signature is checked against.
	f.exec(t, `UPDATE harness.activity_events SET payload = jsonb_set(payload, '{line_sha256}', to_jsonb(repeat('0', 64)))
		WHERE payload->>'signoff_id' = $1`, fmt.Sprint(signed.SignoffID))
	if v := verifyOK(t, NewSignoffs(f.pool), signed.SignoffID); v.Valid || !slices.Contains(v.Failed(), CheckSubject) {
		t.Errorf("verify after the record changed = %v", v.Failed())
	}
	f.exec(t, `DELETE FROM harness.activity_events WHERE payload->>'signoff_id' = $1`, fmt.Sprint(signed.SignoffID))
	if v := verifyOK(t, NewSignoffs(f.pool), signed.SignoffID); v.Valid {
		t.Error("a sign-off with no recorded send verified")
	}

	if _, err := store.Record(ctx, TerminalSendInput{EngagementID: 999999, Session: "engagement-999999", Line: "id", By: "bob"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement = %v", err)
	}
	done := f.start(t, "terminal-done", EngagementInProgress)
	if _, err := f.engs.Finish(ctx, done.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(ctx, TerminalSendInput{EngagementID: done.ID, Session: "engagement-1", Line: "id", By: "bob"}); !errors.Is(err, ErrEngagementFinished) {
		t.Errorf("finished engagement = %v", err)
	}
	if _, err := store.Prepare(ctx, PrepareTerminalSendInput{EngagementID: f.eng.ID, Session: session, Line: "id",
		Operator: "mallory", KeyID: f.keyID, At: time.Now()}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("another operator's key = %v", err)
	}
}

func TestTerminalSendsWithoutPostgres(t *testing.T) {
	t.Parallel()
	var s *TerminalSends
	if NewTerminalSends(nil) != nil {
		t.Error("a store without a pool")
	}
	if _, err := s.Record(context.Background(), TerminalSendInput{}); err == nil {
		t.Error("Record without Postgres")
	}
	if _, err := s.Prepare(context.Background(), PrepareTerminalSendInput{}); err == nil {
		t.Error("Prepare without Postgres")
	}
}
