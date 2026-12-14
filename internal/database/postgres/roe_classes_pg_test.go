package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/roe"
)

func TestRoEDangerousClassOptIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "dangerous-class")
	withClass := strings.Replace(signableRoE, `"opsec":"stealth",`, `"opsec":"stealth","permitted_dangerous_classes":["resource_exhaustion"],`, 1)
	save := func(document string) RoEDocument {
		t.Helper()
		draft, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(document), "", "agent")
		if err != nil {
			t.Fatal(err)
		}
		return draft
	}
	check := func(id int64, want bool) {
		t.Helper()
		got, err := f.roes.PermitsDangerousClass(ctx, f.eng.ID, id, roe.ClassResourceExhaustion)
		if err != nil || got != want {
			t.Fatalf("RoE %d permits class = %v, %v; want %v", id, got, err, want)
		}
	}

	draft := save(withClass)
	if got, err := f.roes.PermitsDangerousClass(ctx, f.eng.ID, draft.ID, roe.ClassResourceExhaustion); got || !errors.Is(err, ErrNotFound) {
		t.Fatalf("draft permits class = %v, %v; want refusal with ErrNotFound", got, err)
	}
	attested, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, SignedBy: "alice", Attestation: "reviewed"})
	if err != nil {
		t.Fatal(err)
	}
	check(attested.RoE.ID, false)

	save(withClass)
	prepared := f.prepare(t)
	if !strings.Contains(prepared.Summary, "permits dangerous classes "+roe.ClassResourceExhaustion) {
		t.Errorf("sign-off summary omits the class opt-in: %q", prepared.Summary)
	}
	out, err := f.submit(mustSign(t, f.priv, prepared.Statement))
	if err != nil {
		t.Fatal(err)
	}
	id := out.Engagement.BindState().RoE.RoEID
	check(attested.RoE.ID, false)
	check(id, true)
	signoffs := NewSignoffs(f.pool)
	if v := verifyOK(t, signoffs, out.Signoff.ID); !v.Valid {
		t.Fatalf("original sign-off failed %v", v.Failed())
	}

	faults := withFaults(f.pool)
	failEachStatement(t, f.pool, faults, false, func(int) error {
		got, err := f.roes.PermitsDangerousClass(ctx, f.eng.ID, id, roe.ClassResourceExhaustion)
		if got != (err == nil) {
			t.Errorf("lookup = %v, %v; expected permission only after a successful read", got, err)
		}
		return err
	})

	if _, err := f.pool.Exec(ctx, `UPDATE harness.roe_documents SET document = document - 'permitted_dangerous_classes' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, signoffs, out.Signoff.ID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Fatalf("tampered clause failed checks %v, want just %s", v.Failed(), CheckSubject)
	}
	if got, err := f.roes.PermitsDangerousClass(ctx, f.eng.ID, id, roe.ClassResourceExhaustion); got || err == nil {
		t.Fatalf("tampered RoE permits class = %v, %v; want refusal with an error", got, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.roe_documents SET document = document || '{"permitted_dangerous_classes":[42]}'::jsonb WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if got, err := f.roes.PermitsDangerousClass(ctx, f.eng.ID, id, roe.ClassResourceExhaustion); got || !errors.Is(err, roe.ErrInvalid) {
		t.Fatalf("unreadable RoE permits class = %v, %v; want refusal with ErrInvalid", got, err)
	}

	save(signableRoE)
	out, err = f.submit(mustSign(t, f.priv, f.prepare(t).Statement))
	if err != nil {
		t.Fatal(err)
	}
	check(id, false)
	check(out.RoE.ID, false)
}
