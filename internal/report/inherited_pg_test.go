package report

import (
	"context"
	"fmt"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// A dismissal carried over from an earlier engagement is marked as inherited,
// naming its source; one set in this engagement is not. The authorization's
// assurance is stated only when somebody attested it.
func TestReportMarksInheritedStatusAndAssurance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))

	start := func(name string) pgdb.Engagement {
		t.Helper()
		e, err := engs.Start(ctx, pgdb.Engagement{Name: name, Target: "inherit.example.com", Scope: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	record := func(e pgdb.Engagement, fp string) int64 {
		t.Helper()
		id, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: e.ID, TargetID: e.TargetID,
			Title: fp, Severity: "HIGH", Fingerprint: fp})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	dismiss := func(id int64) {
		t.Helper()
		if _, err := engs.Triage(ctx, id, pgdb.TriageInput{To: findings.FalsePositive, ActorKind: findings.ActorOperator,
			Actor: "alice", Note: "scanner banner, not a version"}); err != nil {
			t.Fatal(err)
		}
	}

	first := start("q1")
	source := record(first, "fp-banner")
	dismiss(source)
	if _, err := engs.Finish(ctx, first.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	second := start("q2")
	carried := record(second, "fp-banner")
	own := record(second, "fp-own")
	dismiss(own)

	auths := pgdb.NewAuthorizations(pool)
	auth, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{Title: "letter", ClientName: "Example Corp",
		Document: []byte("letter"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.SetAuthorization(ctx, second.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), auths)
	rep, err := b.Build(ctx, second.ID, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inherited := map[int64]string{}
	for _, f := range rep.Findings {
		inherited[f.ID] = f.InheritedFrom
	}
	if want := fmt.Sprintf("carried over from finding #%d of engagement #%d", source, first.ID); inherited[carried] != want {
		t.Errorf("carried-over finding: inherited from %q, want %q", inherited[carried], want)
	}
	if inherited[own] != "" {
		t.Errorf("a dismissal made here reads as inherited from %q", inherited[own])
	}
	if a := rep.Authorization; a == nil || a.Assurance != pgdb.AssuranceAttested || a.KeyID != "" {
		t.Errorf("typed attestation: authorization = %+v, want assurance %q", a, pgdb.AssuranceAttested)
	}

	var unattested int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.authorizations (title, client_name, document, document_sha256, size_bytes)
		VALUES ('draft', 'Example Corp', '\x00'::bytea, $1, 1) RETURNING id`, strings.Repeat("9", 64)).Scan(&unattested); err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.SetAuthorization(ctx, second.ID, unattested, nil); err != nil {
		t.Fatal(err)
	}
	if rep, err = b.Build(ctx, second.ID, BuildOptions{}); err != nil {
		t.Fatal(err)
	}
	if a := rep.Authorization; a == nil || a.Assurance != "" {
		t.Errorf("unattested: authorization = %+v, want no assurance", a)
	}
}
