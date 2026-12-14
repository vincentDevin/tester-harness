package postgres

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/findings"
)

func TestFindingEvidenceGrade(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "evidence-grade")
	ctx := context.Background()
	base := RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "RCE", Severity: "critical",
		Fingerprint: "fp-grade", EvidenceGrade: findings.GradeVerified,
	}
	id, _, err := store.RecordFinding(ctx, base)
	if err != nil {
		t.Fatalf("record verified: %v", err)
	}
	got, err := store.GetFinding(ctx, id)
	if err != nil || got.EvidenceGrade != findings.GradeVerified {
		t.Fatalf("GetFinding = %+v, %v", got, err)
	}
	// Re-recording at a lower grade does not downgrade the established grade.
	base.EvidenceGrade = findings.GradeNotEstablished
	if _, _, err := store.RecordFinding(ctx, base); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.GetFinding(ctx, id); got.EvidenceGrade != findings.GradeVerified {
		t.Errorf("re-record downgraded grade to %q", got.EvidenceGrade)
	}
	// A fresh finding defaults to reported; not_established is allowed and
	// searchable.
	noGrade := base
	noGrade.Fingerprint, noGrade.Title, noGrade.EvidenceGrade = "fp-default", "Default", ""
	def, _, err := store.RecordFinding(ctx, noGrade)
	if err != nil {
		t.Fatalf("record default: %v", err)
	}
	if got, _ := store.GetFinding(ctx, def); got.EvidenceGrade != findings.GradeReported {
		t.Errorf("default grade = %q, want reported", got.EvidenceGrade)
	}
	notEst := base
	notEst.Fingerprint, notEst.Title, notEst.EvidenceGrade = "fp-not-est", "Not established", findings.GradeNotEstablished
	ne, _, err := store.RecordFinding(ctx, notEst)
	if err != nil {
		t.Fatalf("record not established: %v", err)
	}
	list, total, err := store.SearchFindings(ctx, FindingFilter{EngagementID: &eng.ID, EvidenceGrade: findings.GradeNotEstablished})
	if err != nil || total != 1 || len(list) != 1 || list[0].ID != ne {
		t.Errorf("grade filter = %+v total=%d, %v", list, total, err)
	}
	if _, _, err := store.SearchFindings(ctx, FindingFilter{EngagementID: &eng.ID, EvidenceGrade: "made_up"}); err == nil {
		// Filter values intentionally not validated by the store; the column
		// comparison simply matches nothing.
		t.Log("unknown grade filter accepted (matches nothing)")
	}
	// Invalid grade on record is refused.
	bad := base
	bad.Fingerprint, bad.EvidenceGrade = "fp-bad", "made_up"
	if _, _, err := store.RecordFinding(ctx, bad); err == nil || !strings.Contains(err.Error(), "evidence_grade") {
		t.Errorf("bad grade = %v", err)
	}
	// ListFindings carries the grade.
	listFor, err := store.ListFindings(ctx, eng.ID)
	if err != nil || len(listFor) != 3 {
		t.Fatalf("ListFindings = %+v, %v", listFor, err)
	}
	for _, f := range listFor {
		if f.EvidenceGrade == "" {
			t.Errorf("ListFindings lost the grade: %+v", f)
		}
	}
}
