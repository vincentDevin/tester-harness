package postgres

import (
	"context"
	"encoding/json"
	"testing"
)

// A finding's confirmations are the evidence behind the high/critical gate, so
// every read path returns them: one finding, a search, and the retest diff.
func TestFindingConfirmationsAreReadBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, _ := newEngagementsStore(t)
	base, err := engs.Start(ctx, Engagement{Name: "base", Target: "web-01", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	curr, err := engs.Start(ctx, Engagement{Name: "curr", Target: "web-01", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	confirmed := []any{map[string]any{"by": "probe-a"}, map[string]any{"by": "probe-b"}}
	id, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: curr.ID, TargetID: curr.TargetID, Title: "SQLi", Severity: "HIGH",
		Fingerprint: "sqli-login", Confirmations: confirmed})
	if err != nil {
		t.Fatal(err)
	}
	bare, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: base.ID, TargetID: base.TargetID, Title: "Banner", Severity: "LOW",
		Fingerprint: "banner"})
	if err != nil {
		t.Fatal(err)
	}

	want := func(where string, raw json.RawMessage) {
		t.Helper()
		var got []map[string]any
		if err := json.Unmarshal(raw, &got); err != nil || len(got) != 2 || got[0]["by"] != "probe-a" || got[1]["by"] != "probe-b" {
			t.Errorf("%s: confirmations = %s, want both probes", where, raw)
		}
	}
	f, err := engs.GetFinding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want("GetFinding", f.Confirmations)

	found, _, err := engs.SearchFindings(ctx, FindingFilter{EngagementID: &curr.ID})
	if err != nil || len(found) != 1 {
		t.Fatalf("SearchFindings = %d, %v", len(found), err)
	}
	want("SearchFindings", found[0].Confirmations)

	diff, err := engs.RetestDiff(ctx, base.ID, curr.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, rf := range diff {
		switch rf.ID {
		case id:
			want("RetestDiff", rf.Confirmations)
		case bare:
			if rf.Confirmations != nil {
				t.Errorf("a finding recorded without confirmations reads back %s, want none", rf.Confirmations)
			}
		}
	}
	if b, err := json.Marshal(f); err != nil || !json.Valid(b) {
		t.Errorf("finding JSON: %v", err)
	}
}
