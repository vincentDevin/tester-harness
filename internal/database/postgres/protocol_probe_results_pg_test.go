package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/testkit/pgtest"
)

func probeFixture(t *testing.T) (*ProtocolProbeResults, *Pool, int64) {
	t.Helper()
	ctx := context.Background()
	pool, err := New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	eng, err := engs.Start(ctx, Engagement{Name: "pp", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return NewProtocolProbeResults(pool), pool, eng.ID
}

func blobOf(detail string) EvidenceBlob {
	sum := sha256.Sum256([]byte(detail))
	return EvidenceBlob{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(detail)), MediaType: "application/json"}
}

func TestProtocolProbeRecordAndList(t *testing.T) {
	t.Parallel()
	s, pool, engID := probeFixture(t)
	ctx := context.Background()
	detail := `{"target":"app.example.com:443","protocol":"h2","class":"rapid-reset","server_signal":"goaway","enforced":true,"verdict":"enforced"}`
	in := RecordProtocolProbeInput{
		EngagementID: engID, ExecutionID: "exec-1", Tool: "h2-resilience",
		Target: "app.example.com:443", Protocol: "h2", Class: "rapid-reset", Verdict: "enforced",
		Detail: []byte(detail), Evidence: blobOf(detail),
	}
	ok, err := s.Record(ctx, in)
	if err != nil || !ok {
		t.Fatalf("Record = (%v, %v), want (true, nil)", ok, err)
	}
	// Idempotent on (engagement, execution).
	ok, err = s.Record(ctx, in)
	if err != nil || ok {
		t.Fatalf("second Record = (%v, %v), want (false, nil)", ok, err)
	}

	got, err := s.ListForEngagement(ctx, engID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("listed %d, want 1", len(got))
	}
	r := got[0]
	if r.Tool != "h2-resilience" || r.Class != "rapid-reset" || r.Protocol != "h2" ||
		r.Verdict != "enforced" || r.ExecutionID != "exec-1" || r.EvidenceSHA256 != in.Evidence.SHA256 {
		t.Errorf("row = %+v", r)
	}
	// detail is stored as JSONB: it round-trips as the same document, though
	// normalized (key order and spacing), so compare it by value. The
	// byte-exact copy is the evidence blob that evidence_sha256 names.
	var gotDetail map[string]any
	if err := json.Unmarshal(r.Detail, &gotDetail); err != nil {
		t.Fatalf("detail is not JSON: %v", err)
	}
	if gotDetail["class"] != "rapid-reset" || gotDetail["server_signal"] != "goaway" || gotDetail["enforced"] != true {
		t.Errorf("detail dropped fields: %s", r.Detail)
	}

	// The result is indexed as evidence under the protocol_probe kind, which
	// also proves the ref-table CHECK constraint accepts the new table.
	entries, err := NewEvidenceIndex(pool).ForEngagement(ctx, engID, 100)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range entries {
		if e.Kind == EvidenceKindProtocolProbe && e.RefTable == EvidenceRefProtocolProbeResults {
			found = true
		}
	}
	if !found {
		t.Errorf("no protocol_probe evidence reference recorded; got %+v", entries)
	}
}

func TestProtocolProbeRecordGuards(t *testing.T) {
	t.Parallel()
	s, _, engID := probeFixture(t)
	ctx := context.Background()
	good := RecordProtocolProbeInput{
		EngagementID: engID, ExecutionID: "e", Tool: "h2-smuggle",
		Detail: []byte(`{}`), Evidence: blobOf("{}"),
	}
	cases := map[string]func(RecordProtocolProbeInput) RecordProtocolProbeInput{
		"no engagement":   func(i RecordProtocolProbeInput) RecordProtocolProbeInput { i.EngagementID = 0; return i },
		"no execution id": func(i RecordProtocolProbeInput) RecordProtocolProbeInput { i.ExecutionID = ""; return i },
		"no tool":         func(i RecordProtocolProbeInput) RecordProtocolProbeInput { i.Tool = ""; return i },
		"no evidence":     func(i RecordProtocolProbeInput) RecordProtocolProbeInput { i.Evidence = EvidenceBlob{}; return i },
		"bad detail":      func(i RecordProtocolProbeInput) RecordProtocolProbeInput { i.Detail = []byte("not json"); return i },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Record(ctx, mutate(good)); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestProtocolProbeNilStore(t *testing.T) {
	t.Parallel()
	var s *ProtocolProbeResults
	if _, err := s.Record(context.Background(), RecordProtocolProbeInput{}); err == nil {
		t.Error("nil store Record should error")
	}
	if _, err := s.ListForEngagement(context.Background(), 1, 0); err == nil {
		t.Error("nil store ListForEngagement should error")
	}
	if NewProtocolProbeResults(nil) != nil {
		t.Error("NewProtocolProbeResults(nil) should be nil")
	}
}
