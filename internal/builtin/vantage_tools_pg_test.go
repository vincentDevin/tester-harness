package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/vantage"
)

func TestVantageArtifactToolsRecordAndList(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	store := pgdb.NewVantageArtifacts(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerVantageArtifactTools(srv, store, zap.NewNop())

	if text, isErr := covACall(t, srv, ctx, mcp.ToolRecordVantageArtifact, map[string]any{"kind": vantage.KindCredential, "secret": "hunter2"}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound record = %v %q", isErr, text)
	}
	bound, eng := covABound(t, pool, "vantage-tools", "app.example.com", `{"hostnames":["app.example.com"]}`)
	if text, isErr := covACall(t, srv, bound, mcp.ToolListVantageArtifacts, nil); isErr {
		t.Errorf("unbound list = %v %q", isErr, text)
	}
	klCtx := sandbox.WithConfig(bound, sandbox.Config{Zone: "kl"})
	const secret = "https://app.example.com/share?token=cap-token-123"
	text, isErr := covACall(t, srv, klCtx, mcp.ToolRecordVantageArtifact, map[string]any{
		"kind": vantage.KindCapabilityURL, "secret": secret, "label": "share link", "source": "capture",
	})
	if isErr || strings.Contains(text, "cap-token-123") {
		t.Fatalf("record = %v %q", isErr, text)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(text), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["kind"] != vantage.KindCapabilityURL || rec["vantage"] != "kl" || rec["label"] != "share link" ||
		rec["digest"] != vantage.Digest(secret) || rec["source"] != "capture" {
		t.Errorf("recorded = %v", rec)
	}
	if text, isErr := covACall(t, srv, klCtx, mcp.ToolListVantageArtifacts, map[string]any{"kind": vantage.KindCapabilityURL, "limit": float64(10)}); isErr ||
		strings.Contains(text, "cap-token-123") || !strings.Contains(text, `"vantage": "kl"`) {
		t.Errorf("list = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, klCtx, mcp.ToolRecordVantageArtifact, map[string]any{"kind": "bogus", "secret": "x"}); !isErr {
		t.Errorf("bad kind = %q", text)
	}
	if text, isErr := covACall(t, srv, klCtx, mcp.ToolListVantageArtifacts, map[string]any{"kind": "bogus"}); !isErr {
		t.Errorf("bad list kind = %q", text)
	}
	// Another engagement sees none of it.
	otherCtx, _ := covABound(t, pool, "vantage-other", "app.example.com", `{"hostnames":["app.example.com"]}`)
	if text, isErr := covACall(t, srv, otherCtx, mcp.ToolListVantageArtifacts, nil); isErr || !strings.Contains(text, `"items": []`) {
		t.Errorf("other engagement list = %v %q", isErr, text)
	}
	// The store rows belong to this engagement and hold no plaintext.
	var secretRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.vantage_artifacts WHERE engagement_id = $1 AND digest = $2`,
		eng.ID, vantage.Digest(secret)).Scan(&secretRows); err != nil || secretRows != 1 {
		t.Errorf("rows = %d, %v", secretRows, err)
	}

	bare := mcp.NewServer(zap.NewNop())
	registerVantageArtifactTools(bare, nil, zap.NewNop())
	if text, isErr := covACall(t, bare, bound, mcp.ToolRecordVantageArtifact, map[string]any{"kind": vantage.KindCredential, "secret": "x"}); !isErr || !strings.Contains(text, "requires Postgres") {
		t.Errorf("nil store record = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, bare, bound, mcp.ToolListVantageArtifacts, nil); !isErr || !strings.Contains(text, "require Postgres") {
		t.Errorf("nil store list = %v %q", isErr, text)
	}
}
