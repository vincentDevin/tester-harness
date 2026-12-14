package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/auditchain"
	pgdb "tester-harness/internal/database/postgres"
)

// readChain reads a chain export back into entries, as a verifier does.
func readChain(t *testing.T, body string) []auditchain.Entry {
	t.Helper()
	var out []auditchain.Entry
	dec := json.NewDecoder(strings.NewReader(body))
	for dec.More() {
		var l auditchain.Line
		if err := dec.Decode(&l); err != nil {
			t.Fatal(err)
		}
		e, err := l.Entry()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func TestChainExportVerifies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	acts := f.deps.Activity
	for i := range 5 {
		if err := acts.Insert(ctx, pgdb.ActivityEventInsert{EventID: fmt.Sprintf("ev-%d", i), EventType: "tool_call", Source: "agent",
			ToolName: "nmap", Title: "scan", Payload: map[string]any{"n": i, "nested": map[string]any{"b": 2, "a": 1}}, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := acts.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	h := New(f.deps).Handler()
	var head struct {
		Intact   bool   `json:"intact"`
		HeadHash string `json:"head_hash"`
		Checked  int64  `json:"checked"`
		FirstID  int64  `json:"first_row_id"`
	}
	if rec := get(h, "/api/audit/verify"); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &head) != nil || !head.Intact {
		t.Fatalf("verify = %d %s", rec.Code, rec.Body)
	}

	rec := get(h, "/api/activity/export?chain=1")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("export = %d %s", rec.Code, rec.Header())
	}
	res := auditchain.Verify(slices.Values(readChain(t, rec.Body.String())))
	if !res.Intact || res.Head != head.HeadHash || res.Checked != head.Checked {
		t.Fatalf("the export verifies as %+v, the server says %+v", res, head)
	}

	// A range from the middle verifies, with its prefix left out.
	rec = get(h, fmt.Sprintf("/api/activity/export?chain=1&from_id=%d&to_id=%d", head.FirstID+2, head.FirstID+3))
	if res := auditchain.Verify(slices.Values(readChain(t, rec.Body.String()))); !res.Intact || !res.PrefixTruncated || res.Checked != 2 {
		t.Errorf("range export = %+v", res)
	}

	for _, q := range []string{"chain=1&format=csv", "chain=1&source=agent", "chain=1&limit=2", "chain=1&from_id=x", "chain=1&to_id=-1"} {
		if rec := get(h, "/api/activity/export?"+q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", q, rec.Code)
		}
	}
}
