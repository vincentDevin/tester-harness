package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

type stubCVEs struct {
	detail pgdb.CVEDetail
	err    error
	asked  int64
}

func (s *stubCVEs) Get(_ context.Context, id string, engagementID int64) (pgdb.CVEDetail, error) {
	s.asked = engagementID
	s.detail.ID = id
	return s.detail, s.err
}

type stubCVEMatches struct {
	list       []pgdb.CVEMatch
	listErr    error
	listed     pgdb.ListCVEMatches
	asserted   []pgdb.CVEAssertion
	assertErr  error
	correlated []int64
	corrErr    error
}

func (s *stubCVEMatches) List(_ context.Context, _ int64, in pgdb.ListCVEMatches) ([]pgdb.CVEMatch, error) {
	s.listed = in
	return s.list, s.listErr
}

func (s *stubCVEMatches) Assert(_ context.Context, a pgdb.CVEAssertion) error {
	s.asserted = append(s.asserted, a)
	return s.assertErr
}

func (s *stubCVEMatches) Correlate(_ context.Context, id int64) (int, error) {
	s.correlated = append(s.correlated, id)
	return 3, s.corrErr
}

func cveCtx() context.Context {
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "", sandbox.EngagementState{})
	return sandbox.WithBinder(context.Background(), b)
}

func TestCVETools(t *testing.T) {
	cves, matches, bus := &stubCVEs{}, &stubCVEMatches{}, &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerCVETools(cveDeps{server: srv, cves: cves, matches: matches, bus: bus, logger: zap.NewNop()})
	call := func(ctx context.Context, tool string, args map[string]any) (string, bool) {
		t.Helper()
		return covACall(t, srv, ctx, tool, args)
	}

	for _, tool := range []string{mcp.ToolCVEMatches, mcp.ToolCVELookup, mcp.ToolAssertCVE} {
		if text, isErr := call(context.Background(), tool, map[string]any{"cve_id": "CVE-2026-1", "product": "nginx", "affected_range": "< 2"}); !isErr || !strings.Contains(text, "No active engagement") {
			t.Errorf("%s without an engagement: %q", tool, text)
		}
	}

	text, _ := call(cveCtx(), mcp.ToolCVEMatches, map[string]any{})
	if !strings.Contains(text, "No CVE matches") || !strings.Contains(text, "discovery sweep") {
		t.Errorf("no matches = %q", text)
	}
	matches.list = []pgdb.CVEMatch{{CVE: "CVE-2026-1", Confidence: "version_in_range", Address: "198.51.100.1", Port: 80, Proto: "tcp",
		Product: "nginx", ProductVersion: "1.27.3", Status: "open", Summary: "Request smuggling"}}
	text, isErr := call(cveCtx(), mcp.ToolCVEMatches, map[string]any{"cve_id": "cve-2026-1", "min_confidence": "version_in_range", "limit": 5.0})
	if isErr || !strings.Contains(text, "CVE-2026-1 [version_in_range] 198.51.100.1:80/tcp nginx 1.27.3 (open): Request smuggling") {
		t.Errorf("matches = %q", text)
	}
	if matches.listed != (pgdb.ListCVEMatches{CVE: "CVE-2026-1", MinConfidence: "version_in_range", Limit: 5}) {
		t.Errorf("listed with %+v", matches.listed)
	}
	matches.listErr = pgdb.ErrConfidence
	if text, isErr := call(cveCtx(), mcp.ToolCVEMatches, map[string]any{"min_confidence": "sure"}); !isErr || !strings.Contains(text, "min_confidence") {
		t.Errorf("a bad confidence = %q", text)
	}
	matches.listErr = errors.New("down")
	if text, isErr := call(cveCtx(), mcp.ToolCVEMatches, map[string]any{}); !isErr || !strings.Contains(text, "Could not list") {
		t.Errorf("a store that failed = %q", text)
	}

	text, isErr = call(cveCtx(), mcp.ToolCVELookup, map[string]any{"cve_id": " cve-2026-1 "})
	var d pgdb.CVEDetail
	if isErr || json.Unmarshal([]byte(text), &d) != nil || d.ID != "CVE-2026-1" || cves.asked != 7 {
		t.Errorf("lookup = %q (asked for engagement %d)", text, cves.asked)
	}
	cves.err = pgdb.ErrNotFound
	if text, isErr := call(cveCtx(), mcp.ToolCVELookup, map[string]any{"cve_id": "CVE-2026-9"}); !isErr || !strings.Contains(text, "is not held") {
		t.Errorf("an unknown CVE = %q", text)
	}
	cves.err = errors.New("down")
	if text, isErr := call(cveCtx(), mcp.ToolCVELookup, map[string]any{"cve_id": "CVE-2026-9"}); !isErr || !strings.Contains(text, "Could not read") {
		t.Errorf("a store that failed = %q", text)
	}

	text, isErr = call(cveCtx(), mcp.ToolAssertCVE, map[string]any{"cve_id": "cve-2026-2", "product": "OpenSSH", "vendor": "OpenBSD", "affected_range": "< 9.3", "reference": "https://advisories.example.org/1"})
	if isErr || !strings.Contains(text, "3 CVE match(es)") {
		t.Errorf("assert = %q", text)
	}
	if a := matches.asserted[0]; a.EngagementID != 7 || a.CVE != "CVE-2026-2" || a.AssertedBy != "agent" || a.Reference != "https://advisories.example.org/1" {
		t.Errorf("asserted %+v", a)
	}
	if len(matches.correlated) != 1 || bus.count() != 1 || bus.last().Type != events.TypeCVEAsserted || bus.last().EngagementID != 7 {
		t.Errorf("correlated %v, published %+v", matches.correlated, bus.last())
	}
	matches.corrErr = errors.New("down")
	if _, isErr := call(cveCtx(), mcp.ToolAssertCVE, map[string]any{"cve_id": "CVE-2026-2", "product": "OpenSSH", "affected_range": "< 9.3"}); isErr {
		t.Error("an assertion kept but not yet matched was reported as refused")
	}
	matches.assertErr = pgdb.ErrUnknownProduct
	if text, isErr := call(cveCtx(), mcp.ToolAssertCVE, map[string]any{"cve_id": "CVE-2026-2", "product": "Appliance", "affected_range": "< 9.3"}); !isErr || !strings.Contains(text, "not kept") {
		t.Errorf("an unknown product = %q", text)
	}
	if bus.count() != 2 {
		t.Errorf("%d events, want one per kept assertion", bus.count())
	}
}
