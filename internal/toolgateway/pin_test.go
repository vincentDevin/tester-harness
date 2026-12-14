package toolgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

type engagementsByID map[int64]pgdb.Engagement

func (m engagementsByID) Get(_ context.Context, id int64) (pgdb.Engagement, error) {
	if e, ok := m[id]; ok {
		return e, nil
	}
	return pgdb.Engagement{}, fmt.Errorf("engagement %d %w", id, pgdb.ErrNotFound)
}

type decidingQueue struct {
	status string
	asked  []pgdb.CreateApprovalInput
}

func (q *decidingQueue) Create(_ context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	q.asked = append(q.asked, in)
	return pgdb.ApprovalRequest{ID: int64(len(q.asked))}, nil
}

func (q *decidingQueue) AwaitDecision(_ context.Context, id int64, _ time.Duration) (pgdb.ApprovalRequest, error) {
	return pgdb.ApprovalRequest{ID: id, Status: q.status}, nil
}

func TestGatewaySessionIsPinnedToOneTarget(t *testing.T) {
	s := mcp.NewServer(zap.NewNop())
	ran := 0
	for _, name := range []string{"probe", mcp.ToolGetEngagement} {
		s.RegisterTool(toolapi.Tool{Name: name}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			ran++
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
		})
	}
	s.SetTargetRefResolver(func(_ context.Context, kind, ref string) ([]string, error) {
		if kind == mcp.RefEngagement && ref == "8" {
			return []string{testTargetID(2).UUID.String()}, nil
		}
		return nil, nil
	})
	var refusals []string
	s.SetTargetPinObserver(func(_ context.Context, tool, reason string) { refusals = append(refusals, tool+": "+reason) })

	q := &decidingQueue{status: pgdb.ApprovalDenied}
	g := &Gateway{server: s, logger: zap.NewNop(),
		engagements: engagementsByID{
			7: {ID: 7, Target: "a.example.com", TargetID: testTargetID(1), Scope: json.RawMessage(`{}`)},
			8: {ID: 8, Target: "b.example.com", TargetID: testTargetID(2), Scope: json.RawMessage(`{}`)},
		},
		approval: execgate.OperatorApproval{Gate: q, Timeout: time.Second, Poll: time.Millisecond},
	}
	h := g.Handler()
	post := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		return rec
	}

	if rec := post("/tools/v1/tool/probe?engagement_id=7", `{}`); rec.Code != 200 {
		t.Fatalf("first engagement should bind and pin: %d %s", rec.Code, rec.Body)
	}
	// Another target: held for approval, denied, refused and reported.
	if rec := post("/tools/v1/tool/probe?engagement_id=8", `{}`); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "pinned") {
		t.Fatalf("cross-target bind must be refused when denied: %d %s", rec.Code, rec.Body)
	}
	if len(q.asked) != 1 || q.asked[0].EngagementID != 7 || q.asked[0].Args["to_target"] != "b.example.com" {
		t.Fatalf("the switch should be put to the operator against the pinned engagement: %+v", q.asked)
	}
	if len(refusals) != 1 {
		t.Fatalf("the refusal should reach the security observer, got %v", refusals)
	}
	// The pinned session's references are checked too (#84), even without binding.
	if rec := post("/tools/v1/tool/"+mcp.ToolGetEngagement, `{"id":8}`); rec.Code == 200 {
		t.Fatalf("a pinned gateway session must not read another target's engagement: %s", rec.Body)
	}
	if ran != 1 {
		t.Fatalf("refused calls must not run; ran %d", ran)
	}

	// Approved: the session moves to the new target.
	q.status = pgdb.ApprovalApproved
	if rec := post("/tools/v1/tool/probe?engagement_id=8", `{}`); rec.Code != 200 {
		t.Fatalf("approved switch should bind: %d %s", rec.Code, rec.Body)
	}
	q.status = pgdb.ApprovalDenied
	if rec := post("/tools/v1/tool/probe?engagement_id=7", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("after re-pinning, the old target needs approval again: %d %s", rec.Code, rec.Body)
	}
}
