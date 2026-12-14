package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/retest"
)

type stubOpener struct {
	err      error
	baseline int64
	ids      []int64
	by       string
}

func (s *stubOpener) Open(_ context.Context, baselineID int64, ids []int64, by string) (pgdb.RetestRun, pgdb.RoEDocument, error) {
	s.baseline, s.ids, s.by = baselineID, ids, by
	run := pgdb.RetestRun{ID: 5, BaselineEngagementID: baselineID, RetestEngagementID: 20, FindingIDs: []int64{1, 2}, NeedsSecrets: []string{"PASSWORD"}}
	return run, pgdb.RoEDocument{ID: 40, Version: 1}, s.err
}

func TestRetestEngagementTool(t *testing.T) {
	ctx := context.Background()
	opener, bus := &stubOpener{}, &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerRetestTool(srv, opener, bus, zap.NewNop())

	text, isErr := covACall(t, srv, ctx, mcp.ToolRetestEngagement, map[string]any{"baseline_engagement_id": 3.0, "finding_ids": []any{1.0, 2.0}})
	if isErr {
		t.Fatalf("retest_engagement: %s", text)
	}
	var out struct {
		Run          int64    `json:"retest_run_id"`
		Engagement   int64    `json:"retest_engagement_id"`
		NeedsSecrets []string `json:"needs_secrets"`
		Next         string   `json:"next"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Run != 5 || out.Engagement != 20 || !slices.Equal(out.NeedsSecrets, []string{"PASSWORD"}) || !strings.Contains(out.Next, "PASSWORD") {
		t.Errorf("result = %+v", out)
	}
	if opener.baseline != 3 || !slices.Equal(opener.ids, []int64{1, 2}) || opener.by != "agent" {
		t.Errorf("opened baseline %d findings %v by %q", opener.baseline, opener.ids, opener.by)
	}
	if bus.count() != 1 || bus.last().Type != events.TypeRetestOpened || bus.last().Source != events.SourceAgent ||
		bus.last().ToolName != mcp.ToolRetestEngagement {
		t.Errorf("published %+v, want one retest_opened by the agent", bus.last())
	}

	for name, tc := range map[string]struct {
		args map[string]any
		err  error
		want string
	}{
		"no baseline":                     {args: map[string]any{}, want: "baseline_engagement_id must be"},
		"a finding id that is no id":      {args: map[string]any{"baseline_engagement_id": 3.0, "finding_ids": []any{"one"}}, want: "finding_ids must be"},
		"a baseline without a signed RoE": {args: map[string]any{"baseline_engagement_id": 3.0}, err: retest.ErrNoSignedBaseline, want: "No retest was set up"},
		"an expired authorization":        {args: map[string]any{"baseline_engagement_id": 3.0}, err: pgdb.ErrRetestUnauthorized, want: "No retest was set up"},
		"a store that failed":             {args: map[string]any{"baseline_engagement_id": 3.0}, err: errors.New("down"), want: "Could not set up the retest"},
	} {
		opener.err = tc.err
		if text, isErr := covACall(t, srv, ctx, mcp.ToolRetestEngagement, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s: %q (error %v), want %q", name, text, isErr, tc.want)
		}
	}
	if bus.count() != 1 {
		t.Errorf("%d events after the refusals, want only the first retest's", bus.count())
	}

	bare := mcp.NewServer(zap.NewNop())
	registerRetestTool(bare, nil, nil, zap.NewNop())
	if text, isErr := covACall(t, bare, ctx, mcp.ToolRetestEngagement, map[string]any{"baseline_engagement_id": 3.0}); !isErr || !strings.Contains(text, "need the database") {
		t.Errorf("without Postgres: %q", text)
	}
}
