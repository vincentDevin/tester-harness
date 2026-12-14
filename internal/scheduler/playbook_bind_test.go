package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

type fakeEngagements struct {
	eng pgdb.Engagement
	err error
}

func (f fakeEngagements) Get(_ context.Context, id int64) (pgdb.Engagement, error) {
	if f.err != nil {
		return pgdb.Engagement{}, f.err
	}
	if f.eng.ID != id {
		return pgdb.Engagement{}, fmt.Errorf("engagement %d %w", id, pgdb.ErrNotFound)
	}
	return f.eng, nil
}

// probeScheduler returns a scheduler whose server has a "probe" tool that
// records the engagement id and hostnames bound on each call's context.
func probeScheduler(t *testing.T, lookup engagementLookup) (*Scheduler, *[]string) {
	t.Helper()
	var seen []string
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "probe"}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		sc, engID := sandbox.ScopeFromContext(ctx)
		seen = append(seen, fmt.Sprintf("eng=%d hosts=%s", engID, strings.Join(sc.Hostnames, ",")))
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	s := New(nil, nil, srv, nil, nil, nil, nil)
	s.engagements = lookup
	return s, &seen
}

func playbookJob(engagementID *int64) pgdb.ScheduledJob {
	return pgdb.ScheduledJob{
		ID:           1,
		Kind:         pgdb.JobKindPlaybook,
		EngagementID: engagementID,
		Spec:         json.RawMessage(`{"steps":[{"tool":"probe","args":{}},{"tool":"probe","args":{}}]}`),
	}
}

func TestPlaybookRunsUnderJobEngagement(t *testing.T) {
	id := int64(7)
	missing := int64(99)
	scoped := pgdb.Engagement{ID: 7, Target: "app.example.com", Scope: json.RawMessage(`{"hostnames":["app.example.com"]}`)}

	cases := []struct {
		name       string
		lookup     engagementLookup
		engagement *int64
		wantStatus string
		wantSeen   []string
		wantErr    string
	}{
		{"no engagement runs unbound", fakeEngagements{eng: scoped}, nil, pgdb.JobRunOK,
			[]string{"eng=0 hosts=", "eng=0 hosts="}, ""},
		{"engagement binds every step", fakeEngagements{eng: scoped}, &id, pgdb.JobRunOK,
			[]string{"eng=7 hosts=app.example.com", "eng=7 hosts=app.example.com"}, ""},
		{"unknown engagement fails closed", fakeEngagements{eng: scoped}, &missing, pgdb.JobRunError, nil, "not found"},
		{"store error fails closed", fakeEngagements{err: errors.New("db down")}, &id, pgdb.JobRunError, nil, "db down"},
		{"malformed scope fails closed", fakeEngagements{eng: pgdb.Engagement{ID: 7, Scope: json.RawMessage(`{`)}}, &id, pgdb.JobRunError, nil, "scope"},
		{"no store fails closed", nil, &id, pgdb.JobRunError, nil, "store not configured"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, seen := probeScheduler(t, tc.lookup)
			status, summary, _ := s.runPlaybook(context.Background(), playbookJob(tc.engagement))
			if status != tc.wantStatus {
				t.Fatalf("status = %q (%s), want %q", status, summary, tc.wantStatus)
			}
			if tc.wantErr != "" && !strings.Contains(summary, tc.wantErr) {
				t.Errorf("summary %q does not contain %q", summary, tc.wantErr)
			}
			if strings.Join(*seen, "|") != strings.Join(tc.wantSeen, "|") {
				t.Errorf("steps saw %v, want %v", *seen, tc.wantSeen)
			}
		})
	}
}

func TestSetEngagements(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, nil, nil)
	s.SetEngagements(nil)
	if s.engagements != nil {
		t.Fatal("a nil store must leave the lookup nil")
	}
	s.SetEngagements(new(pgdb.Engagements))
	if s.engagements == nil {
		t.Fatal("a non-nil store must be kept")
	}
}
