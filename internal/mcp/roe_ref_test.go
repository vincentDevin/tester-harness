package mcp

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// TestExecNamesTheRoEItWasAdmittedUnder checks a call reports the Rules of
// Engagement in force when it was admitted, in its running and its terminal
// event, even when a new version is signed while it runs.
func TestExecNamesTheRoEItWasAdmittedUnder(t *testing.T) {
	s := NewServer(zap.NewNop())
	var (
		mu    sync.Mutex
		infos []toolapi.ExecInfo
	)
	s.SetExecObserver(func(i toolapi.ExecInfo) {
		mu.Lock()
		defer mu.Unlock()
		infos = append(infos, i)
	})
	v1, v2 := sandbox.RoERef{RoEID: 1, SignoffID: 10}, sandbox.RoERef{RoEID: 2, SignoffID: 20}
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "app.example.com", sandbox.EngagementState{RoE: v1})
	s.RegisterTool(toolapi.Tool{Name: "probe"}, func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		b.SetRoE(v2) // the operator signs v2 while this call runs
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	ctx := sandbox.WithBinder(context.Background(), b)

	for _, want := range []sandbox.RoERef{v1, v2} {
		mu.Lock()
		infos = nil
		mu.Unlock()
		if _, _, err := s.CallTool(ctx, "probe", nil); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if len(infos) != 2 {
			t.Fatalf("observed %d events, want running + terminal", len(infos))
		}
		for _, i := range infos {
			if got := (sandbox.RoERef{RoEID: i.RoEID, SignoffID: i.SignoffID}); got != want || i.EngagementID != 7 {
				t.Errorf("%s event names %+v (engagement %d), want %+v", i.Exec.Status, got, i.EngagementID, want)
			}
		}
		mu.Unlock()
	}

	// Unbound calls name no RoE.
	b.Unbind()
	mu.Lock()
	infos = nil
	mu.Unlock()
	if _, _, err := s.CallTool(context.Background(), "probe", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, i := range infos {
		if i.RoEID != 0 || i.SignoffID != 0 {
			t.Errorf("an unbound call named RoE %d / signoff %d", i.RoEID, i.SignoffID)
		}
	}
}
