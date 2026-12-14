package mcp

import (
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

// Start times tie on coarse clocks: eviction must still drop the oldest.
func TestExecutionEvictionIgnoresTiedStartTimes(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.maxExecutionsInMemory = 3
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var ids []string
	s.mu.Lock()
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("exec-%d", i)
		ids = append(ids, id)
		s.addExecution(&toolapi.ToolExecution{ID: id, ToolName: "ok", StartTime: at})
	}
	s.mu.Unlock()

	for i, id := range ids {
		_, kept := s.GetExecution(id)
		if want := i >= 3; kept != want {
			t.Errorf("%s kept = %v, want %v", id, kept, want)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.execSeq) != len(s.executions) {
		t.Errorf("sequence map holds %d entries for %d executions", len(s.execSeq), len(s.executions))
	}
}
