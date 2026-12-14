package mcp

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

// No record, no run: a sandbox-routed call whose admission cannot be recorded
// is refused before its handler runs. Control-plane tools are not held to it.
func TestAdmissionMustBeRecorded(t *testing.T) {
	s := NewServer(zap.NewNop())
	ran := map[string]int{}
	handler := func(name string) toolapi.ToolHandler {
		return func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			ran[name]++
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
		}
	}
	s.RegisterTool(toolapi.Tool{Name: "nmap"}, handler("nmap"))
	s.RegisterTool(toolapi.Tool{Name: ToolGetEngagement}, handler(ToolGetEngagement))

	var admitErr error
	var admitted []string
	s.SetAdmission(func(_ context.Context, info toolapi.ExecInfo) error {
		admitted = append(admitted, info.Exec.ToolName+":"+info.Exec.Status)
		return admitErr
	})
	var observed []toolapi.ExecInfo
	s.SetExecObserver(func(info toolapi.ExecInfo) { observed = append(observed, info) })

	admitErr = errors.New("activity store unreachable")
	if _, _, err := s.CallTool(context.Background(), "nmap", nil); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("unrecorded call = %v, want ErrAuditUnavailable", err)
	}
	if ran["nmap"] != 0 || len(observed) != 0 {
		t.Fatalf("the refused call ran (%d) or was observed (%d)", ran["nmap"], len(observed))
	}
	if _, _, err := s.CallTool(context.Background(), ToolGetEngagement, nil); err != nil || ran[ToolGetEngagement] != 1 {
		t.Fatalf("a control-plane read was refused: %v", err)
	}

	admitErr = nil
	if _, _, err := s.CallTool(context.Background(), "nmap", nil); err != nil || ran["nmap"] != 1 {
		t.Fatalf("recorded call = %v, ran %d", err, ran["nmap"])
	}
	if len(admitted) != 2 || admitted[1] != "nmap:running" {
		t.Errorf("admissions = %v; a control-plane tool must not be admitted", admitted)
	}
	// The observer sees the running state as already admitted, and the end
	// of the call as not.
	var nmap []toolapi.ExecInfo
	for _, info := range observed {
		if info.Exec.ToolName == "nmap" {
			nmap = append(nmap, info)
		}
	}
	if len(nmap) != 2 || !nmap[0].Admitted || nmap[1].Admitted || nmap[1].Exec.Status != "completed" {
		t.Errorf("observed nmap states = %+v", nmap)
	}
}
