package mcp

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

func TestCapabilityToolMetadataAndPromptResources(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	ran := false
	s.RegisterTool(toolapi.Tool{
		Name: "httpx", Description: "base description", ShortDescription: "base short",
		InputSchema: map[string]any{"type": "object"},
	}, func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		ran = true
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})

	if err := s.SetToolMetadata("httpx", "reloaded description", ""); err != nil {
		t.Fatalf("SetToolMetadata = %v", err)
	}
	defs := s.GetAllTools()
	if len(defs) != 1 || defs[0].Description != "reloaded description" || defs[0].ShortDescription != "base short" {
		t.Fatalf("tools after metadata overlay = %+v", defs)
	}
	if err := s.SetToolMetadata("httpx", "reloaded description", "new short"); err != nil {
		t.Fatalf("SetToolMetadata short = %v", err)
	}
	if defs := s.GetAllTools(); defs[0].ShortDescription != "new short" {
		t.Errorf("tools after short overlay = %+v", defs)
	}
	// The original handler is still the one invoked.
	if res, _, err := s.CallTool(context.Background(), "httpx", map[string]any{}); err != nil || res.IsError || !ran {
		t.Errorf("CallTool after overlay = %+v, %v (ran=%v)", res, err, ran)
	}
	if err := s.SetToolMetadata("missing", "x", ""); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("SetToolMetadata(missing) = %v", err)
	}
	s.ResetToolMetadata("httpx")
	if defs := s.GetAllTools(); defs[0].Description != "base description" || defs[0].ShortDescription != "base short" {
		t.Errorf("tools after reset = %+v", defs)
	}
	s.ResetToolMetadata("missing") // no-op

	// Prompt fragments as MCP resources.
	if got := PromptResourceURI("triage"); got != "capability://prompt/triage" {
		t.Errorf("PromptResourceURI = %q", got)
	}
	s.SetPromptFragment("triage", "prefer verified findings")
	if text, ok := s.PromptFragment("triage"); !ok || text != "prefer verified findings" {
		t.Errorf("PromptFragment = %q, %v", text, ok)
	}
	s.RemovePromptFragment("triage")
	if _, ok := s.PromptFragment("triage"); ok {
		t.Error("prompt fragment survived removal")
	}
	s.RemovePromptFragment("triage") // idempotent
}
