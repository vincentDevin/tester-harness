package serve

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/capability"
	"tester-harness/internal/mcp"
	"tester-harness/internal/skills"
	"tester-harness/internal/toolapi"
)

func capabilityActive(t *testing.T, id int64, kind, name, content string) capability.Active {
	t.Helper()
	m, err := capability.Parse([]byte(`{"schema_version":1,"kind":"` + kind + `","name":"` + name + `","content":` + content + `,"provenance":{"lesson_id":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := m.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	return capability.Active{ID: id, Kind: kind, Name: name, ContentHash: hash, Manifest: m}
}

func TestCapabilityApplierSwapsAndRestores(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	called := false
	srv.RegisterTool(toolapi.Tool{
		Name: "httpx", Description: "base description", InputSchema: map[string]any{"type": "object"},
	}, func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		called = true
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	sm := skills.NewManager(t.TempDir(), zap.NewNop())
	reg := capability.NewRegistry(capabilityApplier(srv, sm, zap.NewNop()))

	// Tool metadata.
	toolRev := capabilityActive(t, 1, capability.KindTool, "httpx", `{"description":"reloaded description","short_description":"short"}`)
	if err := reg.Apply(toolRev); err != nil {
		t.Fatalf("apply tool metadata: %v", err)
	}
	var found toolapi.Tool
	for _, td := range srv.GetAllTools() {
		if td.Name == "httpx" {
			found = td
		}
	}
	if found.Description != "reloaded description" || found.ShortDescription != "short" {
		t.Fatalf("tool metadata after apply = %+v", found)
	}
	// The handler and gates are untouched: calling the tool still reaches it.
	res, _, err := srv.CallTool(context.Background(), "httpx", map[string]any{})
	if err != nil || res == nil || res.IsError || !called {
		t.Fatalf("tool call after metadata swap = %+v, %v (called=%v)", res, err, called)
	}
	if err := reg.ReplaceAll(nil); err != nil {
		t.Fatal(err)
	}
	for _, td := range srv.GetAllTools() {
		if td.Name == "httpx" && td.Description != "base description" {
			t.Errorf("tool description after reset = %q", td.Description)
		}
	}

	// Skill overlay and removal.
	skillRev := capabilityActive(t, 2, capability.KindSkill, "web-recon", `{"content":"# Reloaded skill"}`)
	if err := reg.Apply(skillRev); err != nil {
		t.Fatalf("apply skill: %v", err)
	}
	sk, err := sm.LoadSkill("web-recon")
	if err != nil || sk.Content != "# Reloaded skill" || !strings.Contains(sk.Path, "capability://skill/") {
		t.Fatalf("overlaid skill = %+v, %v", sk, err)
	}
	names, _ := sm.ListSkills()
	if len(names) != 1 || names[0] != "web-recon" {
		t.Errorf("ListSkills = %v", names)
	}
	if err := reg.ReplaceAll(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sm.LoadSkill("web-recon"); err == nil {
		t.Error("skill overlay survived removal")
	}

	// Prompt fragment resource.
	promptRev := capabilityActive(t, 3, capability.KindPrompt, "triage", `{"content":"Prefer verified findings."}`)
	if err := reg.Apply(promptRev); err != nil {
		t.Fatalf("apply prompt: %v", err)
	}
	if text, ok := srv.PromptFragment("triage"); !ok || text != "Prefer verified findings." {
		t.Errorf("prompt fragment = %q, %v", text, ok)
	}
	if err := reg.ReplaceAll(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.PromptFragment("triage"); ok {
		t.Error("prompt fragment survived removal")
	}
}

func TestCapabilityApplierFailuresRestorePrevious(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	sm := skills.NewManager(t.TempDir(), zap.NewNop())
	reg := capability.NewRegistry(capabilityApplier(srv, sm, zap.NewNop()))

	// A revision for a tool that is not registered fails and changes nothing.
	if err := reg.Apply(capabilityActive(t, 1, capability.KindTool, "missing", `{"description":"x"}`)); err == nil {
		t.Fatal("applying metadata to a missing tool succeeded")
	}
	if len(reg.Snapshot()) != 0 {
		t.Errorf("snapshot after failed apply = %+v", reg.Snapshot())
	}

	// A failing second apply restores the previous active skill.
	if err := reg.Apply(capabilityActive(t, 2, capability.KindSkill, "web", `{"content":"v1"}`)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Apply(capabilityActive(t, 3, capability.KindTool, "missing", `{"description":"x"}`)); err == nil {
		t.Fatal("expected the second apply to fail")
	}
	found := false
	for _, a := range reg.Snapshot() {
		if a.Kind == capability.KindSkill && a.Name == "web" {
			found = a.ID == 2
		}
	}
	if !found {
		t.Errorf("active after failed apply = %+v, want id 2", reg.Snapshot())
	}
	if sk, err := sm.LoadSkill("web"); err != nil || sk.Content != "v1" {
		t.Errorf("skill after failed apply = %+v, %v", sk, err)
	}

	// Applier error paths.
	if err := capabilityApplier(nil, sm, zap.NewNop())(map[string]capability.Active{}); err == nil {
		t.Error("nil server applier succeeded")
	}
	bad := capabilityActive(t, 4, capability.KindSkill, "web", `{"content":"v2"}`)
	bad.Manifest.Content = []byte(`{"content":"v2","extra":1}`)
	if err := applyCapability(srv, sm, bad); err == nil {
		t.Error("applyCapability accepted invalid content")
	}
	badTool := capabilityActive(t, 5, capability.KindTool, "httpx", `{"description":"d"}`)
	badTool.Manifest.Content = []byte(`{"bad":1}`)
	if err := applyCapability(srv, sm, badTool); err == nil {
		t.Error("applyCapability accepted invalid tool content")
	}
	if err := applyCapability(srv, nil, capabilityActive(t, 6, capability.KindSkill, "web", `{"content":"v"}`)); err == nil {
		t.Error("applyCapability without a skills manager succeeded")
	}
	if err := applyCapability(srv, sm, capability.Active{Kind: "scope", Name: "x"}); err == nil {
		t.Error("applyCapability accepted an immutable kind")
	}
	if err := removeCapability(srv, sm, capability.Active{Kind: "scope", Name: "x"}); err == nil {
		t.Error("removeCapability accepted an immutable kind")
	}
	if err := removeCapability(srv, nil, capability.Active{Kind: capability.KindSkill, Name: "web"}); err != nil {
		t.Errorf("removeCapability without skills manager = %v", err)
	}
}

func TestCapabilityApplierReportsPromptDocumentError(t *testing.T) {
	t.Parallel()
	apply := capabilityApplier(mcp.NewServer(zap.NewNop()), skills.NewManager(t.TempDir(), zap.NewNop()), zap.NewNop())
	bad := capability.Active{
		ID: 1, Kind: capability.KindPrompt, Name: "triage", ContentHash: "bad",
		Manifest: capability.Manifest{SchemaVersion: 1, Kind: capability.KindPrompt, Name: "triage", Content: []byte(`"not an object"`)},
	}
	if err := apply(map[string]capability.Active{"prompt/triage": bad}); err == nil || !strings.Contains(err.Error(), "prompt triage document") {
		t.Fatalf("apply invalid prompt = %v, want a document error", err)
	}
}
