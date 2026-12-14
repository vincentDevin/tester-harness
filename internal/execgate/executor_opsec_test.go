package execgate

import (
	"context"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/opsecprofile"
)

// TestApplyOpsecUserAgent pins the opsec UA-normalization injection on the
// build-args path (B2): additive, default-off, and never overriding a user-set
// User-Agent.
func TestApplyOpsecUserAgent(t *testing.T) {
	e := setupTestExecutor(t)

	headerTool := &config.ToolConfig{Name: "ffuf", Command: "ffuf", Opsec: &config.OpsecConfig{UAFlag: "-H", UATemplate: "User-Agent: {ua}"}}
	nativeTool := &config.ToolConfig{Name: "wpscan", Command: "wpscan", Opsec: &config.OpsecConfig{UAFlag: "--user-agent"}}
	noOpsecTool := &config.ToolConfig{Name: "plain", Command: "plain"}

	// Keep global posture out of the way for the ctx-driven cases.
	t.Setenv(opsecprofile.EnvOpsec, "")
	t.Setenv(opsecprofile.EnvUserAgent, "")

	ctxUA := opsecprofile.WithUserAgent(context.Background(), "my-ua")
	bare := context.Background()

	t.Run("header tool injects when posture UA present", func(t *testing.T) {
		got := e.applyOpsecUserAgent(ctxUA, headerTool, map[string]interface{}{}, []string{"-u", "http://x"})
		if joinArgv(got) != "-u|http://x|-H|User-Agent: my-ua" {
			t.Errorf("got %v", got)
		}
	})

	t.Run("native flag defaults template to {ua}", func(t *testing.T) {
		got := e.applyOpsecUserAgent(ctxUA, nativeTool, map[string]interface{}{}, []string{"--url", "x"})
		if joinArgv(got) != "--url|x|--user-agent|my-ua" {
			t.Errorf("got %v", got)
		}
	})

	t.Run("no posture UA, no global = no injection", func(t *testing.T) {
		got := e.applyOpsecUserAgent(bare, headerTool, map[string]interface{}{}, []string{"-u", "x"})
		if joinArgv(got) != "-u|x" {
			t.Errorf("got %v, want untouched", got)
		}
	})

	t.Run("tool without opsec metadata is untouched", func(t *testing.T) {
		got := e.applyOpsecUserAgent(ctxUA, noOpsecTool, map[string]interface{}{}, []string{"-u", "x"})
		if joinArgv(got) != "-u|x" {
			t.Errorf("got %v, want untouched", got)
		}
	})

	t.Run("never override a flag already present", func(t *testing.T) {
		got := e.applyOpsecUserAgent(ctxUA, headerTool, map[string]interface{}{}, []string{"-H", "User-Agent: mine"})
		if joinArgv(got) != "-H|User-Agent: mine" {
			t.Errorf("got %v, want untouched (user set -H)", got)
		}
	})

	t.Run("never override a flag in additional_args", func(t *testing.T) {
		got := e.applyOpsecUserAgent(ctxUA, nativeTool, map[string]interface{}{"additional_args": "--user-agent custom"}, []string{"--url", "x"})
		if joinArgv(got) != "--url|x" {
			t.Errorf("got %v, want untouched (user set UA in additional_args)", got)
		}
	})

	t.Run("global posture supersedes and injects without ctx UA", func(t *testing.T) {
		t.Setenv(opsecprofile.EnvOpsec, "stealth")
		t.Setenv(opsecprofile.EnvUserAgent, "global-ua")
		got := e.applyOpsecUserAgent(bare, headerTool, map[string]interface{}{}, []string{"-u", "x"})
		if joinArgv(got) != "-u|x|-H|User-Agent: global-ua" {
			t.Errorf("got %v, want global UA injected", got)
		}
	})
}
