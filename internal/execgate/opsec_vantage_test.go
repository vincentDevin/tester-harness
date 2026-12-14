package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sandbox"
)

func TestApplyOpsecUserAgentUsesVantageHeaderCasing(t *testing.T) {
	e := setupTestExecutor(t)
	t.Setenv(opsecprofile.EnvOpsec, "")
	t.Setenv(opsecprofile.EnvUserAgent, "")
	headerTool := &config.ToolConfig{Name: "ffuf", Command: "ffuf", Opsec: &config.OpsecConfig{UAFlag: "-H", UATemplate: "User-Agent: {ua}"}}
	base := opsecprofile.WithUserAgent(context.Background(), "ua")
	lower := opsecprofile.WithVantageProfile(base, opsecprofile.VantageProfile{HeaderCasing: opsecprofile.HeaderCaseLower})
	canon := opsecprofile.WithVantageProfile(base, opsecprofile.VantageProfile{HeaderCasing: opsecprofile.HeaderCaseCanonical})
	if got := joinArgv(e.applyOpsecUserAgent(lower, headerTool, map[string]interface{}{}, []string{"-u", "x"})); got != "-u|x|-H|user-agent: ua" {
		t.Errorf("lower casing = %q", got)
	}
	if got := joinArgv(e.applyOpsecUserAgent(canon, headerTool, map[string]interface{}{}, []string{"-u", "x"})); got != "-u|x|-H|User-Agent: ua" {
		t.Errorf("canonical casing = %q", got)
	}
	// A native flag tool is unaffected by header casing.
	native := &config.ToolConfig{Name: "wpscan", Command: "wpscan", Opsec: &config.OpsecConfig{UAFlag: "--user-agent"}}
	if got := joinArgv(e.applyOpsecUserAgent(lower, native, map[string]interface{}{}, []string{"--url", "x"})); got != "--url|x|--user-agent|ua" {
		t.Errorf("native tool = %q", got)
	}
}

func TestSandboxConfigForCarriesVantageProfileEnv(t *testing.T) {
	e := setupTestExecutor(t)
	profile := opsecprofile.VantageProfile{
		Vantage: "kl", TLSProfile: "tls-b", H2Profile: "h2-a",
		HeaderOrder: []string{"accept", "user-agent"}, HeaderCasing: opsecprofile.HeaderCaseLower,
		PacingDistribution: "lognormal", PacingScale: 1.2,
	}
	ctx := opsecprofile.WithVantageProfile(sandbox.WithConfig(context.Background(), sandbox.Config{
		Enabled: true, ContainerName: "box", Zone: "kl", Env: []string{"EXISTING=1"},
	}), profile)
	cfg := e.sandboxConfigFor(ctx)
	joined := strings.Join(cfg.Env, "\n")
	for _, want := range []string{"EXISTING=1", opsecprofile.EnvVantage + "=kl", opsecprofile.EnvTLSProfile + "=tls-b",
		opsecprofile.EnvH2Profile + "=h2-a", opsecprofile.EnvHeaderOrder + "=accept,user-agent",
		opsecprofile.EnvHeaderCasing + "=lower"} {
		if !strings.Contains(joined, want) {
			t.Errorf("sandbox env missing %q:\n%s", want, joined)
		}
	}
	if cfg.ContainerName != "box" || cfg.Zone != "kl" {
		t.Errorf("config changed unexpectedly: %+v", cfg)
	}
	// Without a profile, only configured env is carried.
	plain := e.sandboxConfigFor(sandbox.WithConfig(context.Background(), sandbox.Config{Env: []string{"A=1"}}))
	if strings.Join(plain.Env, ",") != "A=1" {
		t.Errorf("plain env = %v", plain.Env)
	}
}
