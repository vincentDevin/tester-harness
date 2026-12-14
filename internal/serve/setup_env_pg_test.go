package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, path, body)
	return path
}

func TestSetupConfigErrors(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	if _, err := Setup(context.Background(), missing); err == nil || !strings.Contains(err.Error(), "load config") {
		t.Errorf("missing config: err = %v, want a load config error", err)
	}

	bad := writeConfig(t, "database:\n  dsn: \"postgres://%zz\"\n")
	if _, err := Setup(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "connect postgres") {
		t.Errorf("bad DSN: err = %v, want a connect postgres error", err)
	}
}

func TestSetupDSNFromEnvironment(t *testing.T) {
	// Not parallel: sets process env.
	dsn := pgtest.Acquire(t)
	t.Setenv("DATABASE_DSN", dsn)
	t.Setenv("EVIDENCE_DIR", t.TempDir())

	toolsDir := filepath.Join(t.TempDir(), "tools")
	writeFile(t, filepath.Join(toolsDir, "broken.yaml"), "name: [unterminated\n")
	h, err := Setup(context.Background(), writeConfig(t, fmt.Sprintf("security:\n  tools_dir: %q\n", toolsDir)))
	if err != nil {
		t.Fatalf("Setup with the DSN from the environment and an unreadable tool file: %v", err)
	}
	h.Close()
}

func TestSetupRolesAndGovernor(t *testing.T) {
	// Not parallel: sets process env.
	dsn := pgtest.Acquire(t)
	// A file where the evidence directory should be: the store is skipped.
	evidenceFile := filepath.Join(t.TempDir(), "evidence")
	writeFile(t, evidenceFile, "x")
	t.Setenv("EVIDENCE_DIR", filepath.Join(evidenceFile, "blobs"))
	t.Setenv("HARNESS_OPSEC", "stealth")
	t.Setenv("HARNESS_PACE_MIN_MS", "1")
	t.Setenv("HARNESS_MAX_CALLS_PER_ENGAGEMENT", "5")
	t.Setenv("INTERCEPT_FALLBACK", "ask")

	h, err := Setup(context.Background(), writeConfig(t, fmt.Sprintf(
		"database:\n  dsn: %q\nroles:\n  recon:\n    name: recon\n    enabled: true\n    opsec: paranoid\n    tools: [nmap, whois]\n", dsn)))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)

	if got := h.RoleToolsFor("recon"); !slices.Equal(got, []string{"nmap", "whois"}) {
		t.Errorf("RoleToolsFor(recon) = %v", got)
	}
	if got := h.RoleToolsFor(""); got != nil {
		t.Errorf("RoleToolsFor(empty) = %v, want none", got)
	}
	if got := h.RoleToolsFor("unknown"); got != nil {
		t.Errorf("RoleToolsFor(unknown) = %v, want none", got)
	}
	if got := h.RolePostureFor("recon"); got != "paranoid" {
		t.Errorf("RolePostureFor(recon) = %q, want paranoid", got)
	}
	if got := h.RolePostureFor(""); got != "" {
		t.Errorf("RolePostureFor(empty) = %q, want none", got)
	}
}

func TestSetupRecordsGatewayConnections(t *testing.T) {
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	dsn := pgtest.Acquire(t)
	h, err := Setup(context.Background(), writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\n", dsn)))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)

	ch, unsub := h.Bus.Subscribe(events.Filter{Type: events.TypeConnectionConnected})
	defer unsub()
	h.Server.GatewayConnection(mcp.ClientIdentity{Key: "key:7", Name: "scanner"}, "192.0.2.7:4000")

	select {
	case ev := <-ch:
		if ev.Title != "scanner" || ev.Payload["remote_addr"] != "192.0.2.7:4000" {
			t.Errorf("connect event = %+v", ev)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no connection_connected event")
	}
}

func TestSetupWiresPerEngagementSandboxes(t *testing.T) {
	// Not parallel: sets process env.
	dsn := pgtest.Acquire(t)
	base, state := fakeDocker(t)
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("SANDBOX_IMAGE", "sandbox-image:test")

	h, err := Setup(context.Background(), writeConfig(t, fmt.Sprintf(
		"database:\n  dsn: %q\nsandbox:\n  enabled: true\n  transport: docker\n  docker_bin: %q\n  docker_host: %q\n",
		dsn, base.DockerBin, state)))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var started struct {
		ID int64 `json:"id"`
	}
	authID := testAuthorizationID(t, dsn)
	text := callText(t, h, mcp.ToolStartEngagement, map[string]any{"name": "sandboxed", "target": "app.example.com", "authorization_id": float64(authID)})
	if err := json.Unmarshal([]byte(text), &started); err != nil || started.ID == 0 {
		t.Fatalf("parse engagement id from %q: %v", text, err)
	}
	bound, err := sandbox.BindEngagement(ctx, started.ID, "", "app.example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := h.Server.CallTool(bound, mcp.ToolFinishEngagement, map[string]any{"id": started.ID, "status": "complete"})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("finish_engagement: res=%+v err=%v", res, err)
	}
	// Finishing releases the engagement's sandbox through the configured docker.
	want := fmt.Sprintf("volume rm -f th-eng-%d-ws", started.ID)
	if len(callsMatching(fakeDockerCalls(t, state), want)) == 0 {
		t.Errorf("finishing the engagement did not remove its sandbox volumes (%q): %q", want, fakeDockerCalls(t, state))
	}
}
