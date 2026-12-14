package serve

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/ticket"
)

// Setup checks the configured trackers: a usable one starts, and a
// misconfigured one stops the harness, saying why.
func TestSetupChecksTheTrackers(t *testing.T) {
	// Not parallel: sets process env.
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", filepath.Join(t.TempDir(), "instance-key"))
	dsn := pgtest.Acquire(t)

	good := writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\ntrackers:\n  - name: servicedesk\n    kind: webhook\n"+
		"    base_url: https://tickets.example.com/hooks/harness\n", dsn))
	h, err := Setup(context.Background(), good)
	if err != nil {
		t.Fatalf("Setup with a usable tracker: %v", err)
	}
	h.Close()

	bad := writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\ntrackers:\n  - name: remediation\n    kind: gitlab\n"+
		"    base_url: https://gitlab.example.com\n", dsn))
	if _, err := Setup(context.Background(), bad); !errors.Is(err, ticket.ErrConfig) {
		t.Errorf("Setup with a GitLab tracker that names no project = %v, want ticket.ErrConfig", err)
	}

	unreachable := writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\nconsole_url: harness.example.com/app/\n", dsn))
	if _, err := Setup(context.Background(), unreachable); err == nil || !strings.Contains(err.Error(), "console_url") {
		t.Errorf("Setup with a console_url that is not an address = %v", err)
	}
}
