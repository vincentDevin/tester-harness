package serve

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/terminal"
)

// terminalEvery is how often a watched tmux pane is read.
const terminalEvery = time.Second

// terminalWatcher serves the console's view of engagements' tmux sessions.
// With per-engagement sandboxes it reads only an engagement's own container,
// and only one already running; otherwise the shared sandbox.
func terminalWatcher(sandboxes *engagementSandboxes, shared sandbox.Config, mask func(string) string) *terminal.Watcher {
	locate := func(context.Context, int64) (sandbox.Config, bool) { return shared, shared.Enabled }
	if sandboxes != nil {
		locate = func(ctx context.Context, engagementID int64) (sandbox.Config, bool) {
			m, err := sandboxes.manager(ctx)
			if err != nil {
				return sandbox.Config{}, false
			}
			return m.Lookup(ctx, engagementID)
		}
	}
	return terminal.New(locate, sandboxTmux, mask, terminalEvery)
}

// sandboxTmux runs tmux in a sandbox: its output, or an error carrying what
// tmux said on stderr.
func sandboxTmux(ctx context.Context, cfg sandbox.Config, args ...string) ([]byte, error) {
	cmd := sandbox.Command(ctx, cfg, "tmux", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
