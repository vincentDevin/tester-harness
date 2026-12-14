package builtin

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const (
	tmuxWorkspaceDir   = "/workspace"
	tmuxDefaultSession = "agent-main"
	tmuxToolTimeout    = 120 * time.Second
	tmuxMaxOutputBytes = 64 * 1024
)

var tmuxSessionNameRe = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`)

var (
	reTmuxToolNoServer  = regexp.MustCompile(`(?i)no server running|no sessions|error connecting to .*\(no such file or directory\)`)
	reTmuxToolNoSession = regexp.MustCompile(`(?i)can't find session|can't find pane|session not found`)
	reTmuxToolDuplicate = regexp.MustCompile(`(?i)duplicate session`)
)

func validTmuxSessionName(s string) bool { return tmuxSessionNameRe.MatchString(s) }

// deriveSessionName picks the tmux session for a call. While an engagement is
// bound, every session lives under that engagement's namespace, so an override
// can never reach another engagement's shell.
func deriveSessionName(override string, engID int64) (string, error) {
	own := ""
	if engID > 0 {
		own = fmt.Sprintf("engagement-%d", engID)
	}
	s := strings.TrimSpace(override)
	if s == "" {
		if own != "" {
			return own, nil
		}
		return tmuxDefaultSession, nil
	}
	if !validTmuxSessionName(s) {
		return "", fmt.Errorf("invalid session name %q (allowed: letters/digits/_/- , first char not '-', <=64 chars)", s)
	}
	if own != "" && s != own && !strings.HasPrefix(s, own+"-") {
		s = own + "-" + s
		if !validTmuxSessionName(s) {
			return "", fmt.Errorf("session name %q is too long once scoped to %s", override, own)
		}
	}
	return s, nil
}

func resolveEngagementID(ctx context.Context) int64 {
	id, _, _ := sandbox.AttributionFromContext(ctx)
	return id
}

// engagementSandbox is the sandbox the call was routed to, or def when it was
// not routed.
func engagementSandbox(ctx context.Context, def sandbox.Config) sandbox.Config {
	if c, ok := sandbox.ConfigFromContext(ctx); ok {
		return c
	}
	return def
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func tailTruncate(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := s[len(s)-maxBytes:]
	return fmt.Sprintf("... [output truncated; showing last %d bytes] ...\n%s", maxBytes, cut)
}

func ensureSessionArgs(name string) []string {
	return []string{"new-session", "-d", "-s", name, "-c", tmuxWorkspaceDir}
}

func sendLiteralArgs(name, cmd string) []string {
	return []string{"send-keys", "-t", name, "-l", "--", cmd}
}

func sendEnterArgs(name string) []string {
	return []string{"send-keys", "-t", name, "Enter"}
}

func captureArgs(name string, lines int) []string {
	return []string{"capture-pane", "-p", "-t", name, "-S", fmt.Sprintf("-%d", lines)}
}

func runTmux(ctx context.Context, cfg sandbox.Config, args ...string) (stdout, stderr string, err error) {
	cmd := sandbox.Command(ctx, cfg, "tmux", args...)
	var so, se bytes.Buffer
	cmd.Stdout = &so
	cmd.Stderr = &se
	err = cmd.Run()
	return so.String(), se.String(), err
}

func tmuxErr(stderr string, err error) string {
	if s := strings.TrimSpace(stderr); s != "" {
		return s
	}
	if err != nil {
		return err.Error()
	}
	return "tmux command failed"
}

// ShellGate applies the rules-of-engagement gate to a free-form shell line; a
// non-nil result means the command must not run (rejected, planned or denied).
type ShellGate func(ctx context.Context, toolName, command string) *toolapi.ToolResult

func registerTmuxTools(mcpServer *mcp.Server, defaultSandbox sandbox.Config, gate ShellGate, logger *zap.Logger) {
	sendTool := toolapi.Tool{
		Name:             mcp.ToolTmuxSend,
		ShortDescription: "Send a command into a PERSISTENT tmux shell in the sandbox (survives between tool calls).",
		Description: "Run a command in a persistent tmux session inside your sandbox, then return what the pane shows. " +
			"Unlike `exec` (a fresh shell every call), this session SURVIVES between calls — use it to drive stateful, " +
			"interactive programs like msfconsole, evil-winrm, sqlmap --wizard, or a shell where you `export` vars and " +
			"`cd` and expect them to persist. The session is keyed to the active engagement (or a shared 'agent-main' " +
			"session when none is active); pass `session` to use a separate named one. For SLOW output (large scans, " +
			"hashcat), the first capture may be incomplete — call tmux-capture again to poll for more.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"command": map[string]interface{}{
					"type":        "string",
					"description": "The command / keystrokes to type into the pane (required).",
				},
				"session": map[string]interface{}{
					"type":        "string",
					"description": "Optional session name override (letters/digits/_/-, first char not '-'). Defaults to engagement-<id> or 'agent-main'.",
				},
				"enter": map[string]interface{}{
					"type":        "boolean",
					"description": "Press Enter after the text to submit it. Default true. Set false to type without submitting (e.g. answering a prompt).",
				},
				"wait_ms": map[string]interface{}{
					"type":        "integer",
					"description": "Milliseconds to wait after sending before capturing the pane. Default 500, max 10000.",
				},
				"capture_lines": map[string]interface{}{
					"type":        "integer",
					"description": "Lines of pane scrollback to return. Default 40, max 2000.",
				},
			},
			"required": []string{"command"},
		},
	}
	mcpServer.RegisterTool(sendTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		cfg := engagementSandbox(ctx, defaultSandbox)
		if !cfg.Enabled {
			return errResult("tmux tools require the sandbox (SANDBOX_ENABLED=false); persistent sessions live inside the Kali container."), nil
		}
		command, _ := args["command"].(string)
		if strings.TrimSpace(command) == "" {
			return errResult("Missing `command`."), nil
		}
		// The command runs in a sandbox shell exactly like `exec`, so it gets the
		// same scope, unsafe-shell, approval, dry-run and rate-limit gate.
		if gate != nil {
			if blocked := gate(ctx, mcp.ToolTmuxSend, command); blocked != nil {
				return blocked, nil
			}
		}
		enter := true
		if v, ok := args["enter"].(bool); ok {
			enter = v
		}
		waitMs := 500
		if v, ok := toInt64(args["wait_ms"]); ok {
			waitMs = clampInt(int(v), 0, 10000)
		}
		captureLines := 40
		if v, ok := toInt64(args["capture_lines"]); ok {
			captureLines = clampInt(int(v), 1, 2000)
		}
		override, _ := args["session"].(string)
		session, err := deriveSessionName(override, resolveEngagementID(ctx))
		if err != nil {
			return errResult(err.Error()), nil
		}

		ctx, cancel := context.WithTimeout(ctx, tmuxToolTimeout)
		defer cancel()

		if _, stderr, err := runTmux(ctx, cfg, ensureSessionArgs(session)...); err != nil && !reTmuxToolDuplicate.MatchString(stderr) {
			return errResult(fmt.Sprintf("tmux: failed to open session %q: %s", session, tmuxErr(stderr, err))), nil
		}

		if _, stderr, err := runTmux(ctx, cfg, sendLiteralArgs(session, command)...); err != nil {
			return errResult(fmt.Sprintf("tmux: failed to send to %q: %s", session, tmuxErr(stderr, err))), nil
		}

		if enter {
			if _, stderr, err := runTmux(ctx, cfg, sendEnterArgs(session)...); err != nil {
				return errResult(fmt.Sprintf("tmux: failed to send Enter to %q: %s", session, tmuxErr(stderr, err))), nil
			}
		}

		if waitMs > 0 {
			select {
			case <-time.After(time.Duration(waitMs) * time.Millisecond):
			case <-ctx.Done():
				return errResult("tmux-send: cancelled while waiting for output"), nil
			}
		}
		stdout, stderr, err := runTmux(ctx, cfg, captureArgs(session, captureLines)...)
		if err != nil {
			return errResult(fmt.Sprintf("tmux: sent ok but capture of %q failed: %s", session, tmuxErr(stderr, err))), nil
		}
		logger.Debug("tmux-send", zap.String("session", session), zap.Bool("enter", enter), zap.Int("wait_ms", waitMs))
		return jsonResult(map[string]interface{}{
			"session": session,
			"sent":    command,
			"enter":   enter,
			"lines":   captureLines,
			"output":  tailTruncate(stdout, tmuxMaxOutputBytes),
		}), nil
	})

	captureTool := toolapi.Tool{
		Name:             mcp.ToolTmuxCapture,
		ShortDescription: "Read the current contents of a persistent tmux pane in the sandbox (no input sent).",
		Description: "Capture (read) the current pane of a persistent tmux session WITHOUT sending anything — use it to poll " +
			"for more output after a slow tmux-send command, or to re-read a session's screen. Targets the active " +
			"engagement's session by default (or 'agent-main'); pass `session` for a named one. Does NOT create a session.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"session": map[string]interface{}{
					"type":        "string",
					"description": "Optional session name override. Defaults to engagement-<id> or 'agent-main'.",
				},
				"lines": map[string]interface{}{
					"type":        "integer",
					"description": "Lines of pane scrollback to return. Default 100, max 2000.",
				},
			},
		},
	}
	mcpServer.RegisterTool(captureTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		cfg := engagementSandbox(ctx, defaultSandbox)
		if !cfg.Enabled {
			return errResult("tmux tools require the sandbox (SANDBOX_ENABLED=false); persistent sessions live inside the Kali container."), nil
		}
		lines := 100
		if v, ok := toInt64(args["lines"]); ok {
			lines = clampInt(int(v), 1, 2000)
		}
		override, _ := args["session"].(string)
		session, err := deriveSessionName(override, resolveEngagementID(ctx))
		if err != nil {
			return errResult(err.Error()), nil
		}

		ctx, cancel := context.WithTimeout(ctx, tmuxToolTimeout)
		defer cancel()

		stdout, stderr, err := runTmux(ctx, cfg, captureArgs(session, lines)...)
		if err != nil {
			if reTmuxToolNoSession.MatchString(stderr) || reTmuxToolNoServer.MatchString(stderr) {
				return errResult(fmt.Sprintf("No tmux session %q yet — run tmux-send first to start one.", session)), nil
			}
			return errResult(fmt.Sprintf("tmux: capture of %q failed: %s", session, tmuxErr(stderr, err))), nil
		}
		return jsonResult(map[string]interface{}{
			"session": session,
			"lines":   lines,
			"output":  tailTruncate(stdout, tmuxMaxOutputBytes),
		}), nil
	})

	logger.Info("tmux session tools registered",
		zap.Strings("tools", []string{mcp.ToolTmuxSend, mcp.ToolTmuxCapture}),
		zap.Bool("sandbox_enabled", defaultSandbox.Enabled),
	)
}
