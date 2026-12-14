package execgate

import (
	"context"
	"fmt"
	"strings"

	"tester-harness/internal/intercept"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// gateCommand applies the engagement's rules-of-engagement policy (scope, deny
// lists, time windows, rate limits, approval, dry-run) to a raw `exec` command
// line. Registered tools go through evaluatePolicy in ExecuteTool; before this,
// the free-form `exec`/system-command tool bypassed that gate entirely, so an
// out-of-scope `curl`/`nc` could run unchecked during a scoped engagement.
//
// It returns a non-nil ToolResult when the command must NOT run (rejected,
// dry-run plan, or approval denied); nil means "proceed and execute". When no
// engagement scope/policy is active (the lab/CTF default) it returns nil and
// the command runs unchanged.
// GateShellCommand applies the same rules-of-engagement gate as `exec` to a
// free-form shell line run by another tool (tmux-send), evaluated and audited
// under that tool's name. A nil result means "proceed".
func (e *Executor) GateShellCommand(ctx context.Context, toolName, command string) *toolapi.ToolResult {
	return e.gateCommand(ctx, toolName, command)
}

func (e *Executor) gateCommand(ctx context.Context, toolName, command string) *toolapi.ToolResult {
	if blocked := e.requireBoundEngagement(ctx, toolName); blocked != nil {
		return blocked
	}
	if blocked := e.requireNotHeld(ctx, toolName, true); blocked != nil {
		return blocked
	}
	if blocked := e.requireSignedRoE(ctx, toolName, true); blocked != nil {
		return blocked
	}
	if blocked := e.requireRoEClass(ctx, toolName); blocked != nil {
		return blocked
	}
	if blocked := e.requireNoAntiForensicsShell(ctx, toolName, command); blocked != nil {
		return blocked
	}
	if blocked := e.requireVantageUse(ctx, toolName, nil, tokenizeShellWords(command)); blocked != nil {
		return blocked
	}
	scope, engagementID := sandbox.ScopeFromContext(ctx)
	policy := !scope.IsEmpty() || scope.HasPolicy()
	if !policy && (e.interceptRules == nil || engagementID == 0) {
		return nil // no engagement policy and no rules apply — preserve prior behavior
	}

	// Under an active scope, reject constructs that can hide a target from the
	// static argv inspection the scope gate relies on. Fail closed.
	if unsafe, reason := detectUnsafeShell(command); policy && unsafe {
		e.rejected(ctx, toolName, RuleUnsafeShell, []string{e.maskText(command)}, reason)
		return errorResult(fmt.Sprintf(
			"Rules of engagement rejected this %s: %s.\n\n"+
				"The active engagement has a scope policy, so a command that can resolve "+
				"its target at runtime (shell/command substitution) cannot be verified "+
				"against scope. Pass literal in-scope targets instead of %s, or widen the "+
				"engagement scope.", toolName, reason, reason))
	}

	argv := tokenizeShellWords(command)
	decision := e.evaluatePolicy(ctx, toolName, argv, intercept.Call{Tool: toolName, Line: command})

	if e.dryRun(scope) && (decision.Allowed || decision.RequiresApproval) {
		return e.planInsteadOfExecute(ctx, toolName, argv, decision)
	}
	if decision.RequiresApproval {
		approved, text := e.awaitApproval(ctx, toolName, argv, decision)
		if !approved {
			return errorResult(text)
		}
		return nil
	}
	if !decision.Allowed {
		e.rejected(ctx, toolName, decision.Rule, e.maskArgv(toolName, argv), e.maskText(decision.Reason))
		return errorResult(fmt.Sprintf(
			"Rules of engagement (%s) rejected this %s: %s\n\n%s",
			decision.Rule, toolName, decision.Reason, roeRemedy(decision.Rule)))
	}
	return nil
}

func errorResult(text string) *toolapi.ToolResult {
	return &toolapi.ToolResult{
		Content: []toolapi.Content{{Type: "text", Text: text}},
		IsError: true,
	}
}

// detectUnsafeShell reports whether a command line contains a construct that can
// resolve a target at runtime and thus evade static scope inspection: command
// substitution ($(...) or backticks), variable/parameter expansion ($VAR,
// ${...}), or process substitution (<(...), >(...)). Single-quoted spans are
// literal and ignored; inside double quotes $ and ` remain active, so they are
// flagged there too.
func detectUnsafeShell(s string) (bool, string) {
	runes := []rune(s)
	inS, inD := false, false
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case inS:
			if r == '\'' {
				inS = false
			}
		case inD:
			switch r {
			case '"':
				inD = false
			case '$':
				return true, "shell expansion ($)"
			case '`':
				return true, "command substitution (backtick)"
			}
		case r == '\\':
			i++ // skip the escaped character
		case r == '\'':
			inS = true
		case r == '"':
			inD = true
		case r == '$':
			return true, "shell variable or command expansion ($)"
		case r == '`':
			return true, "command substitution (backtick)"
		case r == '<' || r == '>':
			if i+1 < len(runes) && runes[i+1] == '(' {
				return true, "process substitution"
			}
		}
	}
	return false, ""
}

// tokenizeShellWords splits a command line into word tokens, quote-aware, and
// drops shell separators/operators (; | & < > ( )) so that each simple command's
// words — in particular every host/URL argument across a pipeline or list — is
// surfaced for scope checking. It assumes detectUnsafeShell has already rejected
// substitution/expansion, so it does not attempt to expand anything.
func tokenizeShellWords(s string) []string {
	var tokens []string
	var cur strings.Builder
	inS, inD := false, false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case inS:
			if r == '\'' {
				inS = false
			} else {
				cur.WriteRune(r)
			}
		case inD:
			if r == '"' {
				inD = false
			} else {
				cur.WriteRune(r)
			}
		case r == '\\':
			if i+1 < len(runes) {
				i++
				cur.WriteRune(runes[i])
			}
		case r == '\'':
			inS = true
		case r == '"':
			inD = true
		case r == ' ', r == '\t', r == '\n', r == '\r':
			flush()
		case r == ';', r == '|', r == '&', r == '<', r == '>', r == '(', r == ')':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}
