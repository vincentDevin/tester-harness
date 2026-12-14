package serve

import (
	"context"
	"runtime/debug"

	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// scopeViolationObserver publishes every RoE refusal (out of scope, denied
// target, forbidden tool, closed window, rate limit, unverifiable exec) as a
// scope_violation activity event, which alerting routes as a high-severity
// alert. Args and reason arrive already masked by the executor.
func scopeViolationObserver(bus events.Bus) execgate.RejectionObserver {
	return func(ctx context.Context, toolName, rule string, args []string, reason string) {
		if bus == nil {
			return
		}
		engagementID, targetID, target := sandbox.AttributionFromContext(ctx)
		source, connID := events.SourceAgent, ""
		if c := mcp.ConnectionFromContext(ctx); c != nil {
			source, connID = events.SourceMCPExternal, c.ID
		}
		publishDurable(ctx, bus, events.ActivityEvent{
			Type:         events.TypeScopeViolation,
			Source:       source,
			ConnID:       connID,
			ToolName:     toolName,
			Status:       events.StatusFailed,
			EngagementID: engagementID,
			TargetID:     targetID,
			Title:        toolName + ": " + rule,
			Severity:     "high",
			Payload:      refusalPayload(ctx, map[string]any{"rule": rule, "reason": reason, "args": args, "target": target}),
		})
	}
}

// refusalPayload adds the Rules of Engagement in force at the refusal.
func refusalPayload(ctx context.Context, payload map[string]any) map[string]any {
	addRoE(payload, sandbox.RoEFromContext(ctx))
	return payload
}

// toolACLObserver publishes a role tool-ACL refusal (a client calling a tool its
// role does not grant) to the security feed as tool_acl_violation.
func toolACLObserver(bus events.Bus) func(ctx context.Context, toolName, reason string) {
	return func(ctx context.Context, toolName, reason string) {
		publishRefusal(ctx, bus, events.TypeToolACLViolation, toolName, toolName+": not granted by role", "medium",
			map[string]any{"reason": reason})
	}
}

// targetPinObserver publishes a pinned session's attempt to reach another
// target as a scope_violation (rule target_pin): a likely sign that target
// content is steering the agent.
func targetPinObserver(bus events.Bus) func(ctx context.Context, toolName, reason string) {
	return func(ctx context.Context, toolName, reason string) {
		payload := map[string]any{"rule": "target_pin", "reason": reason}
		if c := mcp.ConnectionFromContext(ctx); c != nil {
			_, pinned, _ := c.Pin()
			payload["pinned_target"] = pinned
		}
		publishRefusal(ctx, bus, events.TypeScopeViolation, toolName, toolName+": target_pin", "high", payload)
	}
}

func publishRefusal(ctx context.Context, bus events.Bus, typ, toolName, title, severity string, payload map[string]any) {
	if bus == nil {
		return
	}
	engagementID, targetID, _ := sandbox.AttributionFromContext(ctx)
	source, connID := events.SourceAgent, ""
	if c := mcp.ConnectionFromContext(ctx); c != nil {
		source, connID = events.SourceMCPExternal, c.ID
		if engagementID == 0 {
			targetID, _, engagementID = c.Pin()
		}
	}
	publishDurable(ctx, bus, events.ActivityEvent{
		Type:         typ,
		Source:       source,
		ConnID:       connID,
		ToolName:     toolName,
		Status:       events.StatusFailed,
		EngagementID: engagementID,
		TargetID:     targetID,
		Title:        title,
		Severity:     severity,
		Payload:      refusalPayload(ctx, payload),
	})
}

// publishDurable writes an accountability event before publishing it, best
// effort: a refusal has already happened, so a failed write is logged and
// counted by the bus, and the event still goes out for the drain to retry.
func publishDurable(ctx context.Context, bus events.Bus, ev events.ActivityEvent) {
	if d, ok := bus.(events.DurablePublisher); ok {
		if d.PublishDurable(ctx, ev) == nil {
			return
		}
	}
	bus.Publish(ev)
}

// admission records a sandbox-routed call before it runs: its running state,
// written at once. If that cannot be written, the refusal is recorded instead,
// best effort, and the call does not run.
func admission(bus events.Bus, r *redact.Redactor) func(ctx context.Context, info toolapi.ExecInfo) error {
	return func(ctx context.Context, info toolapi.ExecInfo) error {
		d, ok := bus.(events.DurablePublisher)
		if !ok || info.Exec == nil {
			return nil
		}
		err := d.PublishDurable(ctx, toolCallEvent(info, r))
		if err != nil {
			publishRefusal(ctx, bus, events.TypeScopeViolation, info.Exec.ToolName, info.Exec.ToolName+": audit_unavailable", "high",
				map[string]any{"rule": "audit_unavailable", "reason": "the call's admission could not be recorded"})
		}
		return err
	}
}

// harnessVersion is the running build's module version, or "dev".
func harnessVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}

// instanceStarted records a harness process starting: its build and the
// settings it enforces, so the log shows what every later act ran under.
func instanceStarted(settings map[string]bool) events.ActivityEvent {
	version := harnessVersion()
	payload := map[string]any{"version": version}
	for k, v := range settings {
		payload[k] = v
	}
	return events.ActivityEvent{
		Type: events.TypeInstanceStarted, Source: events.SourceSystem, Status: events.StatusCompleted,
		Title: "Harness started (" + version + ")", Payload: payload,
	}
}
