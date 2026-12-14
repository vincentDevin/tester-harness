package execgate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
	"tester-harness/internal/vantage"

	"go.uber.org/zap"
)

// Rules raised by the vantage scope gate.
const (
	// RuleCrossVantageReuse refuses captured material obtained from another
	// vantage unless an operator approves the reuse.
	RuleCrossVantageReuse = "cross_vantage_reuse"
	// RuleVantageUnavailable refuses when the vantage ledger cannot be read or
	// the approved reuse cannot be recorded.
	RuleVantageUnavailable = "vantage_unavailable"
)

// SetVantageArtifacts installs the captured-material ledger the gate checks:
// material obtained at another vantage is held for operator approval and the
// approved use is recorded on the activity chain.
func (e *Executor) SetVantageArtifacts(store vantage.Lookup) { e.vantageArtifacts = store }

func (e *Executor) requireVantageUse(ctx context.Context, toolName string, args map[string]any, argv []string) *toolapi.ToolResult {
	if e.vantageArtifacts == nil {
		return nil
	}
	engagementID, _, _ := sandbox.AttributionFromContext(ctx)
	if engagementID <= 0 {
		return nil
	}
	digests := vantage.DigestsFromArgs(args, argv)
	if len(digests) == 0 {
		return nil
	}
	matches, err := e.vantageArtifacts.FindByDigests(ctx, engagementID, digests)
	if err != nil {
		e.logger.Error("Vantage ledger unavailable; refusing the call",
			zap.String("tool", toolName), zap.Int64("engagement_id", engagementID), zap.Error(err))
		e.rejected(ctx, toolName, RuleVantageUnavailable, e.maskArgv(toolName, argv), "the vantage ledger could not be read")
		return errorResult(fmt.Sprintf(
			"Rules of engagement (%s) rejected this %s: the vantage ledger could not be read, so reuse of captured "+
				"material cannot be checked. Nothing runs until it can.", RuleVantageUnavailable, toolName))
	}
	current := sandbox.VantageFromContext(ctx)
	// Material obtained at this same vantage is local and needs no approval.
	for _, m := range matches {
		if m.Vantage == current {
			return nil
		}
	}
	cross := vantage.CrossVantage(matches, current)
	if len(cross) == 0 {
		return nil
	}
	names := make([]string, 0, len(cross))
	vantages := make([]string, 0, len(cross))
	for _, art := range cross {
		label := art.Kind
		if l := strings.TrimSpace(e.maskText(art.Label)); l != "" {
			label += " " + l
		}
		names = append(names, label)
		if !containsString(vantages, art.Vantage) {
			vantages = append(vantages, art.Vantage)
		}
	}
	reason := fmt.Sprintf("%s replays captured material (%s) obtained at vantage %s; this call runs at vantage %s",
		toolName, strings.Join(names, ", "), strings.Join(vantages, ", "), current)
	artifacts := make([]map[string]any, 0, len(cross))
	for _, art := range cross {
		artifacts = append(artifacts, map[string]any{
			"id": art.ID, "kind": art.Kind, "label": e.maskText(art.Label), "vantage": art.Vantage,
		})
	}
	out := e.approval.Hold(ctx, ApprovalAsk{
		EngagementID: engagementID, Tool: toolName, Rule: RuleCrossVantageReuse, Reason: reason,
		Args: map[string]any{"argv": e.maskArgv(toolName, argv), "artifacts": artifacts},
	})
	if !out.Approved() {
		NoteRefusal(ctx, RuleCrossVantageReuse)
		_ = e.vantageArtifacts.RecordUse(ctx, vantage.Use{
			ArtifactID: cross[0].ID, EngagementID: engagementID, Kind: cross[0].Kind, Label: cross[0].Label,
			FromVantage: cross[0].Vantage, ToVantage: current, Tool: toolName, Approved: false, At: time.Now(),
		})
		return errorResult(fmt.Sprintf("Rules of engagement (%s) rejected this %s: %s. %s", RuleCrossVantageReuse, toolName, reason, out.Refusal()))
	}
	approvalID := out.Request.ID
	for _, art := range cross {
		if err := e.vantageArtifacts.RecordUse(ctx, vantage.Use{
			ArtifactID: art.ID, EngagementID: engagementID, Kind: art.Kind, Label: art.Label,
			FromVantage: art.Vantage, ToVantage: current, Tool: toolName, ApprovalID: &approvalID,
			Approved: true, At: time.Now(),
		}); err != nil {
			e.logger.Error("Approved cross-vantage use could not be recorded; refusing the call",
				zap.String("tool", toolName), zap.Int64("artifact_id", art.ID), zap.Error(err))
			e.rejected(ctx, toolName, RuleVantageUnavailable, e.maskArgv(toolName, argv), "the approved cross-vantage use could not be recorded")
			return errorResult(fmt.Sprintf(
				"Rules of engagement (%s) rejected this %s: the approved cross-vantage use could not be recorded, so it "+
					"did not run.", RuleVantageUnavailable, toolName))
		}
	}
	return nil
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
