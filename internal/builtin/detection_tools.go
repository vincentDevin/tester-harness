package builtin

import (
	"context"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type detectionDeps struct {
	server       *mcp.Server
	attempts     *pgdb.ExploitAttempts
	results      *pgdb.DetectionResults
	observations *pgdb.TechniqueObservations
	// siem is the configured SIEM source; nil when none is configured.
	siem detection.Source
	// evaluated runs rules over the engagement's own evidence; nil without Postgres.
	evaluated detection.Source
	// bus records each verdict as a detection_adjudicated event; nil skips it.
	bus    events.Bus
	logger *zap.Logger
}

const adjudicateTimeout = 60 * time.Second

func registerDetectionTools(d detectionDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	tool := toolapi.Tool{
		Name:             mcp.ToolAdjudicateAttempt,
		ShortDescription: "Record whether the defender detected an exploit attempt.",
		Description: "Adjudicate one exploit attempt: did the defensive stack detect it? " +
			"With source=evaluated the harness runs its imported Sigma rules over this engagement's own " +
			"recorded evidence — a verdict with no external SIEM at all. With source=wazuh the configured " +
			"SIEM is queried for alerts on the attempt's asset and ATT&CK technique around the time it ran; " +
			"if the SIEM can't be reached the verdict is 'unknown', never 'missed'. With source=manual the " +
			"operator states the outcome: detected=true must cite the alert (alert_ref). The verdict is " +
			"stored per attempt and source, feeds the engagement's coverage grid, and is returned.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": verdictProperties(map[string]interface{}{
				"attempt_id": map[string]interface{}{"type": "integer", "description": "Exploit attempt to adjudicate (required)."},
			}),
			"required": []string{"attempt_id"},
		},
	}

	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.attempts == nil || d.results == nil || d.observations == nil {
			return errResult("Adjudication requires Postgres."), nil
		}
		id, ok := toInt64(args["attempt_id"])
		if !ok || id <= 0 {
			return errResult("Missing or invalid `attempt_id`."), nil
		}

		src, by, msg := d.sourceFor(ctx, args)
		if msg != "" {
			return errResult(msg), nil
		}

		ctx, cancel := context.WithTimeout(ctx, adjudicateTimeout)
		defer cancel()
		att, err := d.attempts.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		res, err := adjudicateAttempt(ctx, d.results, d.observations, src, att, by)
		if err != nil {
			return errResult(err.Error()), nil
		}
		d.logger.Info("exploit attempt adjudicated",
			zap.Int64("attempt_id", att.ID), zap.Int64("engagement_id", att.EngagementID),
			zap.String("source", res.Source), zap.String("verdict", res.Verdict))
		d.publishVerdict(ctx, res, pgdb.ObservationKindExploitAttempt)
		return jsonResult(res), nil
	})

	registerAdjudicateTool(d)
}

// verdictProperties adds the source and manual-verdict arguments every
// adjudication tool takes to a tool's own subject arguments.
func verdictProperties(props map[string]interface{}) map[string]interface{} {
	props["source"] = map[string]interface{}{"type": "string", "enum": []string{detection.SourceEvaluated, detection.SourceWazuh, detection.SourceManual},
		"description": "Where the verdict comes from: evaluated (our rules over our evidence), wazuh (the SIEM), or manual. Defaults to wazuh when a SIEM is configured, otherwise manual."}
	props["detected"] = map[string]interface{}{"type": "boolean", "description": "Manual only: whether the activity was detected (required for manual)."}
	props["alert_ref"] = map[string]interface{}{"type": "string", "description": "Manual only: the alert that detected it (required when detected=true)."}
	props["severity"] = map[string]interface{}{"type": "string", "description": "Manual only: alert severity, if known."}
	props["ambiguous"] = map[string]interface{}{"type": "boolean", "description": "Manual only: the alert only loosely matches the activity (scored as partial)."}
	return props
}

// registerAdjudicateTool exposes adjudication of any technique observation: a
// beacon test, an attributed tool run, or an exploit attempt.
func registerAdjudicateTool(d detectionDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolAdjudicate,
		ShortDescription: "Record whether the defender detected a beacon test, tool run or exploit attempt.",
		Description: "Adjudicate one technique observation: did the defensive stack detect the activity? An observation " +
			"is recorded whenever a beacon test deploys, a tool run exercises a mapped ATT&CK technique, or an exploit " +
			"attempt executes; coverage_grid lists them per technique (observation_ids). Pass observation_id, or " +
			"attempt_id for an exploit attempt, or test_id for a beacon test. A beacon test's planted marker lets the SIEM match the exact activity; a " +
			"tool run is matched on its asset, technique and time. Sources and manual arguments are as for " +
			"adjudicate_attempt; an unreachable SIEM is 'unknown', never 'missed'. The verdict is stored per observation " +
			"and source and feeds the coverage grid.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": verdictProperties(map[string]interface{}{
				"observation_id": map[string]interface{}{"type": "integer", "description": "Technique observation to adjudicate."},
				"attempt_id":     map[string]interface{}{"type": "integer", "description": "Exploit attempt to adjudicate, instead of observation_id."},
				"test_id":        map[string]interface{}{"type": "integer", "description": "Beacon test (beacon_test_deploy's id) to adjudicate, instead of observation_id."},
				"adjudicated_by": map[string]interface{}{"type": "string", "description": "Manual, console only: the operator recording the verdict."},
			}),
		},
	}

	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.attempts == nil || d.results == nil || d.observations == nil {
			return errResult("Adjudication requires Postgres."), nil
		}
		obsID, hasObs := toInt64(args["observation_id"])
		attID, hasAtt := toInt64(args["attempt_id"])
		testID, hasTest := toInt64(args["test_id"])
		if n := countTrue(hasObs, hasAtt, hasTest); n != 1 || (hasObs && obsID <= 0) || (hasAtt && attID <= 0) || (hasTest && testID <= 0) {
			return errResult("Pass exactly one of `observation_id`, `attempt_id` or `test_id`."), nil
		}
		src, by, msg := d.sourceFor(ctx, args)
		if msg != "" {
			return errResult(msg), nil
		}

		ctx, cancel := context.WithTimeout(ctx, adjudicateTimeout)
		defer cancel()
		if hasObs || hasTest {
			obs, err := d.observations.Get(ctx, obsID)
			if hasTest {
				obs, err = d.observations.ByRef(ctx, pgdb.ObservationKindBeaconTest, testID)
			}
			if err != nil {
				return errResult(fmt.Sprintf("No observation for that subject (observation %d, test %d): %v", obsID, testID, err)), nil
			}
			if obs.Kind != pgdb.ObservationKindExploitAttempt {
				res, err := adjudicateObservation(ctx, d.results, src, obs, by)
				if err != nil {
					return errResult(err.Error()), nil
				}
				d.logger.Info("observation adjudicated", zap.Int64("observation_id", obs.ID), zap.String("kind", obs.Kind),
					zap.Int64("engagement_id", obs.EngagementID), zap.String("source", res.Source), zap.String("verdict", res.Verdict))
				d.publishVerdict(ctx, res, obs.Kind)
				return jsonResult(res), nil
			}
			attID = obs.RefID
		}
		att, err := d.attempts.Get(ctx, attID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		res, err := adjudicateAttempt(ctx, d.results, d.observations, src, att, by)
		if err != nil {
			return errResult(err.Error()), nil
		}
		d.logger.Info("exploit attempt adjudicated", zap.Int64("attempt_id", att.ID), zap.Int64("engagement_id", att.EngagementID),
			zap.String("source", res.Source), zap.String("verdict", res.Verdict))
		d.publishVerdict(ctx, res, pgdb.ObservationKindExploitAttempt)
		return jsonResult(res), nil
	})
}

// sourceFor picks the detection source for one call. It returns the source,
// who adjudicated, or a user-facing error message.
func (d detectionDeps) sourceFor(ctx context.Context, args map[string]interface{}) (detection.Source, string, string) {
	name := stringArg(args["source"])
	if name == "" {
		name = detection.SourceManual
		if d.siem != nil {
			name = d.siem.Name()
		}
	}
	switch name {
	case detection.SourceManual:
		detected, ok := args["detected"].(bool)
		if !ok {
			return nil, "", "Manual adjudication requires `detected` (true or false)."
		}
		alertRef := stringArg(args["alert_ref"])
		if detected && alertRef == "" {
			return nil, "", "A manual 'detected' verdict must cite the alert: pass `alert_ref`."
		}
		by := "operator"
		if name := stringArg(args["adjudicated_by"]); name != "" && mcp.IsOperatorCall(ctx) {
			by = name
		}
		return detection.Manual{Adjudication: detection.ManualAdjudication{
			Detected:  detected,
			AlertRef:  alertRef,
			Severity:  stringArg(args["severity"]),
			Ambiguous: boolArg(args["ambiguous"]),
			By:        by,
		}}, by, ""
	case detection.SourceWazuh:
		if d.siem == nil || d.siem.Name() != detection.SourceWazuh {
			return nil, "", "No Wazuh source is configured (detection.wazuh.enabled)."
		}
		return d.siem, "wazuh", ""
	case detection.SourceEvaluated:
		if d.evaluated == nil {
			return nil, "", "The evaluated source needs Postgres (recorded evidence and imported rules)."
		}
		return d.evaluated, detection.SourceEvaluated, ""
	default:
		return nil, "", "Unknown `source`; use evaluated, wazuh or manual."
	}
}

func countTrue(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

// publishVerdict records a verdict in the activity log as detection_adjudicated.
func (d detectionDeps) publishVerdict(ctx context.Context, res pgdb.DetectionResult, kind string) {
	if d.bus == nil {
		return
	}
	source, connID := eventOrigin(ctx)
	if mcp.IsOperatorCall(ctx) {
		source = events.SourceOperator
	}
	d.bus.Publish(events.ActivityEvent{
		Type: events.TypeDetectionAdjudicated, Source: source, ConnID: connID, Status: events.StatusCompleted,
		EngagementID: res.EngagementID,
		Title:        fmt.Sprintf("Observation #%d adjudicated %s by %s", res.ObservationID, res.Verdict, res.Source),
		Payload: map[string]any{
			"observation_id": res.ObservationID, "kind": kind, "source": res.Source, "verdict": res.Verdict,
			"alert_ref": res.AlertRef, "match_basis": res.MatchBasis, "adjudicated_by": res.AdjudicatedBy,
			events.PayloadATTCKID: res.ATTCKTechniqueID,
		},
	})
}
