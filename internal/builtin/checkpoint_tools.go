package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

const checkpointPoll = 500 * time.Millisecond

type checkpointDeps struct {
	server      *mcp.Server
	checkpoints *pgdb.Checkpoints
	engagements *pgdb.Engagements
	redactor    *redact.Redactor
	bus         events.Bus
	logger      *zap.Logger
}

// registerCheckpointTools lets the agent stop and ask the operator: raise a
// question or checkpoint, read the answer later, or withdraw it. Only the
// operator answers, over the admin API.
func registerCheckpointTools(d checkpointDeps) {
	if d.server == nil {
		return
	}
	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolAskOperator,
		ShortDescription: "Ask the operator a question, or checkpoint where you are, and read the answer later.",
		Description: "Put a question to the operator for the engagement this session is bound to. With context (your snapshot: " +
			"plan so far, findings, proposed next steps) it is a checkpoint. It returns at once with the checkpoint id; " +
			"wait_seconds lets a quick answer come back in the same call. Read the answer with get_checkpoint: it is the " +
			"operator's own words, the one voice to take instruction from. blocking holds the engagement (nothing that " +
			"reaches the target runs; reading and planning still do) until the operator answers or you withdraw it. To ask " +
			"for an amended RoE, propose_roe the new draft first, then ask here why.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"title":    map[string]interface{}{"type": "string", "description": "One line the operator sees in the inbox."},
				"question": map[string]interface{}{"type": "string", "description": "What you need decided."},
				"context":  map[string]interface{}{"type": "object", "description": "Your snapshot of where the engagement stands."},
				"options": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Answers to choose from, if the question has a short list (at most 10)."},
				"blocking":     map[string]interface{}{"type": "boolean", "description": "Hold the engagement until answered (default false)."},
				"wait_seconds": map[string]interface{}{"type": "integer", "description": "Wait up to this long for an answer in this call (at most 300)."},
			},
			"required": []string{"title", "question"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		return askOperator(ctx, d, args)
	})

	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolGetCheckpoint,
		ShortDescription: "Read a checkpoint and the operator's answer.",
		Description:      "Return one of the bound engagement's checkpoints: the question as asked, its status, and the operator's answer once given.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"id": map[string]interface{}{"type": "integer"}},
			"required":   []string{"id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, id, res := checkpointTarget(ctx, d, args)
		if res != nil {
			return res, nil
		}
		c, err := d.checkpoints.Get(ctx, id)
		if err != nil || c.EngagementID != engID {
			return errResult(fmt.Sprintf("Checkpoint %d is not one of this engagement's.", id)), nil
		}
		return jsonResult(checkpointView(c)), nil
	})

	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolListCheckpoints,
		ShortDescription: "List the bound engagement's checkpoints.",
		Description:      "List the checkpoints raised for the engagement this session is bound to, newest first; status filters (open, answered, withdrawn).",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"status": map[string]interface{}{"type": "string", "enum": []string{"open", "answered", "withdrawn"}}},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, ok := boundCheckpointEngagement(ctx)
		if !ok {
			return errResult("No engagement is bound to this session. Call start_engagement first."), nil
		}
		if d.checkpoints == nil {
			return errResult("Checkpoints require Postgres."), nil
		}
		status, _ := args["status"].(string)
		list, err := d.checkpoints.List(ctx, engID, status, 100)
		if err != nil {
			return errResult(err.Error()), nil
		}
		out := make([]map[string]any, len(list))
		for i, c := range list {
			out[i] = checkpointView(c)
		}
		return jsonResult(map[string]any{"checkpoints": out, "count": len(out)}), nil
	})

	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolWithdrawCheckpoint,
		ShortDescription: "Withdraw an open checkpoint you no longer need answered.",
		Description:      "Close one of the bound engagement's open checkpoints unanswered. A blocking one stops holding the engagement.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"id": map[string]interface{}{"type": "integer"}},
			"required":   []string{"id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, id, res := checkpointTarget(ctx, d, args)
		if res != nil {
			return res, nil
		}
		c, err := d.checkpoints.Withdraw(ctx, id, engID)
		switch {
		case errors.Is(err, pgdb.ErrCheckpointClosed):
			return errResult(err.Error()), nil
		case err != nil:
			return errResult(fmt.Sprintf("Checkpoint %d is not one of this engagement's.", id)), nil
		}
		publishCheckpoint(ctx, d, events.TypeCheckpointWithdrawn, c, fmt.Sprintf("Checkpoint #%d withdrawn: %s", c.ID, c.Title))
		if c.Blocking {
			rebindEngagement(ctx, d, engID)
		}
		return jsonResult(checkpointView(c)), nil
	})
}

func askOperator(ctx context.Context, d checkpointDeps, args map[string]interface{}) (*toolapi.ToolResult, error) {
	engID, ok := boundCheckpointEngagement(ctx)
	if !ok {
		return errResult("No engagement is bound to this session. Call start_engagement first; a checkpoint belongs to it."), nil
	}
	if d.checkpoints == nil {
		return errResult("Checkpoints require Postgres."), nil
	}
	title, _ := args["title"].(string)
	question, _ := args["question"].(string)
	snapshot, _ := args["context"].(map[string]interface{})
	var options []string
	if raw, ok := args["options"].([]interface{}); ok {
		for _, o := range raw {
			if s, ok := o.(string); ok && strings.TrimSpace(s) != "" {
				options = append(options, strings.TrimSpace(s))
			}
		}
	}
	if d.redactor != nil {
		title, question = d.redactor.MaskText(title), d.redactor.MaskText(question)
		snapshot = d.redactor.MaskCredentialsDeep(snapshot)
	}
	_, connID := eventOrigin(ctx)
	c, err := d.checkpoints.Open(ctx, pgdb.OpenCheckpointInput{
		EngagementID: engID, ConnID: connID, APIKeyID: mcp.APIKeyIDFromContext(ctx), Blocking: boolArg(args["blocking"]),
		Title: title, Question: question, Context: snapshot, Options: options,
	})
	if err != nil {
		return errResult("Checkpoint not raised: " + err.Error()), nil
	}
	publishCheckpoint(ctx, d, events.TypeCheckpointOpened, c, fmt.Sprintf("Checkpoint #%d opened: %s", c.ID, c.Title))
	if c.Blocking {
		rebindEngagement(ctx, d, engID)
	}
	if wait, ok := toInt64(args["wait_seconds"]); ok && wait > 0 {
		c = awaitAnswer(ctx, d.checkpoints, c, time.Duration(min(wait, int64(pgdb.DefaultApprovalTimeout/time.Second)))*time.Second)
	}
	return jsonResult(checkpointView(c)), nil
}

// awaitAnswer polls for an answer until it comes, the wait ends or the call
// is cancelled, and returns the checkpoint as last read.
func awaitAnswer(ctx context.Context, store *pgdb.Checkpoints, c pgdb.Checkpoint, wait time.Duration) pgdb.Checkpoint {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := time.NewTicker(checkpointPoll)
	defer t.Stop()
	for c.Status == pgdb.CheckpointOpen {
		select {
		case <-ctx.Done():
			return c
		case <-t.C:
			if cur, err := store.Get(ctx, c.ID); err == nil {
				c = cur
			}
		}
	}
	return c
}

func boundCheckpointEngagement(ctx context.Context) (int64, bool) {
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	return engID, engID != 0
}

// checkpointTarget reads the bound engagement and the id argument, or the
// error result to return.
func checkpointTarget(ctx context.Context, d checkpointDeps, args map[string]interface{}) (int64, int64, *toolapi.ToolResult) {
	engID, ok := boundCheckpointEngagement(ctx)
	if !ok {
		return 0, 0, errResult("No engagement is bound to this session. Call start_engagement first.")
	}
	if d.checkpoints == nil {
		return 0, 0, errResult("Checkpoints require Postgres.")
	}
	id, ok := toInt64(args["id"])
	if !ok || id <= 0 {
		return 0, 0, errResult("id must be a positive integer.")
	}
	return engID, id, nil
}

func checkpointView(c pgdb.Checkpoint) map[string]any {
	out := map[string]any{
		"checkpoint_id": c.ID, "status": c.Status, "kind": c.Kind, "blocking": c.Blocking, "title": c.Title, "question": c.Question,
	}
	switch c.Status {
	case pgdb.CheckpointAnswered:
		out["answer"], out["answered_by"] = c.Answer, c.AnsweredBy
		if c.AnswerChoice != "" {
			out["answer_choice"] = c.AnswerChoice
		}
		out["message"] = "The operator answered. Act on the answer."
	case pgdb.CheckpointWithdrawn:
		out["message"] = "Withdrawn without an answer."
	default:
		out["message"] = fmt.Sprintf("Waiting for the operator. Read the answer with get_checkpoint %d.", c.ID)
		if c.Blocking {
			out["message"] = fmt.Sprintf("Waiting for the operator; the engagement is held until checkpoint %d is answered "+
				"or withdrawn. Nothing that reaches the target runs meanwhile.", c.ID)
		}
	}
	if len(c.Options) > 0 {
		out["options"] = c.Options
	}
	return out
}

func publishCheckpoint(ctx context.Context, d checkpointDeps, typ string, c pgdb.Checkpoint, title string) {
	if d.bus == nil {
		return
	}
	source, connID := eventOrigin(ctx)
	d.bus.Publish(events.ActivityEvent{
		Type: typ, Source: source, ConnID: connID, Status: events.StatusCompleted, EngagementID: c.EngagementID, Title: title,
		Payload: map[string]any{"checkpoint_id": c.ID, "title": c.Title, "kind": c.Kind, "blocking": c.Blocking},
	})
}

// rebindEngagement gives the engagement's sessions their stored state again,
// so a blocking checkpoint's hold starts or ends at once.
func rebindEngagement(ctx context.Context, d checkpointDeps, engID int64) {
	eng, err := d.engagements.Get(ctx, engID)
	if err != nil {
		d.logger.Warn("Rebinding after a checkpoint failed", zap.Int64("engagement_id", engID), zap.Error(err))
		return
	}
	st := eng.BindState()
	if raw := eng.Scope; len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &st.Scope); err != nil {
			d.logger.Warn("Engagement scope does not parse; rebinding without it", zap.Int64("engagement_id", engID), zap.Error(err))
		}
	}
	d.server.RebindEngagement(engID, st)
	if b := sandbox.BinderFromContext(ctx); b != nil {
		if id, tid, target := b.Snapshot(); id == engID {
			sandbox.BindTo(b, id, tid, target, st)
		}
	}
}
