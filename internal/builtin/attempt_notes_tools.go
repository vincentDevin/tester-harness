package builtin

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func registerAttemptNoteTool(server *mcp.Server, notes *pgdb.AttemptNotes, redactor *redact.Redactor, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name: mcp.ToolAnnotateAttempt,
		Description: "Add your own reading of an exploit attempt of this engagement: why you think it failed, what you would try " +
			"next. The note is kept beside the attempt and shown with it; it never changes the cause the harness recorded, " +
			"which comes only from the rule that refused it or the signatures that read its output.",
		ShortDescription: "Note your reading of an exploit attempt",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"attempt_id": map[string]interface{}{"type": "integer", "description": "The attempt, as run_exploit reported it"},
				"note":       map[string]interface{}{"type": "string", "description": "Your reading, up to 4000 bytes"},
			},
			"required": []string{"attempt_id", "note"},
		},
	}
	handler := func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: an attempt belongs to an engagement."), nil
		}
		if notes == nil {
			return errResult("Attempt notes need the database, which is not configured."), nil
		}
		id, _ := args["attempt_id"].(float64)
		if id < 1 || id != float64(int64(id)) {
			return errResult("attempt_id must be the id of one of this engagement's attempts."), nil
		}
		text := stringArg(args["note"])
		if redactor != nil {
			text = redactor.MaskText(text)
		}
		n, err := notes.Add(ctx, engID, int64(id), text, mcp.APIKeyIDFromContext(ctx))
		switch {
		case errors.Is(err, pgdb.ErrAttemptNotInEngagement):
			return errResult(fmt.Sprintf("Attempt #%d is not one of this engagement's attempts.", int64(id))), nil
		case err != nil:
			logger.Warn("Could not record an attempt note", zap.Int64("engagement_id", engID), zap.Error(err))
			return errResult(fmt.Sprintf("Could not record the note: %v", err)), nil
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(
			"Note #%d recorded on attempt #%d. It sits beside the attempt; the attempt's recorded cause is unchanged.", n.ID, n.AttemptID)}}}, nil
	}
	server.RegisterTool(tool, handler)
}
