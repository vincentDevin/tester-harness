package builtin

import (
	"context"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/redact"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const evidenceWriteBudget = 10 * time.Second

func toolOutputText(exec *toolapi.ToolExecution) string {
	if exec == nil {
		return ""
	}
	var b strings.Builder
	if exec.Result != nil {
		for _, c := range exec.Result.Content {
			if c.Text != "" {
				b.WriteString(c.Text)
				b.WriteString("\n")
			}
		}
	}
	if exec.Error != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("[error] ")
		b.WriteString(exec.Error)
		b.WriteString("\n")
	}
	return b.String()
}

// ToolRunObserver returns an exec observer that, for every finished tool call
// bound to an engagement, stores the redacted output as evidence and records the
// run in tool_runs. The start-of-call notification and calls with no engagement
// are ignored. Failures are logged and never affect the call.
func ToolRunObserver(store *evidence.Store, runs *pgdb.ToolRuns, probes *pgdb.ProtocolProbeResults, redactor *redact.Redactor, logger *zap.Logger) func(toolapi.ExecInfo) {
	return func(info toolapi.ExecInfo) {
		e := info.Exec
		if e == nil || info.EngagementID == 0 {
			return
		}
		if e.Status != events.StatusCompleted && e.Status != events.StatusFailed {
			return
		}
		var durationMS int64
		if e.Duration > 0 {
			durationMS = e.Duration.Milliseconds()
		}
		recordToolRunEvidence(store, runs, probes, redactor, info.EngagementID, e, info.Target, durationMS, logger)
	}
}

func recordToolRunEvidence(
	store *evidence.Store,
	runs *pgdb.ToolRuns,
	probes *pgdb.ProtocolProbeResults,
	redactor *redact.Redactor,
	engagementID int64,
	exec *toolapi.ToolExecution,
	asset string,
	durationMS int64,
	logger *zap.Logger,
) {
	if store == nil || runs == nil || exec == nil {
		return
	}

	output := toolOutputText(exec)
	var stdoutAddr string
	var stdout *pgdb.EvidenceBlob
	if output != "" {

		ref, err := store.PutBlob([]byte(output), "text/plain")
		if err != nil {
			logger.Warn("evidence: failed to store tool output",
				zap.String("execution_id", exec.ID), zap.String("tool", exec.ToolName), zap.Error(err))
		} else {
			stdoutAddr = ref.Address()
			blob := evidenceBlob(ref)
			stdout = &blob
			if ref.Truncated {
				logger.Info("evidence: tool output truncated at the blob size cap",
					zap.String("tool", exec.ToolName), zap.Int64("stored_bytes", ref.Bytes))
			}
		}
	}

	args := redactor.MaskCredentialsDeep(redactor.MaskArgs(exec.ToolName, exec.Arguments))

	exitCode := 0
	if exec.Status == events.StatusFailed {
		exitCode = 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), evidenceWriteBudget)
	defer cancel()
	if _, err := runs.Record(ctx, pgdb.RecordToolRunInput{
		EngagementID:  engagementID,
		ToolName:      exec.ToolName,
		Asset:         asset,
		ExecutionID:   exec.ID,
		Args:          args,
		StdoutAddress: stdoutAddr,
		Stdout:        stdout,
		ExitCode:      &exitCode,
		DurationMS:    int(durationMS),
	}); err != nil {
		logger.Warn("evidence: failed to record tool run",
			zap.String("execution_id", exec.ID), zap.Int64("engagement_id", engagementID), zap.Error(err))
	}

	recordProtocolProbe(ctx, probes, engagementID, exec, output, stdout, logger)
}

// recordProtocolProbe persists the structured result of a native
// protocol-probe tool as a typed protocol_probe_results row citing the same
// output blob, so a detection rule can grade its signals. Non-probe tools, and
// output that is not the tool's JSON result, are left as the tool-output blob
// alone. Failures are logged and never affect the call.
func recordProtocolProbe(
	ctx context.Context,
	probes *pgdb.ProtocolProbeResults,
	engagementID int64,
	exec *toolapi.ToolExecution,
	output string,
	blob *pgdb.EvidenceBlob,
	logger *zap.Logger,
) {
	if probes == nil || blob == nil || exec.ID == "" {
		return
	}
	in, ok := parseProbeObservation(exec.ToolName, output)
	if !ok {
		return
	}
	in.EngagementID = engagementID
	in.ExecutionID = exec.ID
	in.Evidence = *blob
	if _, err := probes.Record(ctx, in); err != nil {
		logger.Warn("evidence: failed to record protocol probe result",
			zap.String("execution_id", exec.ID), zap.String("tool", exec.ToolName),
			zap.Int64("engagement_id", engagementID), zap.Error(err))
	}
}

// evidenceBlob describes a stored blob for the evidence index.
func evidenceBlob(ref evidence.Ref) pgdb.EvidenceBlob {
	return pgdb.EvidenceBlob{SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType, Truncated: ref.Truncated, Redacted: ref.Redacted}
}
