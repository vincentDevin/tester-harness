package serve

import (
	"context"
	"errors"
	"fmt"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
)

// evidenceResults serves query_execution_result from the evidence blob of the
// tool run recorded for an execution. Only engagement-bound calls are recorded.
type evidenceResults struct {
	runs  *pgdb.ToolRuns
	store *evidence.Store
}

func (r evidenceResults) GetResult(ctx context.Context, executionID string) (string, execgate.ResultMetadata, error) {
	run, err := r.runs.GetByExecutionID(ctx, executionID)
	if errors.Is(err, pgdb.ErrNotFound) {
		return "", execgate.ResultMetadata{}, fmt.Errorf(
			"no stored output for execution %s: only calls bound to an engagement are stored", executionID)
	}
	if err != nil {
		return "", execgate.ResultMetadata{}, err
	}
	if run.StdoutAddress == "" {
		return "", execgate.ResultMetadata{}, fmt.Errorf("execution %s produced no output", executionID)
	}
	blob, err := r.store.Get(run.StdoutAddress)
	if err != nil {
		return "", execgate.ResultMetadata{}, err
	}
	return string(blob), execgate.ResultMetadata{
		ExecutionID: executionID,
		ToolName:    run.ToolName,
		CreatedAt:   run.CreatedAt,
	}, nil
}
