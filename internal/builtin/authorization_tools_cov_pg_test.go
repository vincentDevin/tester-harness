package builtin

import (
	"context"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
)

func TestListAuthorizationsStoreFailure(t *testing.T) {
	t.Parallel()
	pool, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	srv := mcp.NewServer(zap.NewNop())
	registerListAuthorizations(srv, pgdb.NewAuthorizations(pool))
	if _, isErr := covACall(t, srv, context.Background(), mcp.ToolListAuthorizations, map[string]any{"limit": 9999}); !isErr {
		t.Error("a failing store must surface as an error result")
	}
}
