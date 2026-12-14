package mcp

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

func TestIsOperatorCall(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	var seen []bool
	s.RegisterTool(toolapi.Tool{Name: "probe"}, func(ctx context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		seen = append(seen, IsOperatorCall(ctx))
		return &toolapi.ToolResult{}, nil
	})
	if _, _, err := s.CallTool(context.Background(), "probe", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CallToolAsOperator(context.Background(), "probe", nil); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] || !seen[1] {
		t.Errorf("operator call seen = %v, want [false true]", seen)
	}
}
