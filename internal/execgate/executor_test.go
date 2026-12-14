package execgate

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

// setupTestExecutor creates a test executor
func setupTestExecutor(_ *testing.T) *Executor {
	logger := zap.NewNop()
	mcpServer := mcp.NewServer(logger)

	cfg := &config.SecurityConfig{
		Tools: []config.ToolConfig{},
	}

	executor := NewExecutor(cfg, sandbox.Config{}, mcpServer, logger)
	return executor
}

// memResultStorage is an in-memory ResultStorage for tests.
type memResultStorage map[string]memResult

type memResult struct{ tool, text string }

func (m memResultStorage) GetResult(_ context.Context, id string) (string, ResultMetadata, error) {
	r, ok := m[id]
	if !ok {
		return "", ResultMetadata{}, fmt.Errorf("result %s not found", id)
	}
	return r.text, ResultMetadata{ExecutionID: id, ToolName: r.tool}, nil
}

func TestExecutor_ExecuteInternalTool_QueryExecutionResult(t *testing.T) {
	executor := setupTestExecutor(t)
	executionID := "test_exec_001"
	executor.SetResultStorage(memResultStorage{executionID: {
		tool: "nmap_scan",
		text: "Line 1: Port 22 open\nLine 2: Port 80 open\nLine 3: Port 443 open\nLine 4: error occurred",
	}})

	ctx := context.Background()

	// Test 1: Basic query (first page)
	args := map[string]interface{}{
		"execution_id": executionID,
		"page":         float64(1),
		"limit":        float64(2),
	}

	toolResult, err := executor.executeQueryExecutionResult(ctx, args)
	if err != nil {
		t.Fatalf("Failed to execute query: %v", err)
	}

	if toolResult.IsError {
		t.Fatalf("Query should succeed, but returned error: %s", toolResult.Content[0].Text)
	}

	// Verify result contains expected content
	resultText := toolResult.Content[0].Text
	if !strings.Contains(resultText, executionID) {
		t.Errorf("Result should contain execution ID: %s", executionID)
	}

	if !strings.Contains(resultText, "Page 1/") {
		t.Errorf("Result should contain pagination info")
	}

	// Test 2: Search functionality
	args2 := map[string]interface{}{
		"execution_id": executionID,
		"search":       "error",
		"page":         float64(1),
		"limit":        float64(10),
	}

	toolResult2, err := executor.executeQueryExecutionResult(ctx, args2)
	if err != nil {
		t.Fatalf("Failed to execute search: %v", err)
	}

	if toolResult2.IsError {
		t.Fatalf("Search should succeed, but returned error: %s", toolResult2.Content[0].Text)
	}

	resultText2 := toolResult2.Content[0].Text
	if !strings.Contains(resultText2, "error") {
		t.Errorf("Search result should contain keyword: error")
	}

	// Test 3: Filter functionality
	args3 := map[string]interface{}{
		"execution_id": executionID,
		"filter":       "Port",
		"page":         float64(1),
		"limit":        float64(10),
	}

	toolResult3, err := executor.executeQueryExecutionResult(ctx, args3)
	if err != nil {
		t.Fatalf("Failed to execute filter: %v", err)
	}

	if toolResult3.IsError {
		t.Fatalf("Filter should succeed, but returned error: %s", toolResult3.Content[0].Text)
	}

	resultText3 := toolResult3.Content[0].Text
	if !strings.Contains(resultText3, "Port") {
		t.Errorf("Filter result should contain keyword: Port")
	}

	// Test 4: Missing required parameters
	args4 := map[string]interface{}{
		"page": float64(1),
	}

	toolResult4, err := executor.executeQueryExecutionResult(ctx, args4)
	if err != nil {
		t.Fatalf("Failed to execute query: %v", err)
	}

	if !toolResult4.IsError {
		t.Fatal("Missing execution_id should return an error")
	}

	// Test 5: Nonexistent execution ID
	args5 := map[string]interface{}{
		"execution_id": "nonexistent_id",
		"page":         float64(1),
	}

	toolResult5, err := executor.executeQueryExecutionResult(ctx, args5)
	if err != nil {
		t.Fatalf("Failed to execute query: %v", err)
	}

	if !toolResult5.IsError {
		t.Fatal("Nonexistent execution ID should return an error")
	}
}

func TestExecutor_ExecuteInternalTool_UnknownTool(t *testing.T) {
	executor := setupTestExecutor(t)

	ctx := context.Background()
	args := map[string]interface{}{
		"test": "value",
	}

	// Test unknown internal tool type
	toolResult, err := executor.executeInternalTool(ctx, "unknown_tool", "internal:unknown_tool", args)
	if err != nil {
		t.Fatalf("Failed to execute internal tool: %v", err)
	}

	if !toolResult.IsError {
		t.Fatal("Unknown tool type should return an error")
	}

	if !strings.Contains(toolResult.Content[0].Text, "unknown internal tool type") {
		t.Errorf("Error message should contain 'unknown internal tool type'")
	}
}

func TestExecutor_ExecuteInternalTool_NoStorage(t *testing.T) {
	executor := setupTestExecutor(t)
	// Do not set storage, test uninitialized scenario

	ctx := context.Background()
	args := map[string]interface{}{
		"execution_id": "test_id",
	}

	toolResult, err := executor.executeQueryExecutionResult(ctx, args)
	if err != nil {
		t.Fatalf("Failed to execute query: %v", err)
	}

	if !toolResult.IsError {
		t.Fatal("Uninitialized storage should return an error")
	}

	if !strings.Contains(toolResult.Content[0].Text, "result storage not initialized") {
		t.Errorf("Error message should contain 'result storage not initialized'")
	}
}

func TestBuildCommandArgs_RepeatedFlag(t *testing.T) {
	executor := setupTestExecutor(t)
	pos0 := 0
	gdb := &config.ToolConfig{
		Name:    "gdb",
		Command: "gdb",
		Enabled: true,
		Parameters: []config.ParameterConfig{
			{Name: "binary", Type: "string", Position: &pos0, Format: "positional", Required: true},
			{Name: "commands", Type: "string", Flag: "-ex", Format: "repeated-flag", Delimiter: ";"},
		},
	}

	got := executor.buildCommandArgs("gdb", gdb, map[string]interface{}{
		"binary":   "/bin/ls",
		"commands": "info functions; quit",
	})
	want := []string{"/bin/ls", "-ex", "info functions", "-ex", "quit"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("repeated-flag args mismatch.\n  got:  %v\n  want: %v", got, want)
	}

	// A single command yields exactly one -ex flag; empty tokens are dropped.
	got2 := executor.buildCommandArgs("gdb", gdb, map[string]interface{}{
		"binary":   "/bin/ls",
		"commands": "quit;",
	})
	want2 := []string{"/bin/ls", "-ex", "quit"}
	if strings.Join(got2, "|") != strings.Join(want2, "|") {
		t.Errorf("repeated-flag single-command mismatch.\n  got:  %v\n  want: %v", got2, want2)
	}
}

// TestBuildCommandArgs_NmapScanTypeWithPorts guards the fix for the nmap
// port-spec bug: when both `ports` and `scan_type` are supplied, the scan-type
// token must NOT be spliced between `-p` and its value (which made nmap reject
// "port specifications are illegal"). The target is position:0 (emitted first),
// so scan_type is appended -> a legal "nmap <target> -p 80,443 -sS".
func TestBuildCommandArgs_NmapScanTypeWithPorts(t *testing.T) {
	executor := setupTestExecutor(t)
	pos0 := 0
	nmap := &config.ToolConfig{
		Name:    "nmap",
		Command: "nmap",
		Enabled: true,
		Args:    []string{"-sT", "-sV", "-sC"}, // defaults — skipped when scan_type is set
		Parameters: []config.ParameterConfig{
			{Name: "target", Type: "string", Position: &pos0, Format: "positional", Required: true},
			{Name: "ports", Type: "string", Flag: "-p", Format: "flag"},
			{Name: "scan_type", Type: "string", Format: "template", Template: "{value}"},
		},
	}

	// ports + scan_type together — the failing combo.
	got := executor.buildCommandArgs("nmap", nmap, map[string]interface{}{
		"target":    "192.0.2.10",
		"ports":     "80,443",
		"scan_type": "-sS",
	})
	want := []string{"192.0.2.10", "-p", "80,443", "-sS"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("nmap ports+scan_type arg order mismatch.\n  got:  %v\n  want: %v", got, want)
	}

	// scan_type alone (no ports) still appends cleanly after the target.
	got2 := executor.buildCommandArgs("nmap", nmap, map[string]interface{}{
		"target":    "192.0.2.10",
		"scan_type": "-sS",
	})
	want2 := []string{"192.0.2.10", "-sS"}
	if strings.Join(got2, "|") != strings.Join(want2, "|") {
		t.Errorf("nmap scan_type-only arg order mismatch.\n  got:  %v\n  want: %v", got2, want2)
	}
}

func TestPaginateLines(t *testing.T) {
	lines := []string{"Line 1", "Line 2", "Line 3", "Line 4", "Line 5"}

	// Test first page
	page := paginateLines(lines, 1, 2)
	if page.Page != 1 {
		t.Errorf("Page number mismatch. Expected: 1, got: %d", page.Page)
	}
	if page.Limit != 2 {
		t.Errorf("Lines per page mismatch. Expected: 2, got: %d", page.Limit)
	}
	if page.TotalLines != 5 {
		t.Errorf("Total lines mismatch. Expected: 5, got: %d", page.TotalLines)
	}
	if page.TotalPages != 3 {
		t.Errorf("Total pages mismatch. Expected: 3, got: %d", page.TotalPages)
	}
	if len(page.Lines) != 2 {
		t.Errorf("First page line count mismatch. Expected: 2, got: %d", len(page.Lines))
	}

	// Test second page
	page2 := paginateLines(lines, 2, 2)
	if len(page2.Lines) != 2 {
		t.Errorf("Second page line count mismatch. Expected: 2, got: %d", len(page2.Lines))
	}
	if page2.Lines[0] != "Line 3" {
		t.Errorf("Second page first line mismatch. Expected: Line 3, got: %s", page2.Lines[0])
	}

	// Test last page
	page3 := paginateLines(lines, 3, 2)
	if len(page3.Lines) != 1 {
		t.Errorf("Third page line count mismatch. Expected: 1, got: %d", len(page3.Lines))
	}

	// Test out-of-range page number (should return last page)
	page4 := paginateLines(lines, 4, 2)
	if page4.Page != 3 {
		t.Errorf("Out-of-range page should be corrected to last page. Expected: 3, got: %d", page4.Page)
	}
	if len(page4.Lines) != 1 {
		t.Errorf("Last page should have only 1 line. Got: %d lines", len(page4.Lines))
	}

	// Test invalid page number (less than 1)
	page0 := paginateLines(lines, 0, 2)
	if page0.Page != 1 {
		t.Errorf("Invalid page number should be corrected to 1. Got: %d", page0.Page)
	}

	// Test empty list
	emptyPage := paginateLines([]string{}, 1, 10)
	if emptyPage.TotalLines != 0 {
		t.Errorf("Empty list total lines should be 0. Got: %d", emptyPage.TotalLines)
	}
	if len(emptyPage.Lines) != 0 {
		t.Errorf("Empty list should return empty result. Got: %d lines", len(emptyPage.Lines))
	}
}
