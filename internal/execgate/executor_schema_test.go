package execgate

import (
	"reflect"
	"testing"

	"tester-harness/internal/config"
)

// TestConvertToOpenAIType pins the YAML-type -> JSON-Schema-type mapping the
// tool schemas are built from; unknown types pass through unchanged
// .
func TestConvertToOpenAIType(t *testing.T) {
	e := setupTestExecutor(t)

	tests := []struct {
		in   string
		want string
	}{
		{"", "string"},
		{"   ", "string"},
		{"bool", "boolean"},
		{"int", "number"},
		{"integer", "number"},
		{"float", "number"},
		{"double", "number"},
		{"string", "string"},
		{"array", "array"},
		{"object", "object"},
		{"weirdtype", "weirdtype"},
	}
	for _, tt := range tests {
		if got := e.convertToOpenAIType(tt.in); got != tt.want {
			t.Errorf("convertToOpenAIType(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestBuildInputSchema pins the JSON-Schema assembly the MCP tool listing
// exposes to models: required collection, enum from Options, default
// passthrough, the array-items requirement (OpenAI's strict validator
// rejects array params without items), and the empty-name skip
// .
func TestBuildInputSchema(t *testing.T) {
	e := setupTestExecutor(t)

	tool := config.ToolConfig{
		Name:    "t",
		Command: "t",
		Parameters: []config.ParameterConfig{
			{Name: "target", Type: "string", Description: "host", Required: true},
			{Name: "mode", Type: "string", Options: []string{"fast", "slow"}, Default: "fast"},
			{Name: "tags", Type: "array", Items: "integer"},
			{Name: "  ", Type: "string", Description: "empty name must be skipped"},
		},
	}

	schema := e.buildInputSchema(&tool)
	props, ok := schema["properties"].(map[string]interface{})
	if !ok {
		t.Fatalf("properties has type %T, want map", schema["properties"])
	}
	if len(props) != 3 {
		t.Fatalf("len(properties) = %d (%v), want 3 (empty-name param skipped)", len(props), props)
	}

	if !reflect.DeepEqual(schema["required"], []string{"target"}) {
		t.Errorf("required = %v, want [target]", schema["required"])
	}

	mode := props["mode"].(map[string]interface{})
	if !reflect.DeepEqual(mode["enum"], []string{"fast", "slow"}) {
		t.Errorf("mode.enum = %v, want [fast slow]", mode["enum"])
	}
	if mode["default"] != "fast" {
		t.Errorf("mode.default = %v, want fast", mode["default"])
	}

	tags := props["tags"].(map[string]interface{})
	if tags["type"] != "array" {
		t.Errorf("tags.type = %v, want array", tags["type"])
	}
	items, ok := tags["items"].(map[string]interface{})
	if !ok || items["type"] != "number" {
		t.Errorf("tags.items = %v, want {type: number} (integer converts to number)", tags["items"])
	}
}

// TestBuildInputSchemaNoParameters pins the empty-schema shape for tools that
// only use fixed args.
func TestBuildInputSchemaNoParameters(t *testing.T) {
	e := setupTestExecutor(t)

	schema := e.buildInputSchema(&config.ToolConfig{Name: "t", Command: "t"})
	props, ok := schema["properties"].(map[string]interface{})
	if !ok || len(props) != 0 {
		t.Errorf("properties = %v, want empty map", schema["properties"])
	}
	req, ok := schema["required"].([]string)
	if !ok || len(req) != 0 {
		t.Errorf("required = %v, want empty []string", schema["required"])
	}
	if schema["type"] != "object" {
		t.Errorf("type = %v, want object", schema["type"])
	}
}
