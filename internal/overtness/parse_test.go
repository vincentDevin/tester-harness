package overtness

import (
	"encoding/json"
	"testing"
)

func unmarshalPolicy(t *testing.T, raw string) *Policy {
	t.Helper()
	var p Policy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return &p
}
