package preflight

import "testing"

func TestCheckClientKey(t *testing.T) {
	c := checkClientKey()
	if c.Name != "client-key" || c.Status != StatusOK || c.Detail == "" {
		t.Errorf("checkClientKey() = %+v, want OK with detail", c)
	}
}
