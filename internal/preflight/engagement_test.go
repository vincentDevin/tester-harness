package preflight

import "testing"

func TestCheckEngagementRequirement(t *testing.T) {
	c := checkEngagementRequirement()
	if c.Name != "engagement" || c.Status != StatusOK || c.Detail == "" {
		t.Errorf("checkEngagementRequirement() = %+v, want OK with detail", c)
	}
}
