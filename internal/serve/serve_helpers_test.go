package serve

import (
	"testing"
	"time"

	"tester-harness/internal/events"

	"go.uber.org/zap"
)

func TestEnvHelpers(t *testing.T) {
	// Not parallel: mutates process env via t.Setenv.
	t.Setenv("HARNESS_TEST_S", "hello")
	if envString("HARNESS_TEST_S", "def") != "hello" {
		t.Error("envString(set) should return the value")
	}
	if envString("HARNESS_TEST_UNSET_S", "def") != "def" {
		t.Error("envString(unset) should return the default")
	}

	t.Setenv("HARNESS_TEST_B", "yes")
	if !envBool("HARNESS_TEST_B", false) {
		t.Error("envBool(yes) should be true")
	}
	t.Setenv("HARNESS_TEST_B2", "off")
	if envBool("HARNESS_TEST_B2", true) {
		t.Error("envBool(off) should be false")
	}
	if !envBool("HARNESS_TEST_UNSET_B", true) {
		t.Error("envBool(unset) should return the default")
	}

	t.Setenv("HARNESS_TEST_I", "42")
	if envInt("HARNESS_TEST_I", 0) != 42 {
		t.Error("envInt should parse the value")
	}
	t.Setenv("HARNESS_TEST_I_BAD", "notanint")
	if envInt("HARNESS_TEST_I_BAD", 9) != 9 {
		t.Error("envInt(non-numeric) should return the default")
	}
	if envMillis("HARNESS_TEST_I", 0) != 42*time.Millisecond {
		t.Error("envMillis should scale envInt by a millisecond")
	}
}

func TestMetricsLocation(t *testing.T) {
	// Not parallel: mutates process env.
	t.Setenv("HARNESS_TZ", "UTC")
	if got := metricsLocation(); got.String() != "UTC" {
		t.Errorf("metricsLocation(UTC) = %v, want UTC", got)
	}
	t.Setenv("HARNESS_TZ", "Not/AZone")
	if got := metricsLocation(); got != time.Local {
		t.Errorf("metricsLocation(invalid tz) = %v, want time.Local", got)
	}
}

func TestSkillStatsCtx(t *testing.T) {
	t.Parallel()
	ctx, cancel := skillStatsCtx()
	defer cancel()
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) <= 0 {
		t.Error("skillStatsCtx should return a context with a future deadline")
	}
}

func TestEventsBus(t *testing.T) {
	t.Parallel()
	bus := eventsBus(nil, zap.NewNop())
	if bus == nil {
		t.Fatal("eventsBus(nil store) should return a non-nil bus")
	}
	// Publishing to the drainless (nil-sink) bus must not panic.
	bus.Publish(events.ActivityEvent{ID: "x", Type: "tool_call"})
}

func TestAPIKeyID(t *testing.T) {
	for in, want := range map[string]string{"key:abc": "abc", "admin": "", "stdio": "", "": ""} {
		if got := apiKeyID(in); got != want {
			t.Errorf("apiKeyID(%q) = %q, want %q", in, got, want)
		}
	}
}
