package builtin

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/opsecprofile"
)

func TestRenderPostureReportsEffectivePosture(t *testing.T) {
	t.Setenv(opsecprofile.EnvOpsec, "")
	p, _ := opsecprofile.PostureFor(opsecprofile.PostureStealth)
	out := renderPosture(opsecprofile.Bind(context.Background(), p, opsecprofile.SourceEngagement))
	if !strings.Contains(out, `effective posture: "stealth"`) || !strings.Contains(out, "from engagement") {
		t.Errorf("render = %s", out)
	}
	if strings.Contains(renderPosture(context.Background()), "effective posture") {
		t.Error("an undecorated call has no effective posture line")
	}
	t.Setenv(opsecprofile.EnvOpsec, "paranoid")
	if out := renderPosture(context.Background()); !strings.Contains(out, "supersedes") {
		t.Errorf("global posture render = %s", out)
	}
}
