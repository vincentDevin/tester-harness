package execgate

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestSensitiveValueInjectsAndMasksOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local secret-substitution probe uses a POSIX shell")
	}
	e := setupTestExecutor(t)
	ctx := WithSensitiveValue(context.Background(), "{{captured_secret}}", "s3cr3t-value")
	res, err := e.executeSystemCommand(ctx, map[string]interface{}{"command": `printf %s "{{captured_secret}}"`})
	if err != nil || res == nil {
		t.Fatalf("executeSystemCommand = %+v, %v", res, err)
	}
	if res.IsError || strings.Contains(res.Content[0].Text, "s3cr3t-value") || !strings.Contains(res.Content[0].Text, "[REDACTED]") {
		t.Errorf("sensitive output = %+v", res)
	}
	// A background command cannot carry a secret substitution.
	bg, err := e.executeSystemCommand(ctx, map[string]interface{}{"command": "sleep 1 &"})
	if err != nil || bg == nil || !bg.IsError || !strings.Contains(bg.Content[0].Text, "foreground") {
		t.Errorf("background sensitive command = %+v, %v", bg, err)
	}
	// Empty placeholder/value bindings are ignored.
	if _, _, ok := sensitiveValueFromContext(WithSensitiveValue(context.Background(), "", "x")); ok {
		t.Error("empty placeholder bound")
	}
	if _, _, ok := sensitiveValueFromContext(WithSensitiveValue(context.Background(), "p", "")); ok {
		t.Error("empty value bound")
	}
	var nilCtx context.Context
	if p, v, ok := sensitiveValueFromContext(nilCtx); ok || p != "" || v != "" {
		t.Errorf("nil context sensitive = %q %q %v", p, v, ok)
	}
	if p, v, ok := sensitiveValueFromContext(context.Background()); ok || p != "" || v != "" {
		t.Errorf("bare context sensitive = %q %q %v", p, v, ok)
	}
}
