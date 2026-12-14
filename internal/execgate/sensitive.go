package execgate

import "context"

// ctxSensitiveValue carries a secret value injected into one shell command.
// The command string itself contains a placeholder, so the value never appears
// in recorded arguments, logs or the approval request.
type ctxSensitiveValueKey struct{}

type sensitiveValue struct {
	placeholder string
	value       string
}

// WithSensitiveValue binds a placeholder -> secret substitution to ctx. The
// shell exec path replaces the placeholder with an environment reference and
// masks the value out of output and logs.
func WithSensitiveValue(ctx context.Context, placeholder, value string) context.Context {
	if placeholder == "" || value == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxSensitiveValueKey{}, sensitiveValue{placeholder: placeholder, value: value})
}

func sensitiveValueFromContext(ctx context.Context) (placeholder, value string, ok bool) {
	if ctx == nil {
		return "", "", false
	}
	v, ok := ctx.Value(ctxSensitiveValueKey{}).(sensitiveValue)
	return v.placeholder, v.value, ok && v.placeholder != "" && v.value != ""
}
