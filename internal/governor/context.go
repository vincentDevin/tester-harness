package governor

import "context"

// ctxConfigKey carries a per-call governor Config (e.g. the pacing bound to the
// connecting client's opsec posture). A globally-configured governor supersedes
// it; see Governor.effectiveConfig.
type ctxConfigKey struct{}

// WithConfig binds a per-call governor Config onto the context. The opsec layer
// uses this to pace a role/engagement whose posture requests it, without
// mutating the server-wide governor.
func WithConfig(ctx context.Context, cfg Config) context.Context {
	return context.WithValue(ctx, ctxConfigKey{}, cfg)
}

func configFromContext(ctx context.Context) Config {
	if ctx == nil {
		return Config{}
	}
	if c, ok := ctx.Value(ctxConfigKey{}).(Config); ok {
		return c
	}
	return Config{}
}

// enabled reports whether a Config activates any control.
func (c Config) enabled() bool {
	return c.MinInterval > 0 || c.Jitter > 0 || c.MaxCallsPerEngagement > 0
}
