package sandbox

import (
	"context"
	"strings"
)

// VantageForConfig names the network vantage a sandbox connection represents:
// its declared zone where set, else its connector identity. Captured material
// recorded through one vantage is refused through another by default.
func VantageForConfig(cfg Config) string {
	if z := strings.TrimSpace(cfg.Zone); z != "" {
		return z
	}
	if n := strings.TrimSpace(cfg.ContainerName); n != "" {
		return "sandbox:" + n
	}
	if h := strings.TrimSpace(cfg.SSHHost); h != "" {
		return "ssh:" + h
	}
	return "default"
}

// VantageFromContext returns the vantage of the call's bound sandbox config,
// or "default" when none is bound.
func VantageFromContext(ctx context.Context) string {
	if cfg, ok := ConfigFromContext(ctx); ok {
		return VantageForConfig(cfg)
	}
	return "default"
}
