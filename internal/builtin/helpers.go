package builtin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
)

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func sourceFromContext(ctx context.Context) (source, connID string) {
	if conn := mcp.ConnectionFromContext(ctx); conn != nil {
		return events.SourceMCPExternal, conn.ID
	}
	return events.SourceAgent, ""
}

// sessionOf is the call's session, or "".
func sessionOf(ctx context.Context) string {
	_, id := sourceFromContext(ctx)
	return id
}

func findingFingerprint(title, target, vulnType string) string {
	norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	sum := sha256.Sum256([]byte(norm(title) + "|" + norm(target) + "|" + norm(vulnType)))
	return hex.EncodeToString(sum[:])
}
