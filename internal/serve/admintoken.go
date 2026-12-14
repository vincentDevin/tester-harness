package serve

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultAdminTokenFile is where a generated admin token is kept when
// HARNESS_HTTP_TOKEN is not set (override with HARNESS_TOKEN_FILE).
const DefaultAdminTokenFile = "data/admin-token"

// ResolveAdminToken returns the admin bearer token for the HTTP surfaces. An
// explicit token (HARNESS_HTTP_TOKEN) wins. Otherwise the token stored at path
// is reused, or a random one is generated and written there with mode 0600, so
// /mcp, the tool gateway, /metrics and /api are never served unauthenticated.
// Any failure is returned rather than falling back to no auth.
func ResolveAdminToken(explicit, path string) (token string, generated bool, err error) {
	if t := strings.TrimSpace(explicit); t != "" {
		return t, false, nil
	}
	if path == "" {
		path = DefaultAdminTokenFile
	}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if t := strings.TrimSpace(string(raw)); t != "" {
			if err := os.Chmod(path, 0o600); err != nil {
				return "", false, fmt.Errorf("restrict admin token file %s: %w", path, err)
			}
			return t, false, nil
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", false, fmt.Errorf("read admin token file %s: %w", path, err)
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", false, fmt.Errorf("generate admin token: %w", err)
	}
	t := hex.EncodeToString(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, fmt.Errorf("create admin token directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(t+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("write admin token file %s: %w", path, err)
	}
	return t, true, nil
}
