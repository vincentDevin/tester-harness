package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/testkit/pgtest"
)

// Setup generates the instance key once, a restart reuses it, and a key file
// it cannot read stops it.
func TestSetupKeepsTheInstanceKey(t *testing.T) {
	// Not parallel: sets process env.
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	path := filepath.Join(t.TempDir(), "keys", "instance-key")
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", path)
	cfg := writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\n", pgtest.Acquire(t)))

	keyID := func() string {
		t.Helper()
		h, err := Setup(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Setup: %v", err)
		}
		defer h.Close()
		rec := httptest.NewRecorder()
		h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/instance", nil))
		var got struct {
			KeyID string `json:"key_id"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.KeyID == "" {
			t.Fatalf("GET /api/instance = %d %s", rec.Code, rec.Body)
		}
		return got.KeyID
	}
	first := keyID()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no key file after the first start: %v", err)
	}
	if again := keyID(); again != first {
		t.Errorf("the restart used key %s, want %s", again, first)
	}

	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "instance key") {
		t.Errorf("Setup with a damaged key = %v, want an instance key error", err)
	}
}
