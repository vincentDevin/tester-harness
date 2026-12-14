package serve

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/alerting"
	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

// With an alert target subscribed to chain_checkpoint, the harness delivers
// each checkpoint to it once, and the copy verifies against the key
// GET /api/instance publishes.
func TestSetupDeliversCheckpointsToAWitness(t *testing.T) {
	// Not parallel: sets process env.
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", filepath.Join(t.TempDir(), "instance-key"))
	t.Setenv("HARNESS_SEAL_INTERVAL", "20ms")
	t.Setenv("HARNESS_CHECKPOINT_INTERVAL", "1h")
	ctx := context.Background()
	dsn := pgtest.Acquire(t)

	var mu sync.Mutex
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		bodies = append(bodies, b)
	}))
	defer srv.Close()
	received := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(bodies)
	}

	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	_, err = pgdb.NewAlertWebhooks(pool).Create(ctx, "witness", pgdb.AlertWebhookInput{
		Name: "witness", URL: srv.URL, Format: alerting.FormatGeneric, Enabled: true, EventTypes: []string{alerting.KindChainCheckpoint},
	})
	pool.Close()
	if err != nil {
		t.Fatal(err)
	}

	h, err := Setup(ctx, writeConfig(t, fmt.Sprintf("database:\n  dsn: %q\n", dsn)))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)
	h.Bus.Publish(events.ActivityEvent{Type: events.TypeToolCall, Source: events.SourceAgent, Status: events.StatusCompleted})

	// The seal loop and the database can take a while to start under the full
	// -race suite, where every package runs in parallel. The assertion is that
	// the checkpoint is delivered exactly once, not that it arrives inside a
	// tight deadline, so poll generously and then settle before counting.
	for deadline := time.Now().Add(60 * time.Second); received() == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(time.Second) // many more seal passes must not deliver it again
	if n := received(); n != 1 {
		t.Fatalf("the witness received %d deliveries, want the one checkpoint once", n)
	}

	rec := httptest.NewRecorder()
	h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/instance", nil))
	var inst struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inst); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(inst.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Event struct {
			Payload struct {
				Envelope attest.Envelope `json:"envelope"`
			} `json:"payload"`
		} `json:"event"`
	}
	if err := json.Unmarshal(bodies[0], &body); err != nil {
		t.Fatal(err)
	}
	if _, err := attest.VerifyInstance(body.Event.Payload.Envelope, ed25519.PublicKey(pub), attest.KindChainCheckpoint); err != nil {
		t.Errorf("the delivered checkpoint does not verify against /api/instance: %v", err)
	}
}
