package alerting

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
)

type witnessServer struct {
	mu     sync.Mutex
	status int
	got    []*http.Request
	bodies [][]byte
}

func (s *witnessServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got, s.bodies = append(s.got, r), append(s.bodies, body)
	w.WriteHeader(s.status)
}

// A target subscribed to chain_checkpoint by name receives the checkpoint,
// which verifies against the instance key; no other target does.
func TestDeliverCheckpoint(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	env, err := attest.SignInstance(priv, attest.KindChainCheckpoint, pgdb.ChainCheckpointSubject{RowID: 42, HeadHash: "ab"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	c := pgdb.ChainCheckpoint{ID: 7, RowID: 42, HeadHash: "ab", SealedRows: 42, KeyID: attest.KeyID(pub), Envelope: env}

	witness, other := &witnessServer{status: http.StatusAccepted}, &witnessServer{status: http.StatusOK}
	ws, others := httptest.NewServer(witness), httptest.NewServer(other)
	defer ws.Close()
	defer others.Close()
	d := NewDispatcher(nil, nil, Config{}, zap.NewNop())
	if d.DeliverCheckpoint(c) || d.Subscribed(KindChainCheckpoint) {
		t.Error("delivered with no target")
	}
	d.applyReload(1, []pgdb.AlertWebhook{
		{ID: "w", URL: ws.URL, Enabled: true, EventTypes: []string{KindChainCheckpoint}},
		{ID: "all", URL: others.URL, Enabled: true},
		{ID: "scope", URL: others.URL, Enabled: true, EventTypes: []string{KindScopeViolation}},
	})
	if !d.Subscribed(KindChainCheckpoint) || d.Subscribed(KindAnomalyDetected) || !d.DeliverCheckpoint(c) {
		t.Fatal("a delivery the witness accepted was not reported")
	}
	if len(witness.got) != 1 || len(other.got) != 0 {
		t.Fatalf("witness got %d, others %d; want 1 and 0", len(witness.got), len(other.got))
	}
	if key := witness.got[0].Header.Get("Idempotency-Key"); key != "chain-checkpoint-7" {
		t.Errorf("Idempotency-Key = %q", key)
	}
	var body struct {
		Kind  string `json:"kind"`
		Event struct {
			Payload struct {
				CheckpointID int64           `json:"checkpoint_id"`
				Envelope     attest.Envelope `json:"envelope"`
			} `json:"payload"`
		} `json:"event"`
	}
	if err := json.Unmarshal(witness.bodies[0], &body); err != nil || body.Kind != KindChainCheckpoint || body.Event.Payload.CheckpointID != 7 {
		t.Fatalf("body = %s, %v", witness.bodies[0], err)
	}
	if _, err := attest.VerifyInstance(body.Event.Payload.Envelope, pub, attest.KindChainCheckpoint); err != nil {
		t.Errorf("the delivered checkpoint does not verify: %v", err)
	}

	witness.mu.Lock()
	witness.status = http.StatusInternalServerError
	witness.mu.Unlock()
	if d.DeliverCheckpoint(c) {
		t.Error("a refused delivery was reported as delivered")
	}
}
