package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

// A statement the instance signs verifies against the key /api/instance
// publishes.
func TestInstanceKeyIsPublished(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)

	rec := get(New(Deps{InstanceKey: pub}).Handler(), "/api/instance")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/instance = %d %s", rec.Code, rec.Body)
	}
	var got struct {
		KeyID       string `json:"key_id"`
		Algorithm   string `json:"algorithm"`
		PublicKey   string `json:"public_key"`
		PayloadType string `json:"payload_type"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(got.PublicKey)
	if err != nil || got.KeyID != attest.KeyID(pub) || got.Algorithm != "ed25519" || got.PayloadType != attest.InstancePayloadType {
		t.Fatalf("instance = %+v, %v", got, err)
	}
	env, err := attest.SignInstance(priv, attest.KindChainCheckpoint, map[string]int{"row_id": 1}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attest.VerifyInstance(env, ed25519.PublicKey(raw), attest.KindChainCheckpoint); err != nil {
		t.Errorf("a checkpoint did not verify against the published key: %v", err)
	}

	if rec := get(New(Deps{}).Handler(), "/api/instance"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without a key: %d, want 503", rec.Code)
	}
}
