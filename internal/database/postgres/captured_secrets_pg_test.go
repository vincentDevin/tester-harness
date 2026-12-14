package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/secretvault"
)

func TestCapturedSecretsStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	eng, err := engs.Start(ctx, Engagement{Name: "secrets", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	store := NewCapturedSecrets(pool)
	var published []events.ActivityEvent
	store.SetAudit(func(ev events.ActivityEvent) { published = append(published, ev) })
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	nonce := []byte("123456789012")
	ciphertext := []byte("ciphertext-that-is-not-the-value")
	sec, err := store.Create(ctx, secretvault.Sealed{
		Secret: secretvault.Secret{EngagementID: eng.ID, Kind: secretvault.KindPassword, Label: "admin", Source: "shell", Status: secretvault.StatusActive, CreatedAt: now},
		KeyID:  "key-1", Nonce: nonce, Ciphertext: ciphertext,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sec.ID == 0 || sec.Status != secretvault.StatusActive || sec.Kind != secretvault.KindPassword || sec.Label != "admin" || sec.Source != "shell" || sec.UseCount != 0 {
		t.Errorf("created = %+v", sec)
	}
	sealed, err := store.Get(ctx, sec.ID)
	if err != nil || sealed.KeyID != "key-1" || string(sealed.Ciphertext) != string(ciphertext) || string(sealed.Nonce) != string(nonce) {
		t.Errorf("Get = %+v, %v", sealed, err)
	}
	if _, err := store.Get(ctx, 999999); !errors.Is(err, secretvault.ErrNotFound) {
		t.Errorf("missing Get = %v", err)
	}
	list, err := store.ListByEngagement(ctx, eng.ID)
	if err != nil || len(list) != 1 || list[0].ID != sec.ID {
		t.Errorf("List = %+v, %v", list, err)
	}
	if other, err := store.ListByEngagement(ctx, eng.ID+100); err != nil || len(other) != 0 {
		t.Errorf("other List = %+v, %v", other, err)
	}
	// Used increments use_count and writes a chain event without values.
	used, err := store.MarkUsed(ctx, sec.ID, int64Ptr(55), "use_captured_secret", now)
	if err != nil || used.UseCount != 1 || used.LastUsedAt == nil {
		t.Fatalf("MarkUsed = %+v, %v", used, err)
	}
	if _, err := store.MarkUsed(ctx, 999999, nil, "x", now); !errors.Is(err, secretvault.ErrNotFound) {
		t.Errorf("missing MarkUsed = %v", err)
	}
	// Destroy zeroises the ciphertext and nonce, marks destroyed; repeat is idempotent.
	dst, err := store.Destroy(ctx, sec.ID, now, "destroyed at close")
	if err != nil || dst.Status != secretvault.StatusDestroyed || dst.DestroyedAt == nil || dst.Note != "destroyed at close" {
		t.Fatalf("Destroy = %+v, %v", dst, err)
	}
	after, _ := store.Get(ctx, sec.ID)
	if after.Status != secretvault.StatusDestroyed || len(after.Ciphertext) != 0 || len(after.Nonce) != 0 {
		t.Errorf("after Destroy = %+v", after)
	}
	if repeat, err := store.Destroy(ctx, sec.ID, now, "again"); err != nil || repeat.Status != secretvault.StatusDestroyed {
		t.Errorf("repeat Destroy = %+v, %v", repeat, err)
	}
	if _, err := store.Destroy(ctx, 999999, now, "x"); !errors.Is(err, secretvault.ErrNotFound) {
		t.Errorf("missing Destroy = %v", err)
	}
	report := secretvault.DestroyReport{EngagementID: eng.ID, Total: 1, Destroyed: 1, Secrets: []secretvault.Result{
		{SecretID: sec.ID, Kind: sec.Kind, Label: sec.Label, Status: secretvault.StatusDestroyed, Note: "destroyed at close"},
	}}
	if err := store.RecordDestroyReport(ctx, eng.ID, report); err != nil {
		t.Fatalf("RecordDestroyReport: %v", err)
	}
	// The chain has the lifecycle events and no plaintext value/ciphertext.
	rows, err := pool.Query(ctx, `SELECT event_type, payload::text FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type IN ($2,$3,$4,$5) ORDER BY id`, eng.ID,
		events.TypeCapturedSecretRecorded, events.TypeCapturedSecretUsed, events.TypeCapturedSecretDestroyed, events.TypeCapturedSecretCloseout)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var typ, payload string
		if err := rows.Scan(&typ, &payload); err != nil {
			t.Fatal(err)
		}
		counts[typ]++
		if strings.Contains(payload, string(ciphertext)) || strings.Contains(payload, "ciphertext-that-is-not-the-value") || strings.Contains(payload, "123456789012") {
			t.Errorf("event payload carries ciphertext/nonce: %s", payload)
		}
		var p map[string]any
		_ = json.Unmarshal([]byte(payload), &p)
		switch typ {
		case events.TypeCapturedSecretRecorded:
			if p["kind"] != secretvault.KindPassword || p["artifact_id"] == nil || p["source"] != "shell" {
				t.Errorf("recorded payload = %s", payload)
			}
		case events.TypeCapturedSecretUsed:
			if p["approval_id"] != float64(55) || p["tool"] != "use_captured_secret" {
				t.Errorf("used payload = %s", payload)
			}
		case events.TypeCapturedSecretDestroyed:
			if p["status"] != secretvault.StatusDestroyed || p["note"] != "destroyed at close" {
				t.Errorf("destroyed payload = %s", payload)
			}
		case events.TypeCapturedSecretCloseout:
			if p["total"] != float64(1) || p["destroyed"] != float64(1) || p["outstanding"] != float64(0) {
				t.Errorf("report payload = %s", payload)
			}
			if _, ok := p["secrets"].([]any); !ok {
				t.Errorf("report secrets = %s", payload)
			}
		}
	}
	if counts[events.TypeCapturedSecretRecorded] != 1 || counts[events.TypeCapturedSecretUsed] != 1 ||
		counts[events.TypeCapturedSecretDestroyed] != 1 || counts[events.TypeCapturedSecretCloseout] != 1 {
		t.Errorf("event counts = %v", counts)
	}
	if len(published) < 4 {
		t.Errorf("published %d events", len(published))
	}
	// Nil store errors.
	var nilStore *CapturedSecrets
	if _, err := nilStore.Create(ctx, secretvault.Sealed{}); err == nil {
		t.Error("nil Create succeeded")
	}
	if _, err := nilStore.Get(ctx, 1); err == nil {
		t.Error("nil Get succeeded")
	}
	if _, err := nilStore.ListByEngagement(ctx, 1); err == nil {
		t.Error("nil List succeeded")
	}
	if _, err := nilStore.Destroy(ctx, 1, now, "x"); err == nil {
		t.Error("nil Destroy succeeded")
	}
	if _, err := nilStore.MarkUsed(ctx, 1, nil, "x", now); err == nil {
		t.Error("nil MarkUsed succeeded")
	}
	if err := nilStore.RecordDestroyReport(ctx, 1, secretvault.DestroyReport{}); err == nil {
		t.Error("nil report succeeded")
	}
}

func int64Ptr(v int64) *int64 { return &v }
