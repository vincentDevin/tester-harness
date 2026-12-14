package postgres

import (
	"context"
	"testing"
	"time"
)

// TestAlertWebhooksLifecycle pins the Phase-F/G store: the write-only secret
// contract (Get never returns it, "" on update keeps it, ListEnabled and
// GetForDispatch DO return it for delivery), the Discord branding overrides
// (NOT write-only — "" clears), event_types round-trip, delivery-status
// stamping, and delete.
func TestAlertWebhooksLifecycle(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewAlertWebhooks(pool)
	ctx := context.Background()

	created, err := store.Create(ctx, "wh-1", AlertWebhookInput{
		Name: "discord alerts", URL: "https://discord.example/webhook", Format: "discord",
		Enabled: true, EventTypes: []string{"finding_recorded", "scope_violation"},
		MinSeverity: "high", Secret: "hmac-secret",
		DiscordUsername: "tester-harness", DiscordAvatarURL: "https://x/a.png",
	})
	if err != nil {
		t.Fatalf("Create = %v, want nil", err)
	}
	if created.Secret != "" && created.Secret != "hmac-secret" {
		t.Errorf("Create returned Secret %q — read paths must not leak it", created.Secret)
	}

	got, err := store.Get(ctx, "wh-1")
	if err != nil {
		t.Fatalf("Get = %v, want nil", err)
	}
	if !got.HasSecret || got.Secret != "" {
		t.Errorf("Get = HasSecret %v / Secret %q, want (true, \"\") — write-only contract", got.HasSecret, got.Secret)
	}
	if len(got.EventTypes) != 2 || got.EventTypes[0] != "finding_recorded" {
		t.Errorf("EventTypes = %v, want the two created types", got.EventTypes)
	}
	if got.DiscordUsername != "tester-harness" {
		t.Errorf("DiscordUsername = %q, want tester-harness (branding is readable)", got.DiscordUsername)
	}

	// Update with empty Secret keeps the stored one; empty branding clears.
	if ok, err := store.Update(ctx, "wh-1", AlertWebhookInput{
		Name: "discord alerts", URL: "https://discord.example/webhook", Format: "discord",
		Enabled: true, EventTypes: []string{"finding_recorded"}, MinSeverity: "critical",
		Secret: "", DiscordUsername: "", DiscordAvatarURL: "",
	}); err != nil || !ok {
		t.Fatalf("Update = (%v, %v), want (true, nil)", ok, err)
	}
	got, _ = store.Get(ctx, "wh-1")
	if !got.HasSecret {
		t.Error("HasSecret = false after empty-Secret update, want kept (write-only UX)")
	}
	if got.DiscordUsername != "" {
		t.Errorf("DiscordUsername = %q after empty update, want cleared (branding is NOT write-only)", got.DiscordUsername)
	}
	if got.MinSeverity != "critical" || len(got.EventTypes) != 1 {
		t.Errorf("updated row = %+v, want critical + 1 event type", got)
	}

	// Delivery paths carry the literal secret.
	enabled, err := store.ListEnabled(ctx)
	if err != nil || len(enabled) != 1 {
		t.Fatalf("ListEnabled = (%d, %v), want 1", len(enabled), err)
	}
	if enabled[0].Secret != "hmac-secret" {
		t.Errorf("ListEnabled secret = %q, want the literal for HMAC signing", enabled[0].Secret)
	}
	dispatch, err := store.GetForDispatch(ctx, "wh-1")
	if err != nil || dispatch == nil || dispatch.Secret != "hmac-secret" {
		t.Fatalf("GetForDispatch = (%+v, %v), want the row with the literal secret", dispatch, err)
	}

	at := time.Now().Truncate(time.Second)
	if err := store.UpdateDeliveryStatus(ctx, "wh-1", "200", at); err != nil {
		t.Fatalf("UpdateDeliveryStatus = %v, want nil", err)
	}
	got, _ = store.Get(ctx, "wh-1")
	if got.LastStatus != "200" || got.LastSentAt == nil {
		t.Errorf("delivery status = (%q, %v), want (200, stamped)", got.LastStatus, got.LastSentAt)
	}

	if ok, err := store.Delete(ctx, "wh-1"); err != nil || !ok {
		t.Fatalf("Delete = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, _ := store.Delete(ctx, "wh-1"); ok {
		t.Error("second Delete = true, want false")
	}
	if rows, _ := store.List(ctx); len(rows) != 0 {
		t.Errorf("List after delete = %d, want 0", len(rows))
	}
}
