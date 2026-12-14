package postgres

import (
	"context"
	"testing"
	"time"
)

func TestAlertWebhooksNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewAlertWebhooks(nil) != nil {
		t.Error("NewAlertWebhooks(nil) should be nil")
	}
	var s *AlertWebhooks
	if _, err := s.Create(ctx, "i", AlertWebhookInput{}); err == nil {
		t.Error("Create nil")
	}
	if _, err := s.Update(ctx, "i", AlertWebhookInput{}); err == nil {
		t.Error("Update nil")
	}
	if _, err := s.Delete(ctx, "i"); err == nil {
		t.Error("Delete nil")
	}
	if _, err := s.SetEnabled(ctx, "i", true); err == nil {
		t.Error("SetEnabled nil")
	}
	if _, err := s.Get(ctx, "i"); err == nil {
		t.Error("Get nil")
	}
	if _, err := s.List(ctx); err == nil {
		t.Error("List nil")
	}
	if _, err := s.ListEnabled(ctx); err == nil {
		t.Error("ListEnabled nil")
	}
	if _, err := s.GetForDispatch(ctx, "i"); err == nil {
		t.Error("GetForDispatch nil")
	}
	if err := s.UpdateDeliveryStatus(ctx, "i", "ok", time.Now()); err != nil {
		t.Errorf("UpdateDeliveryStatus nil = %v", err)
	}

	c := NewAlertWebhooks(covbClosedPool(t))
	if _, err := c.Create(ctx, "i", AlertWebhookInput{}); err == nil {
		t.Error("Create closed")
	}
	if _, err := c.Update(ctx, "i", AlertWebhookInput{}); err == nil {
		t.Error("Update closed")
	}
	if _, err := c.Delete(ctx, "i"); err == nil {
		t.Error("Delete closed")
	}
	if _, err := c.SetEnabled(ctx, "i", true); err == nil {
		t.Error("SetEnabled closed")
	}
	if _, err := c.Get(ctx, "i"); err == nil {
		t.Error("Get closed")
	}
	if _, err := c.List(ctx); err == nil {
		t.Error("List closed")
	}
	if _, err := c.ListEnabled(ctx); err == nil {
		t.Error("ListEnabled closed")
	}
	if _, err := c.GetForDispatch(ctx, "i"); err == nil {
		t.Error("GetForDispatch closed")
	}
	if err := c.UpdateDeliveryStatus(ctx, "i", "ok", time.Now()); err == nil {
		t.Error("UpdateDeliveryStatus closed")
	}
}

func TestAlertWebhooksCRUD(t *testing.T) {
	t.Parallel()
	s := NewAlertWebhooks(newTestPool(t))
	ctx := context.Background()

	got, err := s.Create(ctx, "w1", AlertWebhookInput{
		Name: "primary", URL: "https://hooks.example.com/a", Format: "discord", Enabled: true,
		EventTypes: []string{"finding"}, MinSeverity: "medium", Secret: "s3cret",
		DiscordUsername: "bot", DiscordAvatarURL: "https://example.com/a.png",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got.Name != "primary" || !got.HasSecret || got.Secret != "" || got.DiscordUsername != "bot" || len(got.EventTypes) != 1 || got.LastStatus != "" {
		t.Errorf("created = %+v", got)
	}
	if _, err := s.Create(ctx, "w1", AlertWebhookInput{Name: "dup", URL: "u", Format: "generic", MinSeverity: "high"}); err == nil {
		t.Error("duplicate id should fail")
	}
	if _, err := s.Create(ctx, "w2", AlertWebhookInput{Name: "off", URL: "https://hooks.example.com/b", Format: "generic", MinSeverity: "high"}); err != nil {
		t.Fatal(err)
	}

	missing, err := s.Get(ctx, "nope")
	if err != nil || missing != nil {
		t.Errorf("Get missing = %v %v", missing, err)
	}
	if d, err := s.GetForDispatch(ctx, "nope"); d != nil || err != nil {
		t.Errorf("GetForDispatch missing = %v %v", d, err)
	}

	// An empty secret on update keeps the stored one.
	ok, err := s.Update(ctx, "w1", AlertWebhookInput{Name: "renamed", URL: "https://hooks.example.com/a2", Format: "generic", Enabled: true, MinSeverity: "low"})
	if err != nil || !ok {
		t.Fatalf("Update = %v %v", ok, err)
	}
	d, err := s.GetForDispatch(ctx, "w1")
	if err != nil || d.Secret != "s3cret" || !d.HasSecret || d.Name != "renamed" || d.DiscordUsername != "" || d.EventTypes == nil {
		t.Errorf("dispatch = %+v %v", d, err)
	}
	if ok, _ := s.Update(ctx, "nope", AlertWebhookInput{Name: "x", URL: "u", Format: "generic", MinSeverity: "high"}); ok {
		t.Error("Update missing should report false")
	}

	at := time.Now().UTC().Truncate(time.Second)
	if err := s.UpdateDeliveryStatus(ctx, "w1", "delivered", at); err != nil {
		t.Fatal(err)
	}
	g, _ := s.Get(ctx, "w1")
	if g.LastStatus != "delivered" || g.LastSentAt == nil || !g.LastSentAt.Equal(at) {
		t.Errorf("delivery status = %+v", g)
	}

	all, err := s.List(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("List = %d %v", len(all), err)
	}
	enabled, err := s.ListEnabled(ctx)
	if err != nil || len(enabled) != 1 || enabled[0].ID != "w1" || enabled[0].Secret != "s3cret" || !enabled[0].HasSecret {
		t.Errorf("ListEnabled = %+v %v", enabled, err)
	}

	if ok, err := s.Delete(ctx, "w1"); err != nil || !ok {
		t.Errorf("Delete = %v %v", ok, err)
	}
	if ok, _ := s.Delete(ctx, "w1"); ok {
		t.Error("second delete should report false")
	}
}
