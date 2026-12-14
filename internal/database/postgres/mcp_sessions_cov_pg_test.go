package postgres

import (
	"context"
	"testing"
)

func TestMCPSessionsNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewMCPSessions(nil) != nil {
		t.Error("NewMCPSessions(nil) should be nil")
	}
	var s *MCPSessions
	if err := s.Insert(ctx, MCPSessionInsert{}); err != nil {
		t.Errorf("Insert nil = %v", err)
	}
	if err := s.UpdateBinding(ctx, "i", 1, ""); err != nil {
		t.Errorf("UpdateBinding nil = %v", err)
	}
	if err := s.Disconnect(ctx, "i", 1); err != nil {
		t.Errorf("Disconnect nil = %v", err)
	}
	if _, err := s.List(ctx, false, 0, 0); err == nil {
		t.Error("List nil")
	}

	c := NewMCPSessions(covbClosedPool(t))
	if err := c.Insert(ctx, MCPSessionInsert{ID: "i", Transport: "http"}); err == nil {
		t.Error("Insert closed")
	}
	if err := c.UpdateBinding(ctx, "i", 1, ""); err == nil {
		t.Error("UpdateBinding closed")
	}
	if err := c.Disconnect(ctx, "i", 1); err == nil {
		t.Error("Disconnect closed")
	}
	if _, err := c.List(ctx, false, 0, 0); err == nil {
		t.Error("List closed")
	}
}

func TestMCPSessionsLifecycleCov(t *testing.T) {
	t.Parallel()
	pool, _, eng := covbEngagement(t, "sess")
	s := NewMCPSessions(pool)
	ctx := context.Background()

	if err := s.Insert(ctx, MCPSessionInsert{ID: "a", SessionID: "sid", Transport: "http", RemoteAddr: "203.0.113.5", ClientName: "cli"}); err != nil {
		t.Fatal(err)
	}
	// Re-inserting merges client details instead of failing.
	if err := s.Insert(ctx, MCPSessionInsert{ID: "a", Transport: "http", ClientName: "cli2", ClientVersion: "1.2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Insert(ctx, MCPSessionInsert{ID: "b", Transport: "stdio"}); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateBinding(ctx, "a", eng.ID, eng.TargetIDString()); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateBinding(ctx, "b", 0, "not-a-uuid"); err != nil {
		t.Fatal(err)
	}
	if err := s.Disconnect(ctx, "b", 9); err != nil {
		t.Fatal(err)
	}

	all, err := s.List(ctx, false, 0, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("List = %+v %v", all, err)
	}
	by := map[string]MCPSessionRow{}
	for _, r := range all {
		by[r.ID] = r
	}
	a, b := by["a"], by["b"]
	if a.SessionID != "sid" || a.RemoteAddr != "203.0.113.5" || a.ClientName != "cli2" || a.ClientVersion != "1.2" ||
		a.EngagementID != eng.ID || a.TargetID != eng.TargetIDString() || a.DisconnectedAt != nil {
		t.Errorf("a = %+v", a)
	}
	if b.ToolCalls != 9 || b.DisconnectedAt == nil || b.EngagementID != 0 || b.TargetID != "" {
		t.Errorf("b = %+v", b)
	}

	live, _ := s.List(ctx, true, 5000, 0)
	if len(live) != 1 || live[0].ID != "a" {
		t.Errorf("live = %+v", live)
	}
	if page, _ := s.List(ctx, false, 1, 1); len(page) != 1 {
		t.Errorf("page = %d", len(page))
	}
}
