package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/intercept"
)

func TestInterceptRulesNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rule := intercept.Rule{Name: "r", Enabled: true, MatchType: intercept.MatchTool, Pattern: "nmap", Action: intercept.Deny}
	if NewInterceptRules(nil) != nil {
		t.Error("NewInterceptRules(nil) should be nil")
	}
	var s *InterceptRules
	if _, err := s.Create(ctx, rule); err == nil {
		t.Error("Create nil")
	}
	if _, err := s.Update(ctx, 1, rule); err == nil {
		t.Error("Update nil")
	}
	if err := s.Delete(ctx, 1); err == nil {
		t.Error("Delete nil")
	}
	if _, err := s.Get(ctx, 1); err == nil {
		t.Error("Get nil")
	}
	if _, err := s.List(ctx); err == nil {
		t.Error("List nil")
	}
	if _, err := s.Active(ctx, 1); err == nil {
		t.Error("Active nil")
	}

	c := NewInterceptRules(covbClosedPool(t))
	if _, err := c.Create(ctx, rule); err == nil || !strings.Contains(err.Error(), "insert intercept rule") {
		t.Errorf("Create closed = %v", err)
	}
	if _, err := c.Update(ctx, 1, rule); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Update closed = %v", err)
	}
	if err := c.Delete(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Delete closed = %v", err)
	}
	if _, err := c.Get(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get closed = %v", err)
	}
	if _, err := c.List(ctx); err == nil {
		t.Error("List closed")
	}
	if _, err := c.Active(ctx, 1); err == nil {
		t.Error("Active closed")
	}
}

func TestInterceptRulesRefusalsCov(t *testing.T) {
	t.Parallel()
	store, _ := newInterceptStore(t)
	ctx := context.Background()
	rule := intercept.Rule{Name: "r", Enabled: true, Priority: 10, MatchType: intercept.MatchTool, Pattern: "nmap", Action: intercept.Ask}

	if _, err := store.Create(ctx, intercept.Rule{}); !errors.Is(err, intercept.ErrInvalid) {
		t.Errorf("invalid create = %v", err)
	}
	if _, err := store.Update(ctx, 1, intercept.Rule{}); !errors.Is(err, intercept.ErrInvalid) {
		t.Errorf("invalid update = %v", err)
	}
	missing := int64(424242)
	withEng := rule
	withEng.EngagementID = &missing
	if _, err := store.Create(ctx, withEng); !errors.Is(err, intercept.ErrInvalid) || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("create for missing engagement = %v", err)
	}
	if _, err := store.Update(ctx, 424242, rule); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing = %v", err)
	}
	if err := store.Delete(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing = %v", err)
	}
	if _, err := store.Get(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("get missing = %v", err)
	}

	created, err := store.Create(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, created.ID, withEng); !errors.Is(err, intercept.ErrInvalid) {
		t.Errorf("update to missing engagement = %v", err)
	}
	// A failure that is not a missing engagement keeps its own message.
	covbFailOn(t, store.pool, `BEFORE INSERT ON harness.intercept_rules FOR EACH ROW`)
	if _, err := store.Create(ctx, rule); err == nil || errors.Is(err, intercept.ErrInvalid) || !strings.Contains(err.Error(), "insert intercept rule") {
		t.Errorf("forced failure = %v", err)
	}
}
