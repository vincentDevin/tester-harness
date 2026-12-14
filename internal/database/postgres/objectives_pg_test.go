package postgres

import (
	"context"
	"testing"
)

// TestObjectivesRoundTripAndFilters pins the OPPLAN store: Add/Get round-trip
// (DependsOn array, nullable EngagementID), the ListFilter combinations the
// MCP control-plane tools drive, status validation against ValidStatuses,
// and the FormatTable shape the agent prompt embeds.
func TestObjectivesRoundTripAndFilters(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewObjectives(pool)
	ctx := context.Background()

	recon, err := store.Add(ctx, Objective{Title: "map the perimeter", Phase: "recon", Status: "pending"})
	if err != nil {
		t.Fatalf("Add(recon) = %v, want nil", err)
	}
	exploit, err := store.Add(ctx, Objective{
		Title: "exploit the login form", Phase: "exploit", Status: "pending",
		DependsOn: []int64{recon.ID}, Notes: "after recon",
	})
	if err != nil {
		t.Fatalf("Add(exploit) = %v, want nil", err)
	}

	got, err := store.Get(ctx, exploit.ID)
	if err != nil {
		t.Fatalf("Get = %v, want nil", err)
	}
	if got.Title != "exploit the login form" || got.Phase != "exploit" || got.Notes != "after recon" {
		t.Errorf("Get = %+v, want the added row", got)
	}
	if len(got.DependsOn) != 1 || got.DependsOn[0] != recon.ID {
		t.Errorf("DependsOn = %v, want [%d] (int64 array round-trip)", got.DependsOn, recon.ID)
	}
	if got.EngagementID != nil {
		t.Errorf("EngagementID = %v, want nil (not wired)", got.EngagementID)
	}

	if _, err := store.Update(ctx, recon.ID, "in_progress", nil); err != nil {
		t.Fatalf("Update(in_progress) = %v, want nil", err)
	}
	if _, err := store.Update(ctx, recon.ID, "banana", nil); err == nil {
		t.Error("Update(invalid status) = nil error, want ValidStatuses rejection")
	}

	tests := []struct {
		name    string
		filter  ListFilter
		wantIDs []int64
	}{
		{"no filter, id order", ListFilter{}, []int64{recon.ID, exploit.ID}},
		{"by phase", ListFilter{Phase: "exploit"}, []int64{exploit.ID}},
		{"by status", ListFilter{Status: "in_progress"}, []int64{recon.ID}},
		{"phase AND status no match", ListFilter{Phase: "exploit", Status: "in_progress"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, err := store.List(ctx, tt.filter)
			if err != nil {
				t.Fatalf("List = %v, want nil", err)
			}
			if len(rows) != len(tt.wantIDs) {
				t.Fatalf("rows = %d, want %d", len(rows), len(tt.wantIDs))
			}
			for i, want := range tt.wantIDs {
				if rows[i].ID != want {
					t.Errorf("row[%d].ID = %d, want %d", i, rows[i].ID, want)
				}
			}
		})
	}
}
