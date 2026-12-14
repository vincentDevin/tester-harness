package postgres

import (
	"context"
	"testing"
)

func TestDiffNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var e *Engagements
	if _, err := e.DiffEngagements(ctx, 1, 2); err == nil {
		t.Error("DiffEngagements nil")
	}
	if _, err := e.TraverseKillChain(ctx, 1, 0); err == nil {
		t.Error("TraverseKillChain nil")
	}
	c := NewEngagements(covbClosedPool(t))
	if _, err := c.DiffEngagements(ctx, 1, 2); err == nil {
		t.Error("DiffEngagements closed")
	}
	if _, err := c.TraverseKillChain(ctx, 1, 0); err == nil {
		t.Error("TraverseKillChain closed")
	}
}

func TestDiffEngagementsAndTraversalCov(t *testing.T) {
	t.Parallel()
	_, store, base := covbEngagement(t, "diffcov")
	ctx := context.Background()
	curr, err := store.Start(ctx, Engagement{Name: "diffcov-2", Target: "diffcov.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DiffEngagements(ctx, base.ID, base.ID); err == nil {
		t.Error("same engagement should be refused")
	}
	fixed := covbFinding(t, store, base, "fp-f", "high")
	covbFinding(t, store, base, "fp-p", "low")
	covbFinding(t, store, curr, "fp-p", "low")
	covbFinding(t, store, curr, "fp-n", "high")

	d, err := store.DiffEngagements(ctx, base.ID, curr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.NotReobserved) != 1 || d.NotReobserved[0].ID != fixed || len(d.New) != 1 || len(d.Persisted) != 1 ||
		d.Counts["high"] != (DiffCounter{NotReobserved: 1, New: 1}) || d.Counts["low"].Persisted != 1 {
		t.Errorf("diff = %+v", d)
	}

	// A chain a -> b -> c -> a: the cycle guard stops the walk, and the default
	// depth applies when none is given.
	a := covbFinding(t, store, base, "chain-a", "info")
	b := covbFinding(t, store, base, "chain-b", "info")
	c := covbFinding(t, store, base, "chain-c", "info")
	for _, e := range [][2]int64{{a, b}, {b, c}, {c, a}} {
		if _, err := store.LinkFindings(ctx, base.ID, e[0], e[1], "leads_to", ""); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := store.TraverseKillChain(ctx, a, 0)
	if err != nil || len(nodes) != 3 || nodes[0].FindingID != a || nodes[2].FindingID != c || nodes[2].Depth != 2 || nodes[1].Relation != "leads_to" {
		t.Errorf("nodes = %+v %v", nodes, err)
	}
	shallow, _ := store.TraverseKillChain(ctx, a, 1)
	if len(shallow) != 2 {
		t.Errorf("depth 1 = %+v", shallow)
	}
}
