package postgres

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A finding is filed with a tracker once: a second filing, even one racing
// the first, returns the ticket already filed and files nothing.
func TestFindingTicketsFileOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, pool, _, id := triageFinding(t)
	tickets := NewFindingTickets(pool)
	var calls atomic.Int32
	//nolint:unparam // satisfies FindingTickets.File's callback signature
	file := func(context.Context) (string, string, error) {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		return "42", "https://tracker.example.com/issues/42", nil
	}

	var wg sync.WaitGroup
	results := make([]FindingTicket, 2)
	created := make([]bool, 2)
	errs := make([]error, 2)
	for i := range 2 {
		wg.Go(func() { results[i], created[i], errs[i] = tickets.File(ctx, id, "remediation", "alice", file) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || calls.Load() != 1 || created[0] == created[1] || results[0] != results[1] {
		t.Fatalf("two filings: %+v, created %v, errs %v, %d calls", results, created, errs, calls.Load())
	}
	got := results[0]
	if got.FindingID != id || got.Tracker != "remediation" || got.ExternalID != "42" || got.URL != "https://tracker.example.com/issues/42" ||
		got.CreatedBy != "alice" || got.CreatedAt.IsZero() {
		t.Errorf("ticket = %+v", got)
	}
	if again, made, err := tickets.File(ctx, id, " remediation ", "bob", file); err != nil || made || again != got || calls.Load() != 1 {
		t.Errorf("a later filing = %+v, created %v, %v", again, made, err)
	}
	if read, err := tickets.Get(ctx, id, "remediation"); err != nil || read != got {
		t.Errorf("get = %+v, %v", read, err)
	}
	if _, err := tickets.Get(ctx, id, "servicedesk"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get with another tracker = %v", err)
	}

	other, made, err := tickets.File(ctx, id, "servicedesk", "alice", func(context.Context) (string, string, error) { return "INC-9", "", nil })
	if err != nil || !made || other.ExternalID != "INC-9" || other.URL != "" {
		t.Errorf("another tracker = %+v, %v, %v", other, made, err)
	}
	all, err := tickets.ForFinding(ctx, id)
	if err != nil || len(all) != 2 || all[0] != got || all[1] != other {
		t.Errorf("for finding = %+v, %v", all, err)
	}
	if none, err := tickets.ForFinding(ctx, id+100); err != nil || none == nil || len(none) != 0 {
		t.Errorf("a finding with no tickets = %v, %v", none, err)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM harness.vulnerabilities WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if left, _ := tickets.ForFinding(ctx, id); len(left) != 0 {
		t.Errorf("a deleted finding kept %d tickets", len(left))
	}
}

// A filing that fails keeps nothing; one the tracker made is kept even when
// the request ends meanwhile.
func TestFindingTicketsKeepOnlyWhatWasFiled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, pool, _, id := triageFinding(t)
	tickets := NewFindingTickets(pool)
	refused := errors.New("the tracker refused")
	if _, _, err := tickets.File(ctx, id, "remediation", "alice", func(context.Context) (string, string, error) {
		return "", "", refused
	}); !errors.Is(err, refused) {
		t.Errorf("a refused filing = %v", err)
	}
	if _, err := tickets.Get(ctx, id, "remediation"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused filing was kept: %v", err)
	}
	if _, _, err := tickets.File(ctx, id, "remediation", "alice", func(context.Context) (string, string, error) {
		return " ", "", nil
	}); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a reference with no id = %v", err)
	}

	gone, cancel := context.WithCancel(ctx)
	kept, made, err := tickets.File(gone, id, "remediation", "alice", func(context.Context) (string, string, error) {
		cancel()
		return "7", "", nil
	})
	if err != nil || !made || kept.ExternalID != "7" {
		t.Errorf("filed as the request ended = %+v, %v, %v", kept, made, err)
	}

	called := false
	never := func(context.Context) (string, string, error) { called = true; return "1", "", nil }
	if _, _, err := tickets.File(ctx, id+100, "remediation", "alice", never); !errors.Is(err, ErrNotFound) || called {
		t.Errorf("no such finding = %v, filed %v", err, called)
	}
	for _, c := range [][2]string{{"", "alice"}, {"remediation", " "}} {
		if _, _, err := tickets.File(ctx, id, c[0], c[1], never); err == nil || called {
			t.Errorf("tracker %q by %q was taken", c[0], c[1])
		}
	}

	var none *FindingTickets
	if _, _, err := none.File(ctx, id, "t", "a", never); err == nil {
		t.Error("a nil store filed")
	}
	if _, err := none.Get(ctx, id, "t"); err == nil {
		t.Error("a nil store read")
	}
	if _, err := none.ForFinding(ctx, id); err == nil {
		t.Error("a nil store listed")
	}
	if NewFindingTickets(nil) != nil {
		t.Error("a store without a pool")
	}
	pool.Close()
	if _, _, err := tickets.File(ctx, id, "t", "a", never); err == nil || called {
		t.Error("a closed pool filed")
	}
	if _, err := tickets.Get(ctx, id, "t"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a closed pool read: %v", err)
	}
	if _, err := tickets.ForFinding(ctx, id); err == nil {
		t.Error("a closed pool listed")
	}
}
