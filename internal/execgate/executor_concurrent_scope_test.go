package execgate

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// TestConcurrentEngagementsHaveIndependentScopes is the regression test for
// audit B1.
//
// Before the fix, start_engagement wrote the engagement's scope into a
// process-wide single-slot registry (sandbox.SetActiveScope). Under v3
// multi-agent fan-out that meant:
//
//   - a second engagement silently REPLACED the first's RoE boundary, so agent A
//     could be gated by agent B's scope — or by none at all; and
//   - whichever engagement called finish_engagement first cleared the slot for
//     BOTH, dropping the surviving engagement's gate entirely.
//
// Scope now rides on the caller's own binder, carried on ctx. This test drives
// two engagements with disjoint scopes concurrently through the real executor
// gate and asserts neither can reach into the other's scope. Run under -race it
// also covers the binder's own locking.
func TestConcurrentEngagementsHaveIndependentScopes(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})

	bindingA := sandbox.NewBinding()
	bindingA.Bind(1, "", "10.0.0.5", sandbox.Scope{CIDRs: []string{"10.0.0.0/24"}})
	ctxA := sandbox.WithBinder(context.Background(), bindingA)

	bindingB := sandbox.NewBinding()
	bindingB.Bind(2, "", "192.168.1.5", sandbox.Scope{CIDRs: []string{"192.168.1.0/24"}})
	ctxB := sandbox.WithBinder(context.Background(), bindingB)

	// exec reports whether the scope gate REJECTED the call.
	exec := func(t *testing.T, ctx context.Context, target string) bool {
		t.Helper()
		res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": target})
		if err != nil {
			t.Fatalf("ExecuteTool(%s) = error %v, want a result", target, err)
		}
		// Anchored on the rule identifier, not the prose: this assertion is
		// what makes the isolation test meaningful, and coupling it to a
		// message would let a wording change turn it into a no-op.
		return res.IsError && strings.Contains(res.Content[0].Text, sandbox.RuleOutOfScope)
	}

	// Hammer both engagements concurrently: each repeatedly probes its own
	// target (must pass) and the other's (must be rejected). If the scopes
	// shared any state, one side would observe the other's boundary.
	const rounds = 40
	var wg sync.WaitGroup
	var mu sync.Mutex
	var leaks []string

	note := func(format string) {
		mu.Lock()
		leaks = append(leaks, format)
		mu.Unlock()
	}

	for _, tc := range []struct {
		name         string
		ctx          context.Context
		ownTarget    string
		othersTarget string
	}{
		{"A", ctxA, "10.0.0.5", "192.168.1.5"},
		{"B", ctxB, "192.168.1.5", "10.0.0.5"},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				if exec(t, tc.ctx, tc.ownTarget) {
					note(tc.name + " was rejected from its OWN scope (" + tc.ownTarget + ")")
					return
				}
				if !exec(t, tc.ctx, tc.othersTarget) {
					note(tc.name + " reached into the other engagement's scope (" + tc.othersTarget + ")")
					return
				}
			}
		}()
	}
	wg.Wait()

	if len(leaks) > 0 {
		t.Fatalf("scope isolation broken: %s", strings.Join(leaks, "; "))
	}

	// Finishing one engagement must not touch the other's boundary. The global
	// registry failed exactly here: ClearActiveScope wiped the single slot.
	bindingA.Unbind()

	if _, id := sandbox.ScopeFromContext(ctxA); id != 0 {
		t.Fatalf("A still bound after Unbind, engagement id = %d", id)
	}
	if _, id := sandbox.ScopeFromContext(ctxB); id != 2 {
		t.Fatalf("B's engagement id = %d after A finished, want 2", id)
	}
	if !exec(t, ctxB, "10.0.0.5") {
		t.Fatal("B's scope gate went permissive when A finished — the surviving engagement lost its boundary")
	}
	if exec(t, ctxB, "192.168.1.5") {
		t.Fatal("B was rejected from its own scope after A finished")
	}

	// A, now unbound, is ungated — the same posture as before any engagement
	// starts. It must NOT have inherited B's boundary.
	if exec(t, ctxA, "203.0.113.1") {
		t.Fatal("unbound A was gated by another engagement's scope")
	}
}

// TestRoEGateAppliesEveryClause is the B2 acceptance at the executor: the gate
// enforces the whole rules-of-engagement policy, not just the allow-list.
//
// Each clause is exercised through the real ExecuteTool path, because a policy
// that only holds in unit tests of the matcher is a policy that does not hold.
func TestRoEGateAppliesEveryClause(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})

	run := func(t *testing.T, sc sandbox.Scope, target string) (rejected bool, text string) {
		t.Helper()
		b := sandbox.NewBinding()
		b.Bind(1, "", target, sc)
		ctx := sandbox.WithBinder(context.Background(), b)
		res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": target})
		if err != nil {
			t.Fatalf("ExecuteTool = error %v, want a result", err)
		}
		if !res.IsError {
			return false, ""
		}
		return true, res.Content[0].Text
	}

	t.Run("deny beats allow", func(t *testing.T) {
		sc := sandbox.Scope{
			CIDRs: []string{"10.0.0.0/8"},
			Deny:  &sandbox.Targets{CIDRs: []string{"10.0.0.1/32"}},
		}
		if ok, _ := run(t, sc, "10.0.5.5"); ok {
			t.Error("an allowed target was rejected")
		}
		rejected, text := run(t, sc, "10.0.0.1")
		if !rejected {
			t.Fatal("an explicitly denied host inside an allowed range executed")
		}
		if !strings.Contains(text, sandbox.RuleDenyTarget) {
			t.Errorf("rejection text %q does not name the deny rule", text)
		}
		// The remedy must not tell the agent to widen scope around a client's
		// explicit exclusion.
		if strings.Contains(text, "widen the engagement's scope") {
			t.Error("the gate advised widening scope to bypass an explicit exclusion")
		}
		if !strings.Contains(text, "Do not test it") {
			t.Errorf("rejection text %q does not tell the agent to stop", text)
		}
	})

	t.Run("forbidden tool", func(t *testing.T) {
		sc := sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}, ForbiddenTools: []string{"pinger"}}
		rejected, text := run(t, sc, "10.0.0.5")
		if !rejected {
			t.Fatal("a forbidden tool executed against an in-scope target")
		}
		if !strings.Contains(text, sandbox.RuleForbiddenTool) {
			t.Errorf("rejection text %q does not name the tool prohibition", text)
		}
		if !strings.Contains(text, "do not attempt to reach the same capability another way") {
			t.Error("the gate does not warn against routing around a tool prohibition")
		}
	})

	t.Run("outside the testing window", func(t *testing.T) {
		// A one-minute window that is almost certainly not now.
		sc := sandbox.Scope{
			CIDRs:   []string{"10.0.0.0/8"},
			Windows: []sandbox.Window{{Start: "03:00", End: "03:01"}},
		}
		rejected, text := run(t, sc, "10.0.0.5")
		if !rejected && time.Now().UTC().Hour() != 3 {
			t.Fatal("a call outside the permitted window executed")
		}
		if rejected && !strings.Contains(text, sandbox.RuleTimeWindow) {
			t.Errorf("rejection text %q does not name the window rule", text)
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		sc := sandbox.Scope{
			CIDRs:      []string{"10.0.0.0/8"},
			RateLimits: &sandbox.RateLimits{PerTool: map[string]int{"pinger": 2}},
		}
		b := sandbox.NewBinding()
		// A distinct engagement id, so this subtest has its own budget.
		b.Bind(4242, "", "10.0.0.5", sc)
		ctx := sandbox.WithBinder(context.Background(), b)

		for i := 0; i < 2; i++ {
			res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": "10.0.0.5"})
			if err != nil || res.IsError {
				t.Fatalf("call %d rejected under a limit of 2: %v / %+v", i+1, err, res)
			}
		}
		res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": "10.0.0.5"})
		if err != nil {
			t.Fatalf("ExecuteTool = %v", err)
		}
		if !res.IsError {
			t.Fatal("a 3rd call passed a per-tool limit of 2")
		}
		if !strings.Contains(res.Content[0].Text, sandbox.RuleRateLimit) {
			t.Errorf("rejection text %q does not name the rate limit", res.Content[0].Text)
		}
	})

	t.Run("unconstrained scope still runs", func(t *testing.T) {
		if ok, text := run(t, sandbox.Scope{}, "anything.example.com"); ok {
			t.Errorf("an engagement with no policy at all was gated: %s", text)
		}
	})
}
