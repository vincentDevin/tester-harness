package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/httpapi"
)

// scriptedOperator is the human at the approval queue, played by the scenario.
//
// It wraps the REAL Postgres-backed approval store rather than replacing it.
// That matters: the queue is persistent by design (a pending request that
// vanishes on restart is a decision the operator never got to make), the
// executor really blocks on AwaitDecision's polling loop, and migration 0024's
// CHECK constraints really run. A fake gate would test none of that and would
// happily accept a decision shape the database would reject.
//
// What is scripted is only the answer: when a request appears, a goroutine
// decides it the way the scenario said an operator would — or deliberately
// leaves it alone so it expires.
type scriptedOperator struct {
	store *pgdb.Approvals
	// api is the operator's REST surface: decisions go through the same
	// handler an operator's console or script uses, not the store.
	api http.Handler

	mu sync.Mutex
	// answers is the queue of scripted decisions, consumed in the order
	// requests are raised. A queue rather than a per-tool map because the same
	// tool can legitimately be gated twice in one scenario with different
	// answers, and "the second time, deny" is a scenario worth being able to
	// write.
	answers []ApprovalAnswer
	// raised records every request the executor actually enqueued, so the
	// runner can assert that the actions gated were the ones the scenario
	// expected to be gated — and, just as importantly, that nothing else was.
	raised []pgdb.ApprovalRequest

	// unansweredExpiry caps the deadline of a request this operator will not
	// answer. Only those are shortened: an answered request keeps the gate's
	// own deadline, so the asynchronous decision cannot lose a race against it.
	unansweredExpiry time.Duration
}

func newScriptedOperator(store *pgdb.Approvals, answers []ApprovalAnswer, unansweredExpiry time.Duration) *scriptedOperator {
	return &scriptedOperator{
		store: store, answers: answers, unansweredExpiry: unansweredExpiry,
		api: httpapi.New(httpapi.Deps{Approvals: store}).Handler(),
	}
}

// decide answers request id through the REST decision endpoint.
func (o *scriptedOperator) decide(ctx context.Context, id int64, approved bool) error {
	body, _ := json.Marshal(map[string]any{"approved": approved, "decided_by": "scenario-operator", "note": "scripted decision"})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", id), bytes.NewReader(body))
	rec := httptest.NewRecorder()
	o.api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return fmt.Errorf("decision on approval %d: %d %s", id, rec.Code, rec.Body.String())
	}
	return nil
}

// Create enqueues the request through the real store, then dispatches the
// scripted answer.
func (o *scriptedOperator) Create(ctx context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	o.mu.Lock()
	answer := ApprovalIgnore
	if len(o.answers) > 0 {
		answer, o.answers = o.answers[0], o.answers[1:]
	}
	o.mu.Unlock()

	if answer == ApprovalIgnore || answer == ApprovalNone {
		// Nobody will answer, so let the gate's expiry path run now rather than
		// after the full deadline. The gate still reads expires_at back from the
		// store and expires the request itself.
		if soon := time.Now().Add(o.unansweredExpiry); o.unansweredExpiry > 0 && soon.Before(in.ExpiresAt) {
			in.ExpiresAt = soon
		}
	}

	req, err := o.store.Create(ctx, in)
	if err != nil {
		// Not raised, so the answer was not used: put it back for the next request.
		o.mu.Lock()
		o.answers = append([]ApprovalAnswer{answer}, o.answers...)
		o.mu.Unlock()
		return req, err
	}

	o.mu.Lock()
	o.raised = append(o.raised, req)
	o.mu.Unlock()

	switch answer {
	case ApprovalApprove, ApprovalDeny:
		// Answer from another goroutine, because the executor is about to block
		// in AwaitDecision on this one. Deciding inline would make the test
		// pass for the wrong reason: the request would already be resolved
		// before the wait began, and the polling loop — the part that can
		// deadlock in production — would never run.
		go func() {
			approved := answer == ApprovalApprove
			// Detached from ctx on purpose: ctx belongs to the tool call that is
			// waiting on this decision, and cancelling the call must not also
			// cancel the operator answering it.
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if err := o.decide(dctx, req.ID, approved); err != nil {
				// Nothing to fail here — the executor will time out and the
				// runner reports a mismatch against the scenario's expectation,
				// which is a better error than a panic from a goroutine.
				return
			}
		}()
	case ApprovalIgnore, ApprovalNone:
		// Deliberately unanswered. The request expires and the action is
		// refused, which is the path that matters most: nobody is watching at
		// 3am, and an unanswered gate must not resolve as a permission that
		// arrives once the operator has gone home.
	}
	return req, nil
}

// AwaitDecision delegates to the real store, polling included.
func (o *scriptedOperator) AwaitDecision(ctx context.Context, id int64, poll time.Duration) (pgdb.ApprovalRequest, error) {
	return o.store.AwaitDecision(ctx, id, poll)
}

// requests returns the approval requests the executor raised, in order.
func (o *scriptedOperator) requests() []pgdb.ApprovalRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]pgdb.ApprovalRequest, len(o.raised))
	copy(out, o.raised)
	return out
}

// unusedAnswers reports scripted decisions that were never consumed, i.e. steps
// the scenario expected to be gated that never were.
//
// This is the assertion that catches a policy REGRESSION rather than a policy
// error: if a change stops gating metasploit, every existing scenario still
// passes its output assertions, and only the unused answer reveals that the
// approval prompt silently disappeared.
func (o *scriptedOperator) unusedAnswers() []ApprovalAnswer {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]ApprovalAnswer, len(o.answers))
	copy(out, o.answers)
	return out
}
