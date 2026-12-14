package execgate

import (
	"context"
	"sync"
)

// Rules for refusals at the approval wait and at the transport.
const (
	RuleApprovalDenied      = "approval_denied"
	RuleApprovalExpired     = "approval_expired"
	RuleApprovalUnavailable = "approval_unavailable"
	RuleLocalTransport      = "local_transport"
)

// Refusal records, for a caller that asks, why the gate refused a call made
// on its context, and how the tool failed if it ran and failed. A call meets
// several checks; the first refusal is the one that stopped it.
type Refusal struct {
	mu       sync.Mutex
	rule     string
	failed   bool
	exitCode *int
	timedOut bool
}

type refusalKey struct{}

// WithRefusal returns a context on which the gate records why it refused the
// call, and the record it fills.
func WithRefusal(ctx context.Context) (context.Context, *Refusal) {
	r := &Refusal{}
	return context.WithValue(ctx, refusalKey{}, r), r
}

func refusalFrom(ctx context.Context) *Refusal {
	r, _ := ctx.Value(refusalKey{}).(*Refusal)
	return r
}

// NoteRefusal records on ctx the rule that refused a call, if none has; a
// refusal point outside the gate records its own rule with it.
func NoteRefusal(ctx context.Context, rule string) {
	if r := refusalFrom(ctx); r != nil {
		r.mu.Lock()
		if r.rule == "" {
			r.rule = rule
		}
		r.mu.Unlock()
	}
}

// noteExecFailure records that the tool ran and failed: its exit code, nil
// when it did not exit, and whether its time ran out.
func noteExecFailure(ctx context.Context, exitCode *int, timedOut bool) {
	if r := refusalFrom(ctx); r != nil {
		r.mu.Lock()
		r.failed, r.exitCode, r.timedOut = true, exitCode, timedOut
		r.mu.Unlock()
	}
}

// Rule is the rule that refused the call; empty when none did.
func (r *Refusal) Rule() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rule
}

// ExecFailure reports how the tool failed when it ran: failed is false when
// it did not fail, exitCode is nil when it did not exit.
func (r *Refusal) ExecFailure() (failed bool, exitCode *int, timedOut bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed, r.exitCode, r.timedOut
}

// rejected records a refusal on the call's context and tells the rejection
// observer: every refusal the gate makes goes through here.
func (e *Executor) rejected(ctx context.Context, toolName, rule string, args []string, reason string) {
	NoteRefusal(ctx, rule)
	if e.rejectionObserver != nil {
		e.rejectionObserver(ctx, toolName, rule, args, reason)
	}
}
