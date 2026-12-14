package execgate

import (
	"context"
	"errors"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

type ApprovalGate interface {
	Create(ctx context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error)
	AwaitDecision(ctx context.Context, id int64, poll time.Duration) (pgdb.ApprovalRequest, error)
}

// SetApprovals sets how actions the gate holds reach an operator.
func (e *Executor) SetApprovals(a OperatorApproval) { e.approval = a }

// Rules naming a deviation the signed Rules of Engagement do not allow.
const (
	RuleDeviationDenied          = "deviation_denied"
	RuleDeviationBudgetExhausted = "deviation_budget_exhausted"
	RuleDeviationUnavailable     = "deviation_unavailable"
)

// Deviations reads a signed RoE version's deviation policy and how many
// deviations were approved under it.
type Deviations interface {
	Policy(ctx context.Context, roeID int64) (roe.DeviationPolicy, error)
	Approved(ctx context.Context, roeID int64) (int, error)
}

type deviationKey struct{}

// WithDeviation marks the calls made under ctx as a deviation of category:
// an action its caller already let through the deviation policy, such as an
// exploit off the signed plan. The approval it is held for records it so.
func WithDeviation(ctx context.Context, category string) context.Context {
	return context.WithValue(ctx, deviationKey{}, category)
}

// DeviationFromContext is the deviation category WithDeviation set; "" for none.
func DeviationFromContext(ctx context.Context) string {
	s, _ := ctx.Value(deviationKey{}).(string)
	return s
}

// SetDeviations sets where the gate reads deviation policies; without it
// every deviation is held for the operator, uncapped.
func (e *Executor) SetDeviations(d Deviations) { e.deviations = d }

// applyDeviationPolicy turns a held off-script call into a refusal when the
// signed RoE denies its category or its budget is spent. With no signed RoE
// there is no script to stray from, so nothing is a deviation.
func (e *Executor) applyDeviationPolicy(ctx context.Context, d sandbox.Decision) sandbox.Decision {
	if d.Deviation == "" {
		return d
	}
	roeID := sandbox.RoEFromContext(ctx).RoEID
	if roeID == 0 {
		d.Deviation = ""
		return d
	}
	if e.deviations == nil {
		return d
	}
	return DeviationDecision(ctx, e.deviations, roeID, d)
}

// DeviationDecision applies RoE version roeID's deviation policy to a call
// held as a deviation: deny refuses it, a spent budget refuses it, and
// otherwise it stays held. A policy it cannot read refuses it.
func DeviationDecision(ctx context.Context, src Deviations, roeID int64, d sandbox.Decision) sandbox.Decision {
	p, err := src.Policy(ctx, roeID)
	if err != nil {
		return sandbox.Decision{Rule: RuleDeviationUnavailable,
			Reason: "the signed deviation policy could not be read (" + err.Error() + ")"}
	}
	if p.Mode(d.Deviation) == roe.DeviationDeny {
		return sandbox.Decision{Rule: RuleDeviationDenied, Deviation: d.Deviation,
			Reason: fmt.Sprintf("the signed Rules of Engagement refuse %s deviations: %s", d.Deviation, d.Reason)}
	}
	if p.MaxApproved > 0 {
		n, err := src.Approved(ctx, roeID)
		if err != nil {
			return sandbox.Decision{Rule: RuleDeviationUnavailable,
				Reason: "approved deviations could not be counted (" + err.Error() + ")"}
		}
		if n >= p.MaxApproved {
			return sandbox.Decision{Rule: RuleDeviationBudgetExhausted, Deviation: d.Deviation,
				Reason: fmt.Sprintf("%d of %d deviations allowed under these Rules of Engagement are approved", n, p.MaxApproved)}
		}
	}
	return d
}

// awaitApproval holds a gated call for an operator and returns whether it may
// run and, if not, the refusal the agent is shown.
func (e *Executor) awaitApproval(ctx context.Context, toolName string, argv []string, d sandbox.Decision) (bool, string) {
	_, engagementID := sandbox.ScopeFromContext(ctx)
	if d.Deviation == "" {
		d.Deviation = DeviationFromContext(ctx)
	}
	o := e.approval.Hold(ctx, ApprovalAsk{
		EngagementID: engagementID, Tool: toolName, Rule: d.Rule, Reason: d.Reason, Deviation: d.Deviation,
		Args: map[string]any{"argv": e.maskArgv(toolName, argv)},
	})
	id := o.Request.ID
	switch o.Kind {
	case OutcomeApproved:
		e.logger.Info("Operator approved gated action",
			zap.Int64("approval_id", id), zap.String("tool", toolName), zap.String("decided_by", o.Request.DecidedBy))
		return true, ""
	case OutcomeNoQueue:
		NoteRefusal(ctx, RuleApprovalUnavailable)
		e.logger.Error("Action requires approval but no approval queue is configured; refusing",
			zap.String("tool", toolName), zap.String("reason", d.Reason))
		return false, fmt.Sprintf(
			"This action requires operator approval (%s), but no approval queue is configured on this deployment. "+
				"Refusing rather than proceeding unreviewed.", d.Reason)
	case OutcomeNoEngagement:
		NoteRefusal(ctx, RuleNoEngagement)
		e.logger.Error("Action requires approval but no engagement is bound; refusing", zap.String("tool", toolName))
		return false, "This action requires operator approval, but no engagement is bound to attribute the request to. " +
			"Call start_engagement first."
	case OutcomeNotRecorded:
		NoteRefusal(ctx, RuleApprovalUnavailable)
		e.logger.Error("Failed to enqueue approval request; refusing", zap.String("tool", toolName), zap.Error(o.Err))
		return false, fmt.Sprintf("This action requires operator approval, but the request could not be recorded (%v). Refusing.", o.Err)
	case OutcomeUnresolved:
		NoteRefusal(ctx, RuleApprovalUnavailable)
		if errors.Is(o.Err, context.Canceled) || errors.Is(o.Err, context.DeadlineExceeded) {
			return false, fmt.Sprintf(
				"Approval request #%d was still pending when this run ended. The action did not execute.", id)
		}
		e.logger.Error("Approval wait failed; refusing", zap.Int64("approval_id", id), zap.Error(o.Err))
		return false, fmt.Sprintf("Approval request #%d could not be resolved (%v). The action did not execute.", id, o.Err)
	case OutcomeDenied:
		NoteRefusal(ctx, RuleApprovalDenied)
		msg := fmt.Sprintf("An operator DENIED this action (approval request #%d).", id)
		if o.Request.DecisionNote != "" {
			msg += " Reason given: " + o.Request.DecisionNote
		}
		return false, msg + " Do not retry it or attempt the same effect by another route."
	}
	NoteRefusal(ctx, RuleApprovalExpired)
	return false, fmt.Sprintf(
		"Approval request #%d expired after %s with no operator decision, so the action did NOT execute. "+
			"Treat an unanswered gate as a refusal.", id, o.Timeout)
}
