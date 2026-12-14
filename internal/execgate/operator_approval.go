package execgate

import (
	"context"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

const defaultApprovalPoll = 250 * time.Millisecond

// Rules naming why an action outside the tool gate was held for approval.
const (
	RuleTargetSwitch     = "target_switch"
	RuleScheduledJob     = "scheduled_job"
	RuleAlertDestination = "alert_destination"
	RuleBeaconDeploy     = "beacon_deploy"
	RulePayloadBuild     = "payload_build"
)

// OperatorApproval holds an agent action in the approvals queue until an
// operator decides it. It is the one path every held action takes. Anything
// but an explicit approval (no queue, no engagement to attribute it to, a
// denial, expiry or an error) is a refusal. A zero Timeout uses the gate's
// own (the deployment's APPROVAL_TIMEOUT), a zero Poll the default.
type OperatorApproval struct {
	Gate    ApprovalGate
	Timeout time.Duration
	Poll    time.Duration
}

// NewOperatorApproval adapts the Postgres approvals store, keeping a nil store a
// nil gate so the "no queue" refusal is explicit.
func NewOperatorApproval(approvals *pgdb.Approvals) OperatorApproval {
	if approvals == nil {
		return OperatorApproval{}
	}
	return OperatorApproval{Gate: approvals}
}

// ApprovalAsk is an action held for an operator's decision.
type ApprovalAsk struct {
	EngagementID int64
	Tool         string
	// Rule names what held it: a gate rule, or one of the Rule* constants.
	Rule   string
	Args   map[string]any
	Reason string
	// Deviation is the category of an off-script action; empty otherwise.
	Deviation string
}

// OutcomeKind says how a held action ended.
type OutcomeKind int

// Outcomes of a held action. Only OutcomeApproved lets it run.
const (
	OutcomeApproved OutcomeKind = iota
	OutcomeDenied
	OutcomeExpired
	OutcomeNoQueue
	OutcomeNoEngagement
	OutcomeNotRecorded
	OutcomeUnresolved
)

// ApprovalOutcome is how a held action ended.
type ApprovalOutcome struct {
	Kind OutcomeKind
	// Request is the request as last read; zero when none was recorded.
	Request pgdb.ApprovalRequest
	Timeout time.Duration
	Err     error
}

// Approved reports whether the action may run.
func (o ApprovalOutcome) Approved() bool { return o.Kind == OutcomeApproved }

// Refusal is a short reason the action did not run, for a caller to wrap;
// empty when approved.
func (o ApprovalOutcome) Refusal() string {
	id := o.Request.ID
	switch o.Kind {
	case OutcomeApproved:
		return ""
	case OutcomeNoQueue:
		return "no approval queue is configured"
	case OutcomeNoEngagement:
		return "no engagement is bound to attribute the request to"
	case OutcomeNotRecorded:
		return fmt.Sprintf("the approval request could not be recorded (%v)", o.Err)
	case OutcomeUnresolved:
		return fmt.Sprintf("approval request #%d could not be resolved (%v)", id, o.Err)
	case OutcomeDenied:
		msg := fmt.Sprintf("the operator denied approval request #%d", id)
		if o.Request.DecisionNote != "" {
			msg += " (" + o.Request.DecisionNote + ")"
		}
		return msg
	}
	return fmt.Sprintf("approval request #%d expired unanswered; an unanswered gate is a refusal", id)
}

type approvalTimeoutKey struct{}

// WithApprovalTimeout makes the approvals held for calls under ctx wait d for
// the operator, in place of the gate's usual wait: a retest's exploit steps
// run unattended and may wait for someone to come back.
func WithApprovalTimeout(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, approvalTimeoutKey{}, d)
}

// timeoutFor is ctx's approval timeout, else timeout.
func (a OperatorApproval) timeoutFor(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(approvalTimeoutKey{}).(time.Duration); ok && d > 0 {
		return d
	}
	return a.timeout()
}

// timeout is a.Timeout, else the gate's own, else the default.
func (a OperatorApproval) timeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	if g, ok := a.Gate.(interface{ Timeout() time.Duration }); ok {
		if d := g.Timeout(); d > 0 {
			return d
		}
	}
	return pgdb.DefaultApprovalTimeout
}

type approvalHeldKey struct{}

// WithApprovalHeld calls held with each approval request recorded for a call
// under ctx, as soon as it is recorded and before the operator decides it: a
// caller that cannot wait for the decision answers with the request instead.
func WithApprovalHeld(ctx context.Context, held func(pgdb.ApprovalRequest)) context.Context {
	return context.WithValue(ctx, approvalHeldKey{}, held)
}

type requesterKey struct{}

// WithRequester marks the calls under ctx as an operator's own, not an
// agent's: operatorID when the operator signed for them, zero when they gave
// a name. A request held for one records them, so under a policy that
// separates duties they cannot decide it.
func WithRequester(ctx context.Context, operatorID int64) context.Context {
	return context.WithValue(ctx, requesterKey{}, operatorID)
}

// Hold records the action as an approval request (with the client session
// and the Rules of Engagement in force) and waits for the operator.
func (a OperatorApproval) Hold(ctx context.Context, ask ApprovalAsk) ApprovalOutcome {
	out := ApprovalOutcome{Timeout: a.timeoutFor(ctx)}
	switch {
	case a.Gate == nil:
		out.Kind = OutcomeNoQueue
		return out
	case ask.EngagementID <= 0:
		out.Kind = OutcomeNoEngagement
		return out
	}
	poll := a.Poll
	if poll <= 0 {
		poll = defaultApprovalPoll
	}
	in := pgdb.CreateApprovalInput{
		EngagementID: ask.EngagementID, ToolName: ask.Tool, Args: ask.Args, Reason: ask.Reason,
		Rule: ask.Rule, ExpiresAt: time.Now().Add(out.Timeout), Deviation: ask.Deviation,
	}
	if c := mcp.ConnectionFromContext(ctx); c != nil {
		in.ConnID, in.APIKeyID = c.ID, c.APIKeyID()
	}
	roe := sandbox.RoEFromContext(ctx)
	in.RoEID, in.SignoffID = roe.RoEID, roe.SignoffID
	if id, ok := ctx.Value(requesterKey{}).(int64); ok {
		in.ForOperator, in.RequestedByOperatorID = true, id
	}

	req, err := a.Gate.Create(ctx, in)
	if err != nil {
		out.Kind, out.Err = OutcomeNotRecorded, err
		return out
	}
	out.Request = req
	if held, ok := ctx.Value(approvalHeldKey{}).(func(pgdb.ApprovalRequest)); ok {
		held(req)
	}
	waitCtx, cancel := context.WithTimeout(ctx, out.Timeout+10*time.Second)
	defer cancel()
	decided, err := a.Gate.AwaitDecision(waitCtx, req.ID, poll)
	if err != nil {
		out.Kind, out.Err = OutcomeUnresolved, err
		return out
	}
	out.Request = decided
	switch decided.Status {
	case pgdb.ApprovalApproved:
		out.Kind = OutcomeApproved
	case pgdb.ApprovalDenied:
		out.Kind = OutcomeDenied
	default:
		out.Kind = OutcomeExpired
	}
	return out
}

// Request holds the action against engID and reports whether it may run and,
// if not, a short reason for the caller to relay.
func (a OperatorApproval) Request(ctx context.Context, engID int64, tool, rule string, args map[string]any, reason string) (bool, string) {
	o := a.Hold(ctx, ApprovalAsk{EngagementID: engID, Tool: tool, Rule: rule, Args: args, Reason: reason})
	return o.Approved(), o.Refusal()
}
