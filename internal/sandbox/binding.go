package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

// ScopeBinder is the session-scoped engagement binding a context carries.
type ScopeBinder interface {
	Bind(engagementID int64, targetID, target string, s Scope)

	Unbind()

	ScopeIfBound() (Scope, bool)

	Snapshot() (engagementID int64, targetID, target string)

	// SetPlanned marks the bound engagement planned: created, its Rules of
	// Engagement not yet signed. Bind leaves it as is; Unbind clears it.
	SetPlanned(planned bool)

	// Planned reports whether an engagement is bound and planned.
	Planned() bool

	// SetRoE records the signed Rules of Engagement in force for the bound
	// engagement. Bind leaves it as is; Unbind clears it.
	SetRoE(RoERef)

	// RoE reports the Rules of Engagement in force; zero when none is.
	RoE() RoERef

	// SetHold records whether the operator has put the bound engagement on
	// hold, and why. Bind leaves it as is; Unbind clears it.
	SetHold(held bool, reason string)

	// Hold reports whether an engagement is bound and on hold, and why.
	Hold() (bool, string)
}

// EngagementState is what a session holds about its bound engagement beyond
// its identity: the scope it runs under, whether it is planned (its Rules of
// Engagement unsigned) or held by the operator, the RoE in force, and the
// client authorization that bounds the scope.
type EngagementState struct {
	Scope         Scope
	Planned       bool
	Held          bool
	HoldReason    string
	RoE           RoERef
	Authorization AuthorizationRef
}

// RoERef names the signed Rules of Engagement in force and the operator
// signature that put them in force. SignoffID is zero for an attested
// (unsigned) sign-off; both are zero when no RoE is in force. HTTPCapture is
// its evidence clause's choice to record the engagement's HTTP traffic.
type RoERef struct {
	RoEID       int64
	SignoffID   int64
	HTTPCapture bool
}

// RoERefOf builds a RoERef from an engagement's nullable ids.
func RoERefOf(roeID, signoffID *int64) RoERef {
	var r RoERef
	if roeID != nil {
		r.RoEID = *roeID
	}
	if signoffID != nil {
		r.SignoffID = *signoffID
	}
	return r
}

// RoEFromContext reports the Rules of Engagement in force for the engagement
// bound on ctx; zero when none is bound.
func RoEFromContext(ctx context.Context) RoERef {
	b := BinderFromContext(ctx)
	if b == nil {
		return RoERef{}
	}
	if id, _, _ := b.Snapshot(); id == 0 {
		return RoERef{}
	}
	return b.RoE()
}

// Binding is one session’s bound engagement state.
type Binding struct {
	mu           sync.RWMutex
	engagementID int64
	targetID     string
	target       string
	scope        Scope
	planned      bool
	held         bool
	holdReason   string
	roe          RoERef

	registry *BindingRegistry
	key      string
}

// NewBinding returns an empty binding.
func NewBinding() *Binding { return &Binding{} }

// Bind sets the engagement and scope the binding carries.
func (b *Binding) Bind(engagementID int64, targetID, target string, s Scope) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.engagementID = engagementID
	b.targetID = targetID
	b.target = target
	b.scope = s
}

// Unbind clears the engagement binding and releases the registry slot.
func (b *Binding) Unbind() {
	b.mu.Lock()
	b.engagementID = 0
	b.targetID = ""
	b.target = ""
	b.scope = Scope{}
	b.planned = false
	b.held, b.holdReason = false, ""
	b.roe = RoERef{}
	reg, key := b.registry, b.key
	b.mu.Unlock()

	if reg != nil && key != "" {
		reg.release(key)
	}
}

// ScopeIfBound returns the bound scope, or false when unbound.
func (b *Binding) ScopeIfBound() (Scope, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.engagementID == 0 {
		return Scope{}, false
	}
	return b.scope, true
}

// SetPlanned records whether the engagement is planned.
func (b *Binding) SetPlanned(planned bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.planned = planned
}

// Planned reports whether a bound engagement is planned.
func (b *Binding) Planned() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.engagementID != 0 && b.planned
}

// SetHold records whether the bound engagement is held and why.
func (b *Binding) SetHold(held bool, reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held, b.holdReason = held, reason
	if !held {
		b.holdReason = ""
	}
}

// Hold reports whether the bound engagement is held and why.
func (b *Binding) Hold() (bool, string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.engagementID != 0 && b.held, b.holdReason
}

// SetRoE records the signed RoE in force.
func (b *Binding) SetRoE(r RoERef) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roe = r
}

// RoE returns the signed RoE in force.
func (b *Binding) RoE() RoERef {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.roe
}

// BindTo binds engagementID to b with its state. Restrictions (planned,
// held) are set before the new scope and lifted after it, so no call in
// between sees a planned engagement as signed or a held one as running.
func BindTo(b ScopeBinder, engagementID int64, targetID, target string, st EngagementState) {
	b.SetRoE(st.RoE)
	if st.Planned {
		b.SetPlanned(true)
	}
	if st.Held {
		b.SetHold(true, st.HoldReason)
	}
	b.Bind(engagementID, targetID, target, st.Scope.UnderAuthorization(st.Authorization))
	if !st.Planned {
		b.SetPlanned(false)
	}
	if !st.Held {
		b.SetHold(false, "")
	}
}

// HeldFromContext reports whether the engagement bound on ctx is on hold, and why.
func HeldFromContext(ctx context.Context) (bool, string) {
	b := BinderFromContext(ctx)
	if b == nil {
		return false, ""
	}
	return b.Hold()
}

// PlannedFromContext reports whether the engagement bound on ctx is planned.
func PlannedFromContext(ctx context.Context) bool {
	b := BinderFromContext(ctx)
	return b != nil && b.Planned()
}

// Snapshot returns the bound engagement identity.
func (b *Binding) Snapshot() (engagementID int64, targetID, target string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.engagementID, b.targetID, b.target
}

// BindingRegistry keeps one binding per conversation.
type BindingRegistry struct {
	mu sync.Mutex
	m  map[string]*Binding
}

// For returns the binding for conversationID, creating one if needed.
func (r *BindingRegistry) For(conversationID string) *Binding {
	if conversationID == "" {
		return NewBinding()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.m[conversationID]; ok {
		return b
	}
	b := &Binding{registry: r, key: conversationID}
	r.m[conversationID] = b
	return b
}

func (r *BindingRegistry) release(conversationID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, conversationID)
}

// Peek returns a conversation’s bound engagement without creating a binding.
func (r *BindingRegistry) Peek(conversationID string) (engagementID int64, targetID, target string) {
	if conversationID == "" {
		return 0, "", ""
	}
	r.mu.Lock()
	b, ok := r.m[conversationID]
	r.mu.Unlock()
	if !ok {
		return 0, "", ""
	}
	return b.Snapshot()
}

// Len reports how many conversations are bound.
func (r *BindingRegistry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.m)
}

type binderCtxKey struct{}

// WithBinder attaches b as the context’s scope binder.
func WithBinder(ctx context.Context, b ScopeBinder) context.Context {
	return context.WithValue(ctx, binderCtxKey{}, b)
}

// BinderFromContext returns the scope binder on ctx, or nil.
func BinderFromContext(ctx context.Context) ScopeBinder {
	b, _ := ctx.Value(binderCtxKey{}).(ScopeBinder)
	return b
}

// ScopeFromContext returns the bound scope and engagement id.
func ScopeFromContext(ctx context.Context) (Scope, int64) {
	var eng Scope
	var engID int64
	if b := BinderFromContext(ctx); b != nil {
		if sc, bound := b.ScopeIfBound(); bound {
			eng = sc
			engID, _, _ = b.Snapshot()
		}
	}
	if cfg, ok := ConfigFromContext(ctx); ok && cfg.Scope != nil {
		eng = eng.intersect(*cfg.Scope)
	}
	return eng, engID
}

// AttributionFromContext returns the bound engagement identity.
func AttributionFromContext(ctx context.Context) (engagementID int64, targetID, target string) {
	b := BinderFromContext(ctx)
	if b == nil {
		return 0, "", ""
	}
	return b.Snapshot()
}

// BindEngagement binds an engagement onto ctx: the same binding
// start_engagement gives a connection, for callers that run tools outside one
// (sweeps, scheduled jobs, the tool gateway). rawScope, the engagement's stored
// scope JSON, becomes st.Scope: null or empty binds an empty scope, and
// malformed JSON is an error so callers can fail closed instead of running
// unscoped.
func BindEngagement(ctx context.Context, engagementID int64, targetID, target string, rawScope []byte, st EngagementState) (context.Context, error) {
	st.Scope = Scope{}
	if len(rawScope) > 0 && string(rawScope) != "null" {
		if err := json.Unmarshal(rawScope, &st.Scope); err != nil {
			return ctx, fmt.Errorf("engagement %d scope: %w", engagementID, err)
		}
	}
	b := NewBinding()
	BindTo(b, engagementID, targetID, target, st)
	return WithBinder(ctx, b), nil
}
