package sandbox

import (
	"fmt"
	"net"
	"time"
)

// Rules naming a refusal by the client authorization an engagement runs under.
const (
	RuleOutOfAuthorization   = "out_of_authorization"
	RuleAuthorizationExpired = "authorization_expired"
)

// AuthorizationRef is the client authorization a bound engagement runs under:
// its machine-checked scope, when recorded, and when it stops covering work.
type AuthorizationRef struct {
	ID         int64
	Scope      *TargetScope
	ValidUntil *time.Time
}

// UnderAuthorization bounds s by the authorization: whatever s allows, a call
// after the authorization lapses is refused as authorization_expired, and one
// outside its scope as out_of_authorization. A zero ref leaves s unbounded.
func (s Scope) UnderAuthorization(a AuthorizationRef) Scope {
	s.authz = nil
	if a.ID != 0 && (a.Scope != nil || a.ValidUntil != nil) {
		s.authz = &a
	}
	return s
}

// Authorization reports the authorization s is bounded by; zero when none.
func (s Scope) Authorization() AuthorizationRef {
	if s.authz == nil {
		return AuthorizationRef{}
	}
	return *s.authz
}

func (a *AuthorizationRef) expired(at time.Time) bool {
	return a.ValidUntil != nil && at.After(*a.ValidUntil)
}

// evaluate checks a call against the authorization. Its scope is checked
// before the engagement's, so a target it does not cover is refused as such
// even when the engagement's scope has been widened to reach it.
func (a *AuthorizationRef) evaluate(req Request) Decision {
	if a == nil {
		return Decision{Allowed: true}
	}
	at := req.At
	if at.IsZero() {
		at = time.Now()
	}
	if a.expired(at) {
		return Decision{Rule: RuleAuthorizationExpired, Reason: fmt.Sprintf(
			"client authorization %d expired at %s; nothing runs under it", a.ID, a.ValidUntil.UTC().Format(time.RFC3339))}
	}
	if a.Scope == nil {
		return Decision{Allowed: true}
	}
	if d := a.Scope.Scope().evaluateSelf(req); !d.Allowed {
		return Decision{Rule: RuleOutOfAuthorization, Reason: fmt.Sprintf("outside client authorization %d: %s", a.ID, d.Reason)}
	}
	return Decision{Allowed: true}
}

// egressAllows reports whether the gateway may forward to a destination
// derived from the engagement: one the authorization's scope covers and its
// carve-outs do not wholly remove. The gateway filters carve-outs inside a
// range with its exclusion set.
func (a *AuthorizationRef) egressAllows(cidr *net.IPNet, host string) bool {
	if a == nil || a.Scope == nil {
		return true
	}
	e := hostEntry(host)
	if cidr != nil {
		e = entry{raw: cidr.String(), kind: kindNet, net: cidr}
	}
	allow, err := compileTargets(a.Scope.CIDRs, a.Scope.Hostnames, a.Scope.URLGlobs)
	if err != nil || !allow.covers(e) {
		return false
	}
	if d := a.Scope.Deny; d != nil {
		deny, err := compileTargets(d.CIDRs, d.Hostnames, d.URLGlobs)
		if err != nil || deny.covers(e) {
			return false
		}
	}
	return true
}
