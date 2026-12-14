package sandbox

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestScopeUnderAuthorization(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	authScope := &TargetScope{Hostnames: []string{".example.com"}, Deny: &Targets{Hostnames: []string{"admin.example.com"}}}
	// The engagement's own scope has been widened past the authorization.
	widened := Scope{Hostnames: []string{".example.com", ".other.test"}}

	if s := widened.UnderAuthorization(AuthorizationRef{}); s.Authorization().ID != 0 {
		t.Error("a zero authorization bound the scope")
	}
	if s := (Scope{}).UnderAuthorization(AuthorizationRef{ID: 3}); s.HasPolicy() {
		t.Error("an authorization with neither scope nor expiry bound the scope")
	}

	for name, tc := range map[string]struct {
		ref  AuthorizationRef
		argv []string
		rule string // "" = allowed
	}{
		"inside both":                   {AuthorizationRef{ID: 1, Scope: authScope}, []string{"app.example.com"}, ""},
		"widened past it":               {AuthorizationRef{ID: 1, Scope: authScope}, []string{"db.other.test"}, RuleOutOfAuthorization},
		"its carve-out":                 {AuthorizationRef{ID: 1, Scope: authScope}, []string{"https://admin.example.com/"}, RuleOutOfAuthorization},
		"outside both":                  {AuthorizationRef{ID: 1, Scope: authScope}, []string{"nope.invalid.test"}, RuleOutOfAuthorization},
		"no target named":               {AuthorizationRef{ID: 1, Scope: authScope}, []string{"--version"}, ""},
		"expired":                       {AuthorizationRef{ID: 1, Scope: authScope, ValidUntil: &past}, []string{"app.example.com"}, RuleAuthorizationExpired},
		"expired, no target named":      {AuthorizationRef{ID: 1, ValidUntil: &past}, []string{"--version"}, RuleAuthorizationExpired},
		"in force, not machine-checked": {AuthorizationRef{ID: 1, ValidUntil: &future}, []string{"db.other.test"}, ""},
	} {
		s := widened.UnderAuthorization(tc.ref)
		if !s.HasPolicy() || s.Authorization().ID != 1 {
			t.Fatalf("%s: the authorization is not carried", name)
		}
		d := s.Evaluate(Request{Tool: "nmap", Argv: tc.argv})
		switch {
		case tc.rule == "" && !d.Allowed:
			t.Errorf("%s: refused %s: %s", name, d.Rule, d.Reason)
		case tc.rule != "" && (d.Allowed || d.Rule != tc.rule || !strings.Contains(d.Reason, "client authorization 1")):
			t.Errorf("%s: decision %+v, want %s naming the authorization", name, d, tc.rule)
		}
	}

	// The session binding carries it, and the sandbox's own scope does not drop it.
	b := NewBinding()
	BindTo(b, 9, "", "app.example.com", EngagementState{Scope: widened, Authorization: AuthorizationRef{ID: 1, Scope: authScope}})
	bound, _ := b.ScopeIfBound()
	if d := bound.intersect(Scope{Hostnames: []string{".test", ".com"}}).Evaluate(Request{Argv: []string{"db.other.test"}}); d.Rule != RuleOutOfAuthorization {
		t.Errorf("bound and intersected: %+v", d)
	}
	BindTo(b, 9, "", "app.example.com", EngagementState{Scope: widened})
	if bound, _ := b.ScopeIfBound(); bound.Authorization().ID != 0 {
		t.Error("rebinding without the authorization kept it")
	}
}

func TestEgressUnderAuthorization(t *testing.T) {
	scope := Scope{CIDRs: []string{"192.0.2.0/25", "198.51.100.0/24"}, Hostnames: []string{"app.example.com", "admin.example.com", "other.test"}}
	ref := AuthorizationRef{ID: 1, Scope: &TargetScope{CIDRs: []string{"192.0.2.0/24"}, Hostnames: []string{".example.com"},
		Deny: &Targets{Hostnames: []string{"admin.example.com"}}}}
	p := EgressPolicyFor(scope.UnderAuthorization(ref), "https://target.other.test/", []string{"feeds.example.org"})
	if !slices.Equal(p.CIDRs, []string{"192.0.2.0/25"}) || !slices.Equal(p.Hosts, []string{"app.example.com", "feeds.example.org"}) {
		t.Errorf("egress under the authorization = %+v", p)
	}
	past := time.Now().Add(-time.Minute)
	ref.ValidUntil = &past
	p = EgressPolicyFor(scope.UnderAuthorization(ref), "app.example.com", []string{"feeds.example.org"})
	if len(p.CIDRs) != 0 || !slices.Equal(p.Hosts, []string{"feeds.example.org"}) {
		t.Errorf("egress after the authorization expired = %+v", p)
	}
	if p := EgressPolicyFor(scope, "", nil); len(p.CIDRs) != 2 || len(p.Hosts) != 3 {
		t.Errorf("egress without an authorization = %+v", p)
	}
	if (&AuthorizationRef{ID: 1, Scope: &TargetScope{CIDRs: []string{"bad"}}}).egressAllows(nil, "app.example.com") {
		t.Error("a malformed authorization scope let egress through")
	}
	if (&AuthorizationRef{ID: 1, Scope: &TargetScope{Hostnames: []string{".example.com"}, Deny: &Targets{CIDRs: []string{"bad"}}}}).egressAllows(nil, "app.example.com") {
		t.Error("a malformed authorization deny let egress through")
	}
}
