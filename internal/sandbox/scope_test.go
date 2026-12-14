package sandbox

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestScope_EmptyAllowsAll(t *testing.T) {
	var s Scope
	if err := s.Allow([]string{"192.0.2.10", "example.com", "https://anywhere/api"}); err != nil {
		t.Fatalf("empty scope should allow everything, got %v", err)
	}
}

func TestScope_AllowsListedHostname(t *testing.T) {
	s := Scope{Hostnames: []string{"example.com"}}
	if err := s.Allow([]string{"-p", "443", "example.com"}); err != nil {
		t.Fatalf("expected pass, got %v", err)
	}
	if err := s.Allow([]string{"--target=example.com"}); err != nil {
		t.Fatalf("expected pass for unwrapped flag, got %v", err)
	}
}

func TestScope_RejectsUnlistedHostname(t *testing.T) {
	s := Scope{Hostnames: []string{"example.com"}}
	err := s.Allow([]string{"out-of-scope.target.tld"})
	if err == nil {
		t.Fatal("expected rejection of out-of-scope hostname, got nil")
	}
	if !strings.Contains(err.Error(), "out-of-scope") {
		t.Fatalf("error should mention out-of-scope, got %v", err)
	}
}

func TestScope_AllowsCIDR(t *testing.T) {
	s := Scope{CIDRs: []string{"198.51.100.0/24"}}
	for _, ip := range []string{"198.51.100.50", "198.51.100.1", "198.51.100.255"} {
		if err := s.Allow([]string{ip}); err != nil {
			t.Fatalf("CIDR should allow %s, got %v", ip, err)
		}
	}
	if err := s.Allow([]string{"10.0.0.1"}); err == nil {
		t.Fatal("expected rejection of 10.0.0.1 outside 198.51.100.0/24")
	}
}

func TestScope_AllowsHostPort(t *testing.T) {
	s := Scope{Hostnames: []string{"example.com"}}
	if err := s.Allow([]string{"example.com:8443"}); err != nil {
		t.Fatalf("host:port should still match hostname, got %v", err)
	}
}

func TestScope_URLGlobsMatch(t *testing.T) {
	s := Scope{URLGlobs: []string{"https://api.example.com/v2/*"}}
	if err := s.Allow([]string{"https://api.example.com/v2/users"}); err != nil {
		t.Fatalf("URL within glob should pass, got %v", err)
	}
	if err := s.Allow([]string{"https://api.example.com/v3/users"}); err == nil {
		t.Fatal("URL outside glob should be rejected")
	}
}

func TestScope_FlagsAndGenericTokensIgnored(t *testing.T) {
	s := Scope{Hostnames: []string{"example.com"}}
	// Pure flags and generic words should not trigger rejection.
	if err := s.Allow([]string{"--verbose", "-T4", "exploit", "-oA", "/tmp/output"}); err != nil {
		t.Fatalf("non-target tokens should be ignored, got %v", err)
	}
}

func TestScope_LeadingDotSubdomainMatch(t *testing.T) {
	s := Scope{Hostnames: []string{".example.com"}}
	if err := s.Allow([]string{"sub.example.com"}); err != nil {
		t.Fatalf("subdomain should match leading-dot scope, got %v", err)
	}
	if err := s.Allow([]string{"otherthing.com"}); err == nil {
		t.Fatal("non-matching host should be rejected")
	}
}

func TestBindingLifecycle(t *testing.T) {
	ctx := WithBinder(context.Background(), NewBinding())

	if sc, id := ScopeFromContext(ctx); id != 0 || !sc.IsEmpty() {
		t.Fatalf("unbound ScopeFromContext() = (%v, %d), want (empty, 0)", sc, id)
	}

	BinderFromContext(ctx).Bind(42, "11111111-1111-1111-1111-111111111111", "example.com",
		Scope{Hostnames: []string{"example.com"}})

	got, id := ScopeFromContext(ctx)
	if id != 42 {
		t.Fatalf("engagementID = %d, want 42", id)
	}
	if engID, targetID, target := AttributionFromContext(ctx); engID != 42 || targetID != "11111111-1111-1111-1111-111111111111" || target != "example.com" {
		t.Fatalf("AttributionFromContext() = (%d, %q, %q), want (42, target uuid, example.com)", engID, targetID, target)
	}
	if len(got.Hostnames) != 1 || got.Hostnames[0] != "example.com" {
		t.Fatalf("hostnames = %v, want [example.com]", got.Hostnames)
	}
	if err := allowExec(ctx, []string{"out-of-scope.com"}); err == nil {
		t.Fatal("bound scope should reject out-of-scope target")
	}
	if err := allowExec(ctx, []string{"example.com"}); err != nil {
		t.Fatalf("bound scope should allow in-scope target, got %v", err)
	}

	BinderFromContext(ctx).Unbind()
	if err := allowExec(ctx, []string{"out-of-scope.com"}); err != nil {
		t.Fatalf("after unbind, scope should be permissive, got %v", err)
	}
}

// TestBindingsAreIndependent is the regression test for audit B1: two concurrent
// engagements must not see, weaken, or clear each other's boundary. Under the
// process-global registry this failed on every assertion below.
func TestBindingsAreIndependent(t *testing.T) {
	a := WithBinder(context.Background(), NewBinding())
	b := WithBinder(context.Background(), NewBinding())

	BinderFromContext(a).Bind(1, "", "10.0.0.5", Scope{CIDRs: []string{"10.0.0.0/24"}})
	BinderFromContext(b).Bind(2, "", "192.168.1.5", Scope{CIDRs: []string{"192.168.1.0/24"}})

	// Neither engagement may act inside the other's scope.
	if err := allowExec(a, []string{"192.168.1.5"}); err == nil {
		t.Fatal("engagement A reached into B's scope")
	}
	if err := allowExec(b, []string{"10.0.0.5"}); err == nil {
		t.Fatal("engagement B reached into A's scope")
	}
	if err := allowExec(a, []string{"10.0.0.5"}); err != nil {
		t.Fatalf("engagement A rejected its OWN target: %v", err)
	}

	// Finishing one must leave the other's boundary intact.
	BinderFromContext(a).Unbind()
	if _, id := ScopeFromContext(a); id != 0 {
		t.Fatalf("A still bound after Unbind, engagement id = %d", id)
	}
	if _, id := ScopeFromContext(b); id != 2 {
		t.Fatalf("B's engagement id = %d after A finished, want 2 (boundary torn down by the other engagement)", id)
	}
	if err := allowExec(b, []string{"10.0.0.5"}); err == nil {
		t.Fatal("B's scope gate went permissive when A finished")
	}
}

// TestBindingRegistryPerConversation covers the registry: same conversation gets
// the same binding across runs (so an engagement survives to the next turn),
// different conversations never share one, and finishing evicts the entry.
func TestBindingRegistryPerConversation(t *testing.T) {
	r := NewBindingRegistry()

	if first, again := r.For("conv-1"), r.For("conv-1"); first != again {
		t.Fatal("same conversation got two different bindings — an engagement would not survive to the next turn")
	}
	if r.For("conv-1") == r.For("conv-2") {
		t.Fatal("different conversations share a binding — that is the B1 bug")
	}
	// An empty conversation id must NOT collapse callers into one shared slot.
	if first, second := r.For(""), r.For(""); first == second {
		t.Fatal("empty conversation id returned a shared binding")
	}

	r.For("conv-1").Bind(9, "", "example.com", Scope{})
	if engID, _, _ := r.Peek("conv-1"); engID != 9 {
		t.Fatalf("Peek(conv-1) = %d, want 9", engID)
	}
	if engID, _, _ := r.Peek("conv-2"); engID != 0 {
		t.Fatalf("Peek(conv-2) = %d, want 0 (never bound)", engID)
	}
	if n := r.Len(); n != 2 {
		t.Fatalf("Len() = %d, want 2 (conv-1 + conv-2)", n)
	}

	r.For("conv-1").Unbind()
	if engID, _, _ := r.Peek("conv-1"); engID != 0 {
		t.Fatalf("Peek(conv-1) after Unbind = %d, want 0", engID)
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("Len() after Unbind = %d, want 1 (evicted)", n)
	}
}

// allowExec mirrors the executor's per-call gate against ctx's bound scope: an
// empty scope is always permissive, otherwise the argv values are checked.
func allowExec(ctx context.Context, args []string) error {
	scope, _ := ScopeFromContext(ctx)
	if scope.IsEmpty() {
		return nil
	}
	return scope.Allow(args)
}

func TestHosts(t *testing.T) {
	got := Hosts([]string{
		"198.51.100.10", "INFO", "-sn", "--target=Example.org:8443", "https://example.org/login",
		"198.51.100.10:6379", "exploit/unix/ftp/vsftpd_234_backdoor", "", "2001:db8::1",
	})
	want := []string{"198.51.100.10", "Example.org", "2001:db8::1"}
	if !slices.Equal(got, want) {
		t.Errorf("Hosts = %v, want %v", got, want)
	}
}
