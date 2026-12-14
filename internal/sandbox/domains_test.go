package sandbox

import "testing"

func TestScopeAllowedAndRegistrableDomains(t *testing.T) {
	s := Scope{
		Hostnames: []string{".Example.COM:8443", "app.partner.test", "198.51.100.7", "app.example.com", ".foo.github.io"},
		URLGlobs:  []string{"https://files.example.org/share/*", "https://*.tenant-a.github.io/*", "https://*.co.uk/*", "https://app.example.com*"},
		Deny:      &Targets{Hostnames: []string{"admin.example.com"}},
	}
	got := s.AllowedDomains()
	want := []string{"example.com", "app.partner.test", "app.example.com", "foo.github.io", "files.example.org", "tenant-a.github.io"}
	if len(got) != len(want) {
		t.Fatalf("AllowedDomains = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("AllowedDomains[%d] = %q, want %q (all %v)", i, got[i], want[i], got)
		}
	}
	regs := s.RegistrableDomains()
	wantRegs := []string{"example.com", "partner.test", "foo.github.io", "example.org", "tenant-a.github.io"}
	if len(regs) != len(wantRegs) {
		t.Fatalf("RegistrableDomains = %v, want %v", regs, wantRegs)
	}
	for i := range wantRegs {
		if regs[i] != wantRegs[i] {
			t.Errorf("RegistrableDomains[%d] = %q, want %q (all %v)", i, regs[i], wantRegs[i], regs)
		}
	}
	// Authorization and intersected scopes contribute their allowed domains too.
	under := Scope{Hostnames: []string{"api.example.com"}}.UnderAuthorization(AuthorizationRef{
		ID: 1, Scope: &TargetScope{Hostnames: []string{".example.com"}},
	})
	if got := under.AllowedDomains(); len(got) != 2 || got[0] != "api.example.com" || got[1] != "example.com" {
		t.Errorf("under authorization domains = %v", got)
	}
	and := Scope{Hostnames: []string{"a.example.com"}}.intersect(Scope{Hostnames: []string{".example.com"}})
	if got := and.AllowedDomains(); len(got) != 2 {
		t.Errorf("intersected domains = %v", got)
	}
	if got := (Scope{}).AllowedDomains(); len(got) != 0 {
		t.Errorf("empty scope domains = %v", got)
	}
}
