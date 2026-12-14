package sandbox_test

import (
	"fmt"
	"time"

	"tester-harness/internal/sandbox"
)

func ExampleScope_Evaluate() {
	scope := sandbox.Scope{
		CIDRs:     []string{"192.0.2.0/24"},
		Hostnames: []string{"app.example.com"},
		Deny:      &sandbox.Targets{Hostnames: []string{"admin.example.com"}},
	}
	allowed := scope.Evaluate(sandbox.Request{Tool: "nmap", Argv: []string{"192.0.2.10"}})
	denied := scope.Evaluate(sandbox.Request{Tool: "nmap", Argv: []string{"admin.example.com"}})
	fmt.Println(allowed.Allowed)
	fmt.Println(denied.Allowed, denied.Rule)
	// Output:
	// true
	// false deny_target
}

func ExampleScope_UnderAuthorization() {
	until := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	auth := sandbox.AuthorizationRef{
		ID:         7,
		Scope:      &sandbox.TargetScope{Hostnames: []string{".example.com"}},
		ValidUntil: &until,
	}
	scope := sandbox.Scope{Hostnames: []string{".example.com", ".other.test"}}.UnderAuthorization(auth)
	inWindow := scope.Evaluate(sandbox.Request{
		Tool: "nmap", Argv: []string{"app.example.com"}, At: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	expired := scope.Evaluate(sandbox.Request{
		Tool: "nmap", Argv: []string{"app.example.com"}, At: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	fmt.Println(inWindow.Allowed)
	fmt.Println(expired.Allowed, expired.Rule)
	// Output:
	// true
	// false authorization_expired
}
