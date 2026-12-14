package sandbox

import (
	"testing"
	"time"
)

func BenchmarkScopeEvaluate(b *testing.B) {
	sc := Scope{
		CIDRs: []string{"192.0.2.0/24"}, Hostnames: []string{"*.example.com"},
		URLGlobs:   []string{"https://app.example.com/*"},
		Deny:       &Targets{CIDRs: []string{"192.0.2.200/32"}, Hostnames: []string{"admin.example.com"}},
		RateLimits: &RateLimits{PerMinute: 120},
	}
	req := Request{Tool: "nmap", Argv: []string{"-sV", "192.0.2.10"}, At: time.Unix(0, 0)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sc.Evaluate(req)
	}
}
