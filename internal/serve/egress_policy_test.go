package serve

import (
	"context"
	"slices"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestEgressPolicyWhilePlanned(t *testing.T) {
	scope := []byte(`{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]}`)
	hosts := []string{"crt.sh", "web.archive.org"}

	signed, err := sandbox.BindEngagement(context.Background(), 7, "", "app.example.com", scope, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	p := egressPolicy(signed, hosts)
	if !slices.Contains(p.Hosts, "app.example.com") || !slices.Contains(p.CIDRs, "198.51.100.0/24") || !slices.Contains(p.Hosts, "crt.sh") {
		t.Errorf("signed policy = %+v, want scope, target and operator hosts", p)
	}

	planned, err := sandbox.BindEngagement(context.Background(), 7, "", "app.example.com", scope, sandbox.EngagementState{Planned: true})
	if err != nil {
		t.Fatal(err)
	}
	p = egressPolicy(planned, hosts)
	if len(p.CIDRs) != 0 || slices.Contains(p.Hosts, "app.example.com") || !slices.Equal(p.Hosts, []string{"crt.sh", "web.archive.org"}) {
		t.Errorf("planned policy = %+v, want only the operator hosts", p)
	}

	held, err := sandbox.BindEngagement(context.Background(), 7, "", "app.example.com", scope, sandbox.EngagementState{Held: true})
	if err != nil {
		t.Fatal(err)
	}
	if p := egressPolicy(held, hosts); len(p.CIDRs) != 0 || slices.Contains(p.Hosts, "app.example.com") {
		t.Errorf("held policy = %+v, want only the operator hosts", p)
	}
}
