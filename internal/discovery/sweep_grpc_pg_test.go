package discovery

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"go.uber.org/zap"
)

// grpcServices returns the services recorded as gRPC, keyed "address:port" ->
// "service|banner".
func grpcServices(t *testing.T, f pgFixture, engagementID int64) map[string]string {
	t.Helper()
	list, err := f.hosts.ListByEngagement(context.Background(), engagementID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, h := range list {
		for _, s := range h.Services {
			if s.Service == "grpc" {
				out[fmt.Sprintf("%s:%d", h.Address, s.Port)] = s.Service + "|" + s.Banner
			}
		}
	}
	return out
}

// TestSweepFullDetectsGRPC drives a full sweep whose port scan finds two open
// TCP ports, then asserts the gRPC detection phase probes each discovered
// host:port, refines it to the "grpc" service, and uses grpc-reflect for the
// banner — including a reflection-disabled target, which is still recorded as
// gRPC (grpc-probe needs no reflection). Each port is probed over TLS without
// verification, then over h2c when TLS finds no gRPC, and reflected over the
// transport that answered: grpc-probe reports h2c only when asked to probe it.
func TestSweepFullDetectsGRPC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.start(t, "sweep-grpc", `{"cidrs":["192.0.2.0/29"]}`)

	tools := newFakeTools()
	tools.add("nmap-advanced", "target", map[string]string{
		"192.0.2.0/29": "Nmap scan report for 192.0.2.5\nHost is up.\nNmap scan report for 192.0.2.6\nHost is up.\n",
	}, nil)
	tools.add("nmap", "target", map[string]string{
		"192.0.2.0/29": "Nmap scan report for 192.0.2.5\n50051/tcp open unknown\nNmap scan report for 192.0.2.6\n443/tcp open https\n",
	}, nil)
	// .5:50051 is h2c gRPC with reflection on; .6:443 is TLS gRPC behind a
	// self-signed certificate, with reflection off.
	tools.addByTransport("grpc-probe", map[string]string{
		"192.0.2.5:50051 insecure":  `{"target":"192.0.2.5:50051","grpc":false,"error":"tls: first record does not look like a TLS handshake"}`,
		"192.0.2.5:50051 plaintext": `{"target":"192.0.2.5:50051","grpc":true,"h2c":true}`,
		"192.0.2.6:443 insecure":    `{"target":"192.0.2.6:443","grpc":true,"tls_h2":true}`,
	})
	tools.addByTransport("grpc-reflect", map[string]string{
		"192.0.2.5:50051 plaintext": "grpc.health.v1.Health\nmy.api.v1.Orders\n",
		"192.0.2.6:443 insecure":    "Failed to list services: server does not support the reflection API",
	})

	res, err := New(tools.srv, f.hosts, f.engagements, nil, zap.NewNop()).Sweep(ctx, eng.ID, "full")
	if err != nil {
		t.Fatal(err)
	}
	if res.Profile != "full" || res.TargetsScanned != 1 {
		t.Errorf("result header = %+v", res)
	}

	// The gRPC tools are called with the discovered host:port of each open TCP
	// service, in discovery order; the hostname-only steps have no targets.
	wantCalls := []toolCall{
		{"nmap-advanced", "192.0.2.0/29"},
		{"nmap", "192.0.2.0/29"},
		{"grpc-probe", "192.0.2.5:50051"}, {"grpc-probe", "192.0.2.5:50051"}, {"grpc-reflect", "192.0.2.5:50051"},
		{"grpc-probe", "192.0.2.6:443"}, {"grpc-reflect", "192.0.2.6:443"},
	}
	if got := tools.recorded(); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("tool calls = %v\nwant %v", got, wantCalls)
	}

	// Reflection names become the banner; the reflection-disabled target is
	// still recorded as grpc, with a banner asking for its schema.
	want := map[string]string{
		"192.0.2.5:50051": "grpc|grpc.health.v1.Health, my.api.v1.Orders",
		"192.0.2.6:443":   "grpc|" + reflectionDisabled,
	}
	if got := grpcServices(t, f, eng.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("grpc services = %v\nwant %v", got, want)
	}
}

// TestSweepGRPCProbeNegativeAndErrorsRecordNothing confirms the detection phase
// is best-effort: a negative grpc-probe, and a port on a profile with the tool
// unregistered, add no grpc service and no error to the sweep.
func TestSweepGRPCProbeNegativeRecordsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.start(t, "sweep-grpc-neg", `{"cidrs":["192.0.2.0/30"]}`)

	tools := newFakeTools()
	tools.add("nmap-advanced", "target", map[string]string{
		"192.0.2.0/30": "Nmap scan report for 192.0.2.1\nHost is up.\n",
	}, nil)
	tools.add("nmap", "target", map[string]string{
		"192.0.2.0/30": "Nmap scan report for 192.0.2.1\n80/tcp open http\n",
	}, nil)
	// A plain HTTP port: grpc-probe says not gRPC, so nothing is recorded and
	// grpc-reflect is never called.
	tools.add("grpc-probe", "target", map[string]string{
		"192.0.2.1:80": `{"target":"192.0.2.1:80","grpc":false}`,
	}, nil)

	res, err := New(tools.srv, f.hosts, f.engagements, nil, zap.NewNop()).Sweep(ctx, eng.ID, "full")
	if err != nil {
		t.Fatal(err)
	}
	if res.StepErrors != 0 {
		t.Errorf("step errors = %d, want 0", res.StepErrors)
	}
	wantCalls := []toolCall{
		{"nmap-advanced", "192.0.2.0/30"},
		{"nmap", "192.0.2.0/30"},
		{"grpc-probe", "192.0.2.1:80"}, {"grpc-probe", "192.0.2.1:80"},
	}
	if got := tools.recorded(); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("tool calls = %v\nwant %v (grpc-reflect must not run on a negative probe)", got, wantCalls)
	}
	if got := grpcServices(t, f, eng.ID); len(got) != 0 {
		t.Errorf("grpc services = %v, want none", got)
	}
}
