package builtin

import "testing"

func TestParseProbeObservation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, tool, output       string
		ok                       bool
		class, protocol, verdict string
		target                   string
	}{
		{
			name: "resilience", tool: "h2-resilience", ok: true,
			output: `{"target":"t:443","protocol":"h2","class":"rapid-reset","verdict":"server enforced a limit"}`,
			class:  "rapid-reset", protocol: "h2", verdict: "server enforced a limit", target: "t:443",
		},
		{
			name: "smuggle uses technique as class", tool: "h2-smuggle", ok: true,
			output: `{"target":"t:443","protocol":"h2","technique":"h2-crlf-injection","verdict":"desync-suspected"}`,
			class:  "h2-crlf-injection", protocol: "h2", verdict: "desync-suspected", target: "t:443",
		},
		{
			name: "fuzz derives anomalies verdict", tool: "grpc-fuzz", ok: true,
			output: `{"target":"t:50051","method":"pkg.Svc/M","transport":"grpc","anomalies":[{"case":"x"}]}`,
			class:  "pkg.Svc/M", protocol: "grpc", verdict: "anomalies", target: "t:50051",
		},
		{
			name: "fuzz clean", tool: "grpc-fuzz", ok: true,
			output: `{"target":"t:50051","method":"pkg.Svc/M","transport":"grpc-web"}`,
			class:  "pkg.Svc/M", protocol: "grpc-web", verdict: "clean", target: "t:50051",
		},
		{
			name: "fuzz transport error", tool: "grpc-fuzz", ok: true,
			output: `{"target":"t:50051","method":"pkg.Svc/M","transport":"grpc","error":"dial failed"}`,
			class:  "pkg.Svc/M", protocol: "grpc", verdict: "error", target: "t:50051",
		},
		{name: "non-probe tool", tool: "nmap", output: `{"ports":[443]}`, ok: false},
		{name: "not JSON", tool: "h2-resilience", output: "[error] boom", ok: false},
		{name: "empty", tool: "h2-resilience", output: "   \n", ok: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in, ok := parseProbeObservation(c.tool, c.output)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if in.Tool != c.tool || in.Class != c.class || in.Protocol != c.protocol ||
				in.Verdict != c.verdict || in.Target != c.target {
				t.Errorf("parsed = %+v", in)
			}
			if len(in.Detail) == 0 {
				t.Error("detail should carry the full result")
			}
		})
	}
}
