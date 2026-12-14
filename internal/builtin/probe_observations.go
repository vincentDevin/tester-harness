package builtin

import (
	"encoding/json"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
)

// The native protocol-probe tools whose structured stdout is persisted as a
// typed protocol_probe_results row, not just an opaque tool-output blob.
const (
	toolH2Resilience = "h2-resilience"
	toolH2Smuggle    = "h2-smuggle"
	toolGRPCFuzz     = "grpc-fuzz"
)

// h2ProbeFields are the promoted columns read from an h2-resilience or
// h2-smuggle result. h2-resilience names its class, h2-smuggle its technique.
type h2ProbeFields struct {
	Target    string `json:"target"`
	Protocol  string `json:"protocol"`
	Class     string `json:"class"`
	Technique string `json:"technique"`
	Verdict   string `json:"verdict"`
}

// grpcFuzzFields are the promoted columns read from a grpc-fuzz result. It has
// no single verdict field, so one is derived from its outcome.
type grpcFuzzFields struct {
	Target    string            `json:"target"`
	Method    string            `json:"method"`
	Transport string            `json:"transport"`
	Anomalies []json.RawMessage `json:"anomalies"`
	Error     string            `json:"error"`
}

// parseProbeObservation reads a native protocol-probe tool's JSON stdout into
// a persistable result: the promoted columns a detection rule filters on, and
// the full document as detail. It reports false for any other tool, or output
// that is not the tool's JSON result (an error line, say), so only structured
// results are persisted.
func parseProbeObservation(toolName, output string) (pgdb.RecordProtocolProbeInput, bool) {
	raw := strings.TrimSpace(output)
	if raw == "" || !json.Valid([]byte(raw)) {
		return pgdb.RecordProtocolProbeInput{}, false
	}
	in := pgdb.RecordProtocolProbeInput{Tool: toolName, Detail: json.RawMessage(raw)}
	switch toolName {
	case toolH2Resilience:
		var f h2ProbeFields
		if json.Unmarshal([]byte(raw), &f) != nil {
			return pgdb.RecordProtocolProbeInput{}, false
		}
		in.Target, in.Protocol, in.Class, in.Verdict = f.Target, f.Protocol, f.Class, f.Verdict
	case toolH2Smuggle:
		var f h2ProbeFields
		if json.Unmarshal([]byte(raw), &f) != nil {
			return pgdb.RecordProtocolProbeInput{}, false
		}
		in.Target, in.Protocol, in.Class, in.Verdict = f.Target, f.Protocol, f.Technique, f.Verdict
	case toolGRPCFuzz:
		var f grpcFuzzFields
		if json.Unmarshal([]byte(raw), &f) != nil {
			return pgdb.RecordProtocolProbeInput{}, false
		}
		in.Target, in.Protocol, in.Class, in.Verdict = f.Target, f.Transport, f.Method, fuzzVerdict(f)
	default:
		return pgdb.RecordProtocolProbeInput{}, false
	}
	return in, true
}

// fuzzVerdict summarizes a grpc-fuzz result, which carries no verdict of its
// own: anomalies found, a transport error, or a clean run.
func fuzzVerdict(f grpcFuzzFields) string {
	switch {
	case len(f.Anomalies) > 0:
		return "anomalies"
	case strings.TrimSpace(f.Error) != "":
		return "error"
	default:
		return "clean"
	}
}
