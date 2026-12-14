package alerting

import (
	"strings"
	"testing"
	"time"

	"tester-harness/internal/events"
)

func cefAlert() Alert {
	return Alert{
		Kind:     KindExploitAttempted,
		Severity: "high",
		Title:    "Exploit attempted",
		Summary:  "ran exploit/windows/smb/psexec against 10.0.0.5",
		Event: events.ActivityEvent{
			ID:           "evt-1",
			Type:         events.TypeExploitAttempted,
			Source:       events.SourceAgent,
			EngagementID: 7,
			CreatedAt:    time.Unix(1_700_000_000, 0).UTC(),
			Payload: map[string]any{
				events.PayloadAttemptID:   int64(42),
				events.PayloadTechnique:   "exploit/windows/smb/psexec",
				events.PayloadATTCKID:     "T1210",
				events.PayloadTargetAsset: "10.0.0.5",
				events.PayloadMode:        "executed",
				events.PayloadOutcome:     "inconclusive",
			},
		},
	}
}

// TestCEFEscapingIsAnInjectionBoundary is the test that matters in this file.
//
// CEF is pipe-delimited in the header and key=value in the extension. Every
// string below is a value an operator can legitimately type into a target name
// or a note, and each one, unescaped, lets the caller forge fields, split one
// event into two records, or truncate the record that proves what we did — in
// the CUSTOMER's SIEM, which is the one place our output must be beyond
// question.
func TestCEFEscapingIsAnInjectionBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		title  string
	}{
		{"pipe in the target forges a header field", `10.0.0.5|forged`, "Exploit attempted"},
		{"pipe in the title forges a header field", "10.0.0.5", `Title|9|forged`},
		{"backslash", `C:\windows\temp`, `back\slash`},
		{"equals splits an extension field", `10.0.0.5 cs9=forged`, "t=1"},
		{"newline splits the syslog record", "10.0.0.5\nCEF:0|forged|", "a\nb"},
		{"carriage return", "10.0.0.5\rmore", "x\ry"},
		{"crlf", "10.0.0.5\r\nmore", "x\r\ny"},
		{"backslash then pipe, order matters", `a\|b`, `c\|d`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			al := cefAlert()
			al.Title = tc.title
			al.Event.Payload[events.PayloadTargetAsset] = tc.target

			got := FormatCEF(al)

			// One event is exactly one line, always.
			if strings.ContainsAny(got, "\n\r") {
				t.Fatalf("record contains a raw newline and would split in syslog: %q", got)
			}
			// The HEADER is 8 pipe-delimited fields, so exactly 7 unescaped
			// pipes precede the extension. Checked on the header alone, not the
			// whole record: the header is positionally terminated at the 7th
			// pipe, so a pipe inside an extension VALUE cannot forge a header
			// field — and escaping it there would be wrong (the CEF extension
			// grammar defines only \\ and \=, so a strict parser would leave a
			// \| literal and corrupt the value).
			header, ext, found := splitCEF(got)
			if !found {
				t.Fatalf("record has no complete header: %q", got)
			}
			// Six structural separators inside the header (the 7th is the one
			// splitCEF consumed). strings.Split is NOT usable for this — it
			// counts escaped pipes as separators too, which is exactly the
			// confusion the escaping exists to remove.
			if n := countUnescaped(header, '|'); n != 6 {
				t.Errorf("header has %d unescaped pipes, want 6 — a field was forged: %q", n, header)
			}
			// User input must not have forged an extension key.
			if strings.Contains(ext, "cs9=") {
				t.Errorf("user input forged an extension key: %q", ext)
			}
		})
	}
}

// splitCEF splits a record into its header (through the severity field) and its
// extension, at the 7th unescaped pipe.
func splitCEF(rec string) (header, extension string, ok bool) {
	n, slashes := 0, 0
	for i := 0; i < len(rec); i++ {
		switch {
		case rec[i] == '\\':
			slashes++
			continue
		case rec[i] == '|' && slashes%2 == 0:
			n++
			if n == 7 {
				return rec[:i], rec[i+1:], true
			}
		}
		slashes = 0
	}
	return rec, "", false
}

// countUnescaped counts occurrences of c not preceded by an odd run of
// backslashes — i.e. the ones that are still structural after escaping.
func countUnescaped(s string, c byte) int {
	n, slashes := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case c:
			if slashes%2 == 0 {
				n++
			}
			slashes = 0
		default:
			slashes = 0
		}
	}
	return n
}

// TestCEFEscapesBackslashBeforeDelimiter pins the ordering bug: escaping the
// pipe first and the backslash second double-escapes the backslashes the pipe
// rule just introduced, corrupting every record containing a Windows path.
func TestCEFEscapesBackslashBeforeDelimiter(t *testing.T) {
	if got := cefHeaderEscape(`a|b`); got != `a\|b` {
		t.Errorf("cefHeaderEscape(a|b) = %q, want %q", got, `a\|b`)
	}
	if got := cefHeaderEscape(`a\b`); got != `a\\b` {
		t.Errorf("cefHeaderEscape(a\\b) = %q, want %q", got, `a\\b`)
	}
	if got := cefExtensionEscape(`k=v`); got != `k\=v` {
		t.Errorf("cefExtensionEscape(k=v) = %q, want %q", got, `k\=v`)
	}
	if got := cefExtensionEscape(`C:\t=1`); got != `C:\\t\=1` {
		t.Errorf("cefExtensionEscape = %q, want %q", got, `C:\\t\=1`)
	}
}

// TestCEFHeaderShape pins the record's structure.
func TestCEFHeaderShape(t *testing.T) {
	got := FormatCEF(cefAlert())
	if !strings.HasPrefix(got, "CEF:0|tester-harness|tester-harness|") {
		t.Fatalf("header prefix wrong: %q", got)
	}
	if !strings.Contains(got, "|exploit_attempted|") {
		t.Errorf("signature id should be the event type: %q", got)
	}
	// high -> 8 on CEF's 0-10 scale.
	if !strings.Contains(got, "|8|") {
		t.Errorf("severity not mapped to CEF scale: %q", got)
	}
}

// TestCEFCarriesTheCorrelationFields. Without these a record says "something
// happened" and is useless for detection correlation, which is the entire point
// of streaming it.
func TestCEFCarriesTheCorrelationFields(t *testing.T) {
	got := FormatCEF(cefAlert())
	for _, want := range []string{
		"cs1=T1210", "cs1Label=attckTechnique",
		"dhost=10.0.0.5",
		"cs5=42", // int64 attempt id must not render as ""
		"cs6=7",  // engagement id
		"rt=1700000000000",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in: %q", want, got)
		}
	}
}

// TestDryRunIsLabelledInTheStream: streaming a dry run to a customer's SOC as
// though it were a real execution would poison their detection metrics — they
// would tune against traffic that never existed.
func TestDryRunIsLabelledInTheStream(t *testing.T) {
	al := cefAlert()
	al.Event.Payload[events.PayloadMode] = "dry_run"
	got := FormatCEF(al)
	if !strings.Contains(got, "cs7=true") || !strings.Contains(got, "cs7Label=dryRun") {
		t.Errorf("a dry run is not labelled as one: %q", got)
	}

	al.Event.Payload[events.PayloadMode] = "executed"
	if got := FormatCEF(al); !strings.Contains(got, "cs7=false") {
		t.Errorf("a real execution is not labelled: %q", got)
	}
}

// TestCEFIsDeterministic: a golden is worthless otherwise, and a SIEM
// deduplicating on the raw line depends on it.
func TestCEFIsDeterministic(t *testing.T) {
	al := cefAlert()
	first := FormatCEF(al)
	for range 10 {
		if got := FormatCEF(al); got != first {
			t.Fatalf("CEF rendering is not stable:\n%s\n%s", first, got)
		}
	}
}

// TestCEFOmitsAbsentFieldsRatherThanEmittingEmpties: a SIEM rule matching
// `cs1=` on every record would be worse than the field being absent.
func TestCEFOmitsAbsentFieldsRatherThanEmittingEmpties(t *testing.T) {
	al := Alert{Kind: KindExploitAttempted, Severity: "low", Title: "t",
		Event: events.ActivityEvent{Type: events.TypeExploitAttempted}}
	got := FormatCEF(al)
	for _, absent := range []string{"cs1=", "dhost=", "rt=", "cs6="} {
		if strings.Contains(got, absent) {
			t.Errorf("emitted an empty %q in: %q", absent, got)
		}
	}
}

// TestCEFCarriesNoSecrets. The D1 events are built to exclude parameters and
// payload bytes; this pins that the CEF renderer cannot reintroduce them by
// reaching into the payload for keys it was not told about.
func TestCEFCarriesNoSecrets(t *testing.T) {
	al := cefAlert()
	// A payload that should never be rendered, even if some future publisher
	// mistakenly attaches it.
	al.Event.Payload["params"] = map[string]any{"SMBPass": "hunter2"}
	al.Event.Payload["options"] = `{"SMBPass":"hunter2"}`

	got := FormatCEF(al)
	if strings.Contains(got, "hunter2") {
		t.Errorf("a secret reached the CEF stream: %q", got)
	}
	if strings.Contains(got, "params") || strings.Contains(got, "options") {
		t.Errorf("the renderer emitted an unexpected key: %q", got)
	}
}

func TestCEFSeverityScale(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"critical", 10}, {" HIGH ", 8}, {"medium", 5}, {"low", 3}, {"info", 1}, {"", 0}, {"bogus", 0},
	} {
		if got := cefSeverity(tc.in); got != tc.want {
			t.Errorf("cefSeverity(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestCEFSignatureFallsBackToKind: an event with no type still gets a
// signature id rather than an empty header field.
func TestCEFSignatureFallsBackToKind(t *testing.T) {
	t.Parallel()
	got := FormatCEF(Alert{Kind: KindFailedToolSpike, Severity: "high", Title: "t"})
	if !strings.Contains(got, "|failed_tool_spike|t|8|") {
		t.Errorf("signature did not fall back to the kind: %q", got)
	}
}

func TestPayloadScalar(t *testing.T) {
	t.Parallel()
	ev := events.ActivityEvent{Payload: map[string]any{
		"s": "v", "b": true, "i": 7, "i64": int64(42), "fint": float64(11),
		"ffrac": 1.5, "map": map[string]any{"k": "v"}, "slice": []string{"a"},
	}}
	for _, tc := range []struct{ key, want string }{
		{"s", "v"}, {"b", "true"}, {"i", "7"}, {"i64", "42"}, {"fint", "11"},
		{"ffrac", "1.5"}, {"map", ""}, {"slice", ""}, {"missing", ""},
	} {
		if got := payloadScalar(ev, tc.key); got != tc.want {
			t.Errorf("payloadScalar(%s) = %q, want %q", tc.key, got, tc.want)
		}
	}
	if got := payloadScalar(events.ActivityEvent{}, "s"); got != "" {
		t.Errorf("nil payload = %q", got)
	}
}
