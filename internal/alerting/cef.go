package alerting

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tester-harness/internal/events"
)

// ArcSight CEF (Common Event Format) — the interop floor.
//
// Every SIEM ingests CEF, Wazuh and Splunk included, so one format function on
// top of work already done makes tester-harness's technique-level timeline directly
// correlatable inside a customer's own console. That is the whole pitch, and it
// is why generic CEF/syslog is open core rather than an enterprise connector:
// the named connectors are the paid line, the interop floor is not.
//
// # The escaping rules are a security boundary, not formatting
//
// CEF is pipe-delimited in the header and key=value in the extension. A target
// asset named `10.0.0.5|evil` or an alert title containing `=` is, unescaped, an
// injection into the customer's SIEM parser — it can forge fields, split one
// event into two, or silently truncate the record that proves what we did.
// Every value therefore goes through cefHeaderEscape or cefExtensionEscape, and
// the tests feed the hostile shapes deliberately.
//
// Header fields escape backslash and pipe. Extension VALUES escape backslash
// and equals, and newlines become a literal \n so one event stays one line —
// syslog is line-oriented and an embedded newline would split the record.

const (
	cefVersion = "0"
	cefVendor  = "tester-harness"
	cefProduct = "tester-harness"
)

// cefDeviceVersion is the product version reported in the header. Kept a
// constant rather than wired to a build stamp: a SIEM's correlation rules key on
// it, so it should change deliberately.
const cefDeviceVersion = "1.0"

// cefHeaderEscape escapes a value for a pipe-delimited CEF header field.
//
// Backslash MUST be escaped first — doing it after the pipe would double-escape
// the backslashes the pipe rule just introduced.
func cefHeaderEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	return cefStripNewlines(s)
}

// cefExtensionEscape escapes a value for a CEF extension (key=value) field.
//
// Backslash first, for the same reason. Equals is escaped because it is the
// key/value separator; a value containing a bare `=` would be read as the start
// of the next field.
//
// Pipe is deliberately NOT escaped here. The header is positionally terminated
// at its 7th pipe, so a pipe in an extension value cannot forge a header field —
// and the CEF extension grammar defines only \\ and \= , so emitting \| would
// leave a strict parser with a literal backslash-pipe and corrupt the value.
// Escaping it "just to be safe" would trade a non-risk for real data damage.
func cefExtensionEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	return cefStripNewlines(s)
}

// cefStripNewlines folds CR/LF into the literal two-character sequence \n.
//
// Not cosmetic: syslog frames one event per line, so a raw newline in a target
// name or an error string would split one record into two, the second of which
// parses as garbage — or, worse, as a forged event.
func cefStripNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\n`)
	return s
}

// cefSeverity maps our severity vocabulary onto CEF's 0-10 scale.
//
// A SIEM's routing rules key on this number, so the mapping is explicit rather
// than arithmetic on an enum's position — inserting a severity later must not
// silently renumber the others.
func cefSeverity(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 3
	case "info":
		return 1
	default:
		return 0
	}
}

// FormatCEF renders one alert as a single-line CEF record.
func FormatCEF(al Alert) string {
	sig := al.Event.Type
	if sig == "" {
		sig = al.Kind
	}

	var b strings.Builder
	fmt.Fprintf(&b, "CEF:%s|%s|%s|%s|%s|%s|%d|",
		cefVersion,
		cefHeaderEscape(cefVendor),
		cefHeaderEscape(cefProduct),
		cefHeaderEscape(cefDeviceVersion),
		cefHeaderEscape(sig),
		cefHeaderEscape(al.Title),
		cefSeverity(al.Severity),
	)
	b.WriteString(cefExtensions(al))
	return b.String()
}

// cefExtensions builds the key=value tail.
//
// Emitted in a fixed order so two renderings of the same alert are
// byte-identical — a golden file is worthless otherwise, and a SIEM
// deduplicating on the raw line needs it too.
func cefExtensions(al Alert) string {
	ev := al.Event
	pairs := make([][2]string, 0, 16)

	add := func(k, v string) {
		if v == "" {
			return
		}
		pairs = append(pairs, [2]string{k, v})
	}

	// Standard CEF keys where one exists, so a SIEM's out-of-the-box parsing
	// picks them up without a custom rule.
	if !ev.CreatedAt.IsZero() {
		add("rt", strconv.FormatInt(ev.CreatedAt.UnixMilli(), 10))
	}
	add("cat", al.Kind)
	add("msg", al.Summary)
	add("dhost", payloadScalar(ev, events.PayloadTargetAsset))
	add("externalId", ev.ID)
	add("suser", ev.Source)

	// Custom strings. CEF requires the Label to accompany the value, and both
	// are needed for a SIEM to render a human-readable field name.
	custom := [][3]string{
		{"cs1", "attckTechnique", payloadScalar(ev, events.PayloadATTCKID)},
		{"cs2", "executionMode", payloadScalar(ev, events.PayloadMode)},
		{"cs3", "outcome", payloadScalar(ev, events.PayloadOutcome)},
		{"cs4", "technique", payloadScalar(ev, events.PayloadTechnique)},
		{"cs5", "attemptId", payloadScalar(ev, events.PayloadAttemptID)},
		{"cs6", "engagementId", engagementIDString(ev)},
	}
	for _, c := range custom {
		if c[2] == "" {
			continue
		}
		pairs = append(pairs, [2]string{c[0], c[2]}, [2]string{c[0] + "Label", c[1]})
	}

	// A dry run MUST be distinguishable in the stream. Streaming one to a
	// customer's SOC as though it were a real technique execution would poison
	// their detection metrics — they would tune against traffic that never
	// existed. Emitted as its own boolean rather than leaving it implicit in
	// executionMode, because a rule author should not have to know our
	// vocabulary to filter it out.
	if mode := payloadScalar(ev, events.PayloadMode); mode != "" {
		pairs = append(pairs, [2]string{"cs7", strconv.FormatBool(mode == "dry_run")},
			[2]string{"cs7Label", "dryRun"})
	}

	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i][0] < pairs[j][0] })

	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(p[0])
		b.WriteByte('=')
		b.WriteString(cefExtensionEscape(p[1]))
	}
	return b.String()
}

// payloadScalar renders a payload value that is not necessarily a string.
//
// payloadString handles only strings, which is right for the alert paths it was
// written for — but D1's events carry attempt_id as an int64 and verdict as a
// bool, and rendering those as "" would silently drop the two fields a SIEM
// correlates on. Anything that is not a scalar is skipped rather than
// fmt.Sprintf'd: a map or slice rendered into a CEF extension would be
// unparseable noise at best.
func payloadScalar(ev events.ActivityEvent, key string) string {
	if ev.Payload == nil {
		return ""
	}
	switch v := ev.Payload[key].(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		// JSON round-trips every number as float64, so an id that has been
		// through the activity_events table arrives here as one.
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

// engagementIDString renders the engagement id, or "" when unset.
func engagementIDString(ev events.ActivityEvent) string {
	if ev.EngagementID == 0 {
		return ""
	}
	return strconv.FormatInt(ev.EngagementID, 10)
}
