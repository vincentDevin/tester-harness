// Package mitigation models the defensive half of the research loop: a
// candidate mitigation for a confirmed finding or PoC, and the two gates that
// alone may validate it — a detection rule that fires on the technique (gate
// 1, an adjudicated detection with a marker or technique basis) and a retest
// that reads fixed (gate 2). Nothing here calls a model: generation is a
// template keyed on the finding's weakness class, and the gates are evaluated
// from recorded facts.
package mitigation

import (
	"fmt"
	"strings"
	"time"
)

// Kinds a mitigation may have.
const (
	KindDetection   = "detection"   // the rule catches the technique
	KindRemediation = "remediation" // the fix closes it
	KindBoth        = "both"
)

// Statuses a mitigation may have. Only the gates move a mitigation out of
// candidate: no tool or operator sets validated or rejected by hand.
const (
	StatusCandidate = "candidate"
	StatusValidated = "validated"
	StatusRejected  = "rejected"
)

// Gate states.
const (
	GatePending       = "pending"
	GatePassed        = "passed"
	GateFailed        = "failed"
	GateNotApplicable = "not_applicable"
)

// Gate is one validation gate's state and the recorded result it rests on.
type Gate struct {
	State  string     `json:"state"`
	Ref    string     `json:"ref,omitempty"`
	At     *time.Time `json:"at,omitempty"`
	Detail string     `json:"detail,omitempty"`
}

// Mitigation is a candidate defensive change with its provenance and gates.
type Mitigation struct {
	ID              int64          `json:"id"`
	EngagementID    int64          `json:"engagement_id"`
	FindingID       int64          `json:"finding_id"`
	CVEID           string         `json:"cve_id,omitempty"`
	Kind            string         `json:"kind"`
	DetectionRuleID int64          `json:"detection_rule_id,omitempty"`
	RemediationText string         `json:"remediation_text,omitempty"`
	Provenance      map[string]any `json:"provenance"`
	Gate1           Gate           `json:"gate1"`
	Gate2           Gate           `json:"gate2"`
	Status          string         `json:"status"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// Subject is the finding a mitigation is proposed for, as recorded.
type Subject struct {
	FindingID      int64
	EngagementID   int64
	CWE            string
	Class          string // vulnerability_type
	Severity       string
	ATTCKTechnique string
	CVE            string
	Remediation    string // the finding's own recommendation, if recorded
}

// DetectionFact is the latest adjudication of the finding's technique.
type DetectionFact struct {
	Found    bool
	ResultID int64
	Verdict  string
	Basis    string
	RuleID   string
	At       time.Time
}

// RetestFact is the latest finished retest of the finding.
type RetestFact struct {
	Found   bool
	RunID   int64
	Outcome string
	At      time.Time
}

// DetectionGate evaluates gate 1: the detection fires on the technique, with a
// marker or technique basis. A missing adjudication is pending, never a pass;
// an adjudication that is not detected, or rests on time and host alone, fails.
func DetectionGate(kind string, ruleID int64, fact DetectionFact) Gate {
	if kind == KindRemediation || ruleID == 0 {
		return Gate{State: GateNotApplicable, Detail: "no detection rule is part of this mitigation"}
	}
	if !fact.Found {
		return Gate{State: GatePending, Detail: "no adjudication of the technique has been recorded yet"}
	}
	g := Gate{Ref: fmt.Sprintf("detection_result:%d", fact.ResultID), At: timePtr(fact.At)}
	if fact.Verdict != "detected" {
		g.State = GateFailed
		g.Detail = "the latest adjudication read " + fact.Verdict + ", not detected"
		return g
	}
	switch fact.Basis {
	case "marker", "technique":
		g.State = GatePassed
		g.Detail = "the detection fired on the " + fact.Basis + " basis"
	default:
		g.State = GateFailed
		g.Detail = "the detection verdict rests on " + fact.Basis + " alone, not on the technique"
	}
	return g
}

// RemediationGate evaluates gate 2: a finished retest of the finding read fixed.
// Fixed passes; still vulnerable or regressed fails; an inconclusive or refused
// check is not a pass and stays pending with the reason.
func RemediationGate(kind string, text string, fact RetestFact) Gate {
	if kind == KindDetection || strings.TrimSpace(text) == "" {
		return Gate{State: GateNotApplicable, Detail: "no remediation is part of this mitigation"}
	}
	if !fact.Found {
		return Gate{State: GatePending, Detail: "no finished retest of the finding has been recorded yet"}
	}
	g := Gate{Ref: fmt.Sprintf("retest_run:%d", fact.RunID), At: timePtr(fact.At)}
	switch fact.Outcome {
	case "fixed":
		g.State = GatePassed
		g.Detail = "the retest read fixed"
	case "still_vulnerable", "regressed":
		g.State = GateFailed
		g.Detail = "the retest read " + fact.Outcome
	default:
		g.State = GatePending
		g.Detail = "the retest read " + fact.Outcome + ", which neither proves nor disproves the fix"
	}
	return g
}

// Status derives the mitigation's status from its gates. Any failed applicable
// gate rejects it; all applicable gates passed validates it; anything else is
// still a candidate. Silence is never validation.
func Status(g1, g2 Gate) string {
	applicable, passed := 0, 0
	for _, g := range []Gate{g1, g2} {
		switch g.State {
		case GateFailed:
			return StatusRejected
		case GatePassed:
			applicable++
			passed++
		case GatePending:
			applicable++
		}
	}
	if applicable > 0 && passed == applicable {
		return StatusValidated
	}
	return StatusCandidate
}

// remediationTemplates are the deterministic recommendations, keyed on the
// vulnerability class or its CWE. They are recommendations, never auto-applied.
var remediationTemplates = []struct {
	cwe   string
	class []string
	text  string
}{
	{"CWE-89", []string{"sqli", "sql injection", "sql_injection"},
		"Use parameterized queries or prepared statements for every database access, and never build SQL from untrusted input. Add a regression test that re-runs the recorded injection."},
	{"CWE-79", []string{"xss", "cross-site scripting", "cross_site_scripting"},
		"Encode output for its context (HTML, attribute, JavaScript, URL) and apply a Content-Security-Policy that forbids inline script. Validate input server-side as defence in depth."},
	{"CWE-78", []string{"command injection", "command_injection", "os command injection", "rce"},
		"Do not pass untrusted input to a shell. Invoke the target through an API with fixed arguments, allow-list the accepted values, and run the service with the least privilege it needs."},
	{"CWE-22", []string{"path traversal", "path_traversal", "directory traversal", "lfi"},
		"Resolve the requested path against a fixed root, reject anything that escapes it after canonicalisation, and serve files from a store that cannot address other paths."},
	{"CWE-918", []string{"ssrf", "server-side request forgery"},
		"Allow-list outbound destinations, resolve and pin the address before connecting, and refuse loopback, link-local and internal ranges unless the engagement's rules explicitly permit them."},
	{"CWE-306", []string{"missing authentication", "missing_authentication", "unauth", "auth bypass", "broken access control"},
		"Require authentication and an authorization check on the endpoint, deny by default, and test the unauthenticated and cross-tenant paths."},
	{"CWE-798", []string{"hardcoded credentials", "hardcoded_credentials", "default credentials", "weak credentials"},
		"Remove the embedded credential, rotate it everywhere it was used, load secrets from a managed store, and add a check that fails the build on committed secrets."},
	{"CWE-502", []string{"deserialization", "insecure deserialization"},
		"Do not deserialize untrusted data with a format that can instantiate arbitrary types; use a signed, schema-validated format and verify the signature before decoding."},
	{"CWE-611", []string{"xxe", "xml external entity"},
		"Disable external entity and DTD processing in the XML parser, or switch to a format without them."},
	{"CWE-434", []string{"unrestricted upload", "file upload", "unrestricted_file_upload"},
		"Validate content type and extension against an allow-list, store uploads outside the web root with generated names, and never execute stored content."},
	{"CWE-352", []string{"csrf", "cross-site request forgery"},
		"Require an anti-CSRF token tied to the session for state-changing requests, and reject requests whose Origin does not match."},
	{"CWE-400", []string{"resource exhaustion", "resource_exhaustion", "denial of service", "dos"},
		"Bound the resources one client may hold (concurrent streams, request rate, body size, time), apply limits at the edge, and alert when a client approaches them."},
}

// Remediation renders the deterministic recommendation for a finding. A class
// or CWE with no specific template gets a generic recommendation naming what
// was observed, so the mitigation is still actionable and still labelled a
// recommendation.
func Remediation(s Subject) (string, string) {
	cwe := strings.ToUpper(strings.TrimSpace(s.CWE))
	class := classKey(s.Class)
	for _, t := range remediationTemplates {
		if cwe != "" && cwe == t.cwe {
			return t.text, "cwe:" + t.cwe
		}
	}
	for _, t := range remediationTemplates {
		for _, c := range t.class {
			if class != "" && strings.Contains(" "+class+" ", " "+classKey(c)+" ") {
				return t.text, "class:" + c
			}
		}
	}
	what := strings.TrimSpace(s.Class)
	if what == "" {
		what = strings.TrimSpace(s.CWE)
	}
	if what == "" {
		what = "the reported weakness"
	}
	text := fmt.Sprintf("Fix %s at its source, validate the change against the recorded check, and keep the regression test. Treat this as a recommendation until a retest confirms it.", what)
	return text, "generic"
}

// classKey folds a class label for whole-phrase matching: lower case, with
// separators collapsed to single spaces. Whole-phrase matching keeps "rce" from
// matching "resource exhaustion".
func classKey(s string) string {
	fields := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(s)), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	return strings.Join(fields, " ")
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
