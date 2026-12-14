package subject

import (
	"encoding/json"
	"go/build"
	"strings"
	"testing"
	"time"
)

// The digests a sign-off commits to, computed independently of this package
// (sorted-key compact JSON, SHA-256). A change here breaks every stored
// sign-off of that kind.
func TestDigestsMatchAnIndependentImplementation(t *testing.T) {
	t.Parallel()
	content, err := ContentHash(7, 2, []byte(`{ "b": 1, "a": "x" }`), "n")
	check(t, "content hash", content, err, "99c13173c1c301b96f26ec036d86cbb2d42c721486dffcb7b7718f14be7b2cb1")
	args, err := ArgsDigest(map[string]any{"target": "192.0.2.1", "ports": []int{80, 443}})
	check(t, "args digest", args, err, "5c422dfe7c29ec6392d59e2a57185d0b0bd1045899302cb6ecddd4d277ef11f2")
	empty, err := ArgsDigest(nil)
	check(t, "no args", empty, err, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
	q, err := QuestionDigest("Pivot", "Go deeper?", map[string]any{"findings": 2}, []string{"yes", "no"})
	check(t, "question digest", q, err, "4dd05e61ceebac0e1ed01263adb748869d097c90992016702405d31c1569178b")
	check(t, "answer digest", TextDigest("  stay in scope\n"), nil, "fa1a3ab2ce86d2a55d0bb7065d9a592a357f7c70cae29d5e8b1bebe86bb5e3dd")
	// A command line is digested byte for byte: its spaces are what is sent.
	check(t, "line digest", LineDigest(" ls -la "), nil, "ea156e3728a65e68e8e8fef97538762be6dc99e2b68f68a0b0421f01c7c22290")

	const wantScope = "1bd57c79acab701f65a372551734470c55fddf2a7f95f34ecd7c6c01fa64a03d"
	decoded := struct {
		CIDRs     []string `json:"cidrs,omitempty"`
		Hostnames []string `json:"hostnames,omitempty"`
		URLGlobs  []string `json:"url_globs,omitempty"`
	}{CIDRs: []string{"192.0.2.0/24"}, Hostnames: []string{"app.example.com"}}
	scope, _, err := ScopeDigest(decoded)
	check(t, "scope digest", scope, err, wantScope)
	// Stored scope JSON is the bytes that were hashed: the same digest,
	// whitespace aside.
	scope, canon, err := ScopeDigest(json.RawMessage(`{"cidrs": ["192.0.2.0/24"], "hostnames": ["app.example.com"]}`))
	check(t, "scope digest of its stored JSON", scope, err, wantScope)
	if string(canon) != `{"cidrs":["192.0.2.0/24"],"hostnames":["app.example.com"]}` {
		t.Errorf("scope JSON = %s", canon)
	}
}

func check(t *testing.T, what, got string, err error, want string) {
	t.Helper()
	if err != nil || got != want {
		t.Errorf("%s = %q, %v; want %q", what, got, err, want)
	}
}

func TestSubjects(t *testing.T) {
	t.Parallel()
	from, until := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)), time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if a := NewAuthorization("d", " Acme ", &from, &until, "s"); a != (Authorization{DocumentSHA256: "d", ClientName: "Acme",
		ValidFrom: "2026-01-02T02:04:05Z", ValidUntil: "2026-02-01T00:00:00Z", ScopeSHA256: "s"}) {
		t.Errorf("authorization = %+v", a)
	}
	if a := NewAuthorization("d", "Acme", nil, nil, ""); a.ValidFrom != "" || a.ValidUntil != "" {
		t.Errorf("an open window = %+v", a)
	}
	if c := NewCheckpoint(3, 4, "q", " go ", " no "); c.AnswerSHA256 != TextDigest("go") || c.Choice != "no" || c.QuestionSHA256 != "q" {
		t.Errorf("checkpoint = %+v", c)
	}
	ap, err := NewApproval(5, "nmap", nil, "approve", "tool")
	if want, _ := ArgsDigest(map[string]any{}); err != nil || ap != (Approval{ApprovalID: 5, Tool: "nmap", ArgsSHA256: want, Decision: "approve", Deviation: "tool"}) {
		t.Errorf("approval = %+v, %v", ap, err)
	}
	if tr := NewTriage(6, 7, "fp", "open", "false_positive", " dup "); tr.NoteSHA256 != TextDigest("dup") || tr.To != "false_positive" {
		t.Errorf("triage = %+v", tr)
	}
	if ts := NewTerminalSend(8, "engagement-8", "ls -la"); ts != (TerminalSend{EngagementID: 8, Session: "engagement-8",
		LineSHA256: "1de700c29687cae34561545f50d3c8b3d9afe88e04cc11069f8a6dc6e4ce9464"}) {
		t.Errorf("terminal send = %+v", ts)
	}
}

func TestDigestRefusals(t *testing.T) {
	t.Parallel()
	unencodable := map[string]any{"f": func() {}}
	if _, err := ContentHash(1, 1, []byte(`{`), ""); err == nil {
		t.Error("hashed a document that is not JSON")
	}
	if _, err := ArgsDigest(unencodable); err == nil || !strings.Contains(err.Error(), "approval arguments") {
		t.Errorf("args digest = %v", err)
	}
	if _, err := NewApproval(1, "x", unencodable, "deny", ""); err == nil {
		t.Error("an approval over arguments that cannot be encoded")
	}
	if _, err := QuestionDigest("t", "q", unencodable, nil); err == nil {
		t.Error("a question digest over a context that cannot be encoded")
	}
	if _, _, err := ScopeDigest(unencodable); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Errorf("scope digest = %v", err)
	}
}

// A signature made before a key was revoked or compromised, or its operator
// disabled, stands; one made at or after does not.
func TestKeyStateAt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	before, after := at.Add(-time.Hour), at.Add(time.Hour)
	for name, c := range map[string]struct {
		state KeyState
		want  string
	}{
		"in good standing":            {KeyState{KeyID: "k"}, ""},
		"revoked later":               {KeyState{KeyID: "k", RevokedAt: &after}, ""},
		"revoked before":              {KeyState{KeyID: "k", RevokedAt: &before}, "after key k was revoked at 2026-01-01T11:00:00Z"},
		"revoked at the same instant": {KeyState{KeyID: "k", RevokedAt: &at}, "was revoked"},
		"compromised before":          {KeyState{KeyID: "k", CompromisedSince: &before}, "after key k was compromised (since 2026-01-01T11:00:00Z)"},
		"operator disabled before":    {KeyState{KeyID: "k", Operator: "alice", DisabledAt: &before}, "after operator alice was disabled"},
	} {
		err := c.state.At(at)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// An offline verifier imports this package: it may depend only on the
// standard library and canonical JSON, which itself depends on nothing else.
func TestImportsStayStandardLibrary(t *testing.T) {
	t.Parallel()
	for dir, allowed := range map[string]string{".": "tester-harness/internal/canonjson", "../canonjson": ""} {
		pkg, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("ImportDir(%s): %v", dir, err)
		}
		for _, path := range pkg.Imports {
			if path != allowed && (strings.Contains(path, ".") || strings.HasPrefix(path, "tester-harness/")) {
				t.Errorf("%s imports %q: the offline verifier must stay free of it", pkg.ImportPath, path)
			}
		}
	}
}
