package proof

import (
	"strings"
	"testing"
)

func TestEvaluateSessionOpened(t *testing.T) {
	p := Predicate{Kind: KindSessionOpened}

	for _, out := range []string{
		"[*] Meterpreter session 1 opened (10.0.0.1:4444 -> 10.0.0.5:49152)\n",
		"[*] Command shell session 2 opened\n",
		"[*] Powershell session 12 opened\n",
	} {
		res := Evaluate(p, out)
		if !res.Held {
			t.Errorf("session banner not recognised: %q (%s)", out, res.Reason)
		}
		if res.Excerpt == "" {
			t.Errorf("a held predicate produced no excerpt: %q", out)
		}
	}

	// The near-misses matter more than the hits. Each of these is output a
	// module really produces, and treating any of them as proof is how a report
	// ends up carrying a critical finding nobody verified.
	for _, out := range []string{
		"[-] Exploit aborted: the target may be patched\n",
		"[*] Started reverse TCP handler\n",
		"[*] Sending stage (200262 bytes)\n",
		"[+] Success!\n",
		"[*] Command completed with exit status 0\n",
		"session opened",
		"",
	} {
		if res := Evaluate(p, out); res.Held {
			t.Errorf("treated %q as proof of a session", out)
		}
	}
}

func TestEvaluateOutputContains(t *testing.T) {
	p := Predicate{Kind: KindOutputContains, Marker: "uid=0(root)"}

	res := Evaluate(p, "whoami\nuid=0(root) gid=0(root) groups=0(root)\n")
	if !res.Held {
		t.Fatalf("marker not found: %s", res.Reason)
	}
	if !strings.Contains(res.Excerpt, "uid=0(root)") {
		t.Errorf("excerpt does not contain the match: %q", res.Excerpt)
	}
	if res := Evaluate(p, "uid=33(www-data)\n"); res.Held {
		t.Error("a different uid satisfied the predicate")
	}
}

func TestEvaluateOutputMatches(t *testing.T) {
	p := Predicate{Kind: KindOutputMatches, Marker: `uid=\d+\(root\)`}
	if res := Evaluate(p, "uid=0(root)"); !res.Held {
		t.Errorf("pattern did not match: %s", res.Reason)
	}
	if res := Evaluate(p, "uid=1000(alice)"); res.Held {
		t.Error("pattern matched a non-root uid")
	}
}

// An undeclared predicate can never hold. Absence of a test is not a pass, and
// this is the rule that caps an exploratory attempt at inconclusive.
func TestDescribe(t *testing.T) {
	for p, want := range map[Predicate]string{
		{Kind: KindSessionOpened}:                      "a Metasploit session opens",
		{Kind: KindOutputContains, Marker: "uid=0"}:    `the output contains "uid=0"`,
		{Kind: KindOutputMatches, Marker: `root:.*:0`}: "the output matches /root:.*:0/",
		{}: "no success predicate was declared",
	} {
		if got := p.Describe(); got != want {
			t.Errorf("Describe(%+v) = %q, want %q", p, got, want)
		}
	}
}

func TestEvaluateUndeclaredNeverHolds(t *testing.T) {
	res := Evaluate(Predicate{}, "[*] Meterpreter session 1 opened\n[+] Success! uid=0(root)")
	if res.Held {
		t.Fatal("an undeclared predicate held against output that would have satisfied any real one")
	}
	if !strings.Contains(res.Reason, "no success predicate") {
		t.Errorf("the reason does not explain why: %q", res.Reason)
	}
}

// A pattern that will not compile fails closed. A predicate that cannot be
// evaluated is not a predicate that passed.
func TestEvaluateBadPatternFailsClosed(t *testing.T) {
	res := Evaluate(Predicate{Kind: KindOutputMatches, Marker: "([unclosed"}, "anything at all")
	if res.Held {
		t.Fatal("an uncompilable pattern was treated as proof")
	}
}

func TestValidate(t *testing.T) {
	ok := []Predicate{
		{},
		{Kind: KindSessionOpened},
		{Kind: KindOutputContains, Marker: "x"},
		{Kind: KindOutputMatches, Marker: `\d+`},
	}
	for _, p := range ok {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v should validate: %v", p, err)
		}
	}

	bad := []Predicate{
		{Kind: KindOutputContains},
		{Kind: KindOutputMatches},
		{Kind: KindOutputMatches, Marker: "([unclosed"},
		{Kind: "something_invented"},
	}
	for _, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%+v should not validate", p)
		}
	}
}

// The only default that exists. Inventing broader ones — exit zero means
// success, the word "success" appears — would manufacture proof out of noise.
func TestDefaultFor(t *testing.T) {
	if got := DefaultFor([]string{"meterpreter"}); got.Kind != KindSessionOpened {
		t.Errorf("a session-yielding module got %q", got.Kind)
	}
	if got := DefaultFor([]string{"meterpreter", "shell"}); !strings.Contains(got.Source, "meterpreter/shell") {
		t.Errorf("the default does not say where it came from: %q", got.Source)
	}
	if got := DefaultFor(nil); got.Declared() {
		t.Errorf("a module yielding no sessions got a default predicate: %+v", got)
	}
}

// Determinism: the same output and predicate always give the same verdict.
// Trivially true today, and asserted so it stays true if evaluation ever grows
// a heuristic.
func TestEvaluateIsDeterministic(t *testing.T) {
	p := Predicate{Kind: KindOutputContains, Marker: "uid=0(root)"}
	out := "uid=0(root) gid=0(root)"
	first := Evaluate(p, out)
	for range 50 {
		got := Evaluate(p, out)
		if got.Held != first.Held || got.Reason != first.Reason || got.Excerpt != first.Excerpt {
			t.Fatalf("evaluation is not deterministic:\n%+v\n%+v", first, got)
		}
	}
}
