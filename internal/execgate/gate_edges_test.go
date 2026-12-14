package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestDetectUnsafeShellQuotingAndEscapes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in     string
		unsafe bool
		reason string
	}{
		{`curl "https://$HOST/x"`, true, "shell expansion"},
		{"curl \"https://`id`.example.com\"", true, "backtick"},
		{"curl `id`.example.com", true, "backtick"},
		{`curl $HOST`, true, "expansion"},
		{`diff <(id) b`, true, "process substitution"},
		{`tee >(id)`, true, "process substitution"},
		{`echo \$HOME`, false, ""},
		{`echo '$HOME ` + "`id`" + `'`, false, ""},
		{`echo "a \" b"`, false, ""},
		{`cat a > out.txt`, false, ""},
		{`echo done\`, false, ""},
	}
	for _, tc := range cases {
		unsafe, reason := detectUnsafeShell(tc.in)
		if unsafe != tc.unsafe || !strings.Contains(reason, tc.reason) {
			t.Errorf("detectUnsafeShell(%q) = %v, %q; want %v containing %q", tc.in, unsafe, reason, tc.unsafe, tc.reason)
		}
	}
}

func TestTokenizeShellWordsEdges(t *testing.T) {
	t.Parallel()
	got := tokenizeShellWords(`curl -s "a b.example.com" 'x y'  ; echo \;z | nc 192.0.2.1 80 &`)
	want := []string{"curl", "-s", "a b.example.com", "x y", "echo", ";z", "nc", "192.0.2.1", "80"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("tokens = %q, want %q", got, want)
	}
	if got := tokenizeShellWords(`echo trailing\`); strings.Join(got, "|") != "echo|trailing" {
		t.Fatalf("trailing backslash: %q", got)
	}
}

func TestRoeRemedyNamesTheRule(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		sandbox.RuleForbiddenTool:        "prohibited",
		sandbox.RuleDenyTarget:           "explicitly excluded",
		sandbox.RuleTimeWindow:           "agreed window",
		sandbox.RuleRateLimit:            "request rate",
		RuleInterceptDeny:                "operator rule forbids",
		RuleInterceptUnavailable:         "could not be checked",
		sandbox.RuleOutOfScope:           "outside the active engagement's scope",
		sandbox.RuleOutOfAuthorization:   "only the client can extend",
		sandbox.RuleAuthorizationExpired: "has expired",
		RuleDeviationDenied:              "refuse this kind of off-script action",
		RuleDeviationBudgetExhausted:     "allow no more off-script actions",
		RuleDeviationUnavailable:         "could not be checked",
		"some-future-rule-name-xyz":      "outside the active engagement's scope",
	}
	for rule, want := range cases {
		if got := roeRemedy(rule); !strings.Contains(got, want) {
			t.Errorf("roeRemedy(%q) = %q, want it to contain %q", rule, got, want)
		}
	}
}

func TestMaskHelpersPassThroughWithoutRedactor(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, nil)
	e.SetRedactor(nil)
	argv := []string{"hydra", "-p", "secret"}
	if got := e.maskArgv("hydra", argv); strings.Join(got, " ") != "hydra -p secret" {
		t.Fatalf("maskArgv = %q", got)
	}
	if got := e.maskText("token abc"); got != "token abc" {
		t.Fatalf("maskText = %q", got)
	}
	args := map[string]any{"password": "secret"}
	if got := e.maskArgsMap("hydra", args); got["password"] != "secret" {
		t.Fatalf("maskArgsMap = %v", got)
	}
}
