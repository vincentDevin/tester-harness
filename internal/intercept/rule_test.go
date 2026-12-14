package intercept

import (
	"errors"
	"strings"
	"testing"
)

func validRule() Rule {
	return Rule{Name: "r", Priority: 100, MatchType: MatchTool, Pattern: "nmap", Action: Allow}
}

func TestRuleValidate(t *testing.T) {
	neg, zero, pos := int64(-1), int64(0), int64(7)
	cases := []struct {
		name   string
		mutate func(*Rule)
		want   string // "" = valid
	}{
		{"valid", func(*Rule) {}, ""},
		{"engagement scoped", func(r *Rule) { r.EngagementID = &pos }, ""},
		{"priority bounds", func(r *Rule) { r.Priority = MaxPriority }, ""},
		{"empty name", func(r *Rule) { r.Name = "  " }, "name"},
		{"long name", func(r *Rule) { r.Name = strings.Repeat("n", maxNameLen+1) }, "name"},
		{"negative priority", func(r *Rule) { r.Priority = -1 }, "priority"},
		{"priority too high", func(r *Rule) { r.Priority = MaxPriority + 1 }, "priority"},
		{"unknown action", func(r *Rule) { r.Action = "block" }, "action"},
		{"empty action", func(r *Rule) { r.Action = "" }, "action"},
		{"long reason", func(r *Rule) { r.Reason = strings.Repeat("r", maxReasonLen+1) }, "reason"},
		{"negative engagement", func(r *Rule) { r.EngagementID = &neg }, "engagement_id"},
		{"zero engagement", func(r *Rule) { r.EngagementID = &zero }, "engagement_id"},
		{"unknown match type", func(r *Rule) { r.MatchType = "glob" }, "match_type"},
		{"bad pattern", func(r *Rule) { r.Pattern = "" }, "tool pattern"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validRule()
			tc.mutate(&r)
			err := r.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate = %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestValidatePattern(t *testing.T) {
	cases := []struct {
		mt      MatchType
		pattern string
		ok      bool
	}{
		{MatchTool, "nmap", true},
		{MatchTool, "msf*", true},
		{MatchTool, "tool-[ab]", true},
		{MatchTool, "", false},
		{MatchTool, "a b", false},
		{MatchTool, "[", false},
		{MatchTool, "x[", false},
		{MatchTool, strings.Repeat("t", maxGlobLen+1), false},

		{MatchArgv, `["nmap"]`, true},
		{MatchArgv, `["git","push"]`, true},
		{MatchArgv, `["docker","compose","up"]`, true},
		{MatchArgv, `[]`, false},
		{MatchArgv, `"nmap"`, false},
		{MatchArgv, `nmap`, false},
		{MatchArgv, `["nmap",""]`, false},
		{MatchArgv, `["sqlmap","--os-shell"]`, false},
		{MatchArgv, `["/usr/bin/nmap"]`, false},
		{MatchArgv, `["git","origin/main"]`, true},
		{MatchArgv, `["nmap -sV"]`, false},
		{MatchArgv, `["a;b"]`, false},
		{MatchArgv, `["a|b"]`, false},
		{MatchArgv, `["$HOME"]`, false},
		{MatchArgv, `["a*"]`, false},
		{MatchArgv, `["it's"]`, false},
		{MatchArgv, `["a","b","c","d","e","f","g","h","i"]`, false},
		{MatchArgv, `["` + strings.Repeat("a", maxTokenLen+1) + `"]`, false},

		{MatchRegex, `\bsqlmap\b.*--os-shell`, true},
		{MatchRegex, `(?i)drop\s+table`, true},
		{MatchRegex, ``, false},
		{MatchRegex, `(`, false},
		{MatchRegex, `(?<=x)y`, false},
		{MatchRegex, strings.Repeat("a", maxRegexLen+1), false},

		{"glob", "x", false},
	}
	for _, tc := range cases {
		err := ValidatePattern(tc.mt, tc.pattern)
		if (err == nil) != tc.ok {
			t.Errorf("ValidatePattern(%s, %q) = %v, want ok=%v", tc.mt, tc.pattern, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidatePattern(%s, %q) error %v does not wrap ErrInvalid", tc.mt, tc.pattern, err)
		}
	}
}

func TestParseArgvPatternTokens(t *testing.T) {
	got, err := ParseArgvPattern(`["git","push"]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "git" || got[1] != "push" {
		t.Errorf("tokens = %q, want [git push]", got)
	}
}

func TestCompileRegex(t *testing.T) {
	re, err := CompileRegex(`--os-shell\b`)
	if err != nil {
		t.Fatal(err)
	}
	if !re.MatchString("sqlmap -u http://198.51.100.10/?id=1 --os-shell") {
		t.Error("compiled regex does not search the command line")
	}
}
