package bounty

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func TestDraftRoE(t *testing.T) {
	imp, scope, err := Import(FormatNeutral, strings.NewReader(neutral))
	if err != nil {
		t.Fatal(err)
	}
	doc, narr, err := DraftRoE(imp, scope)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(doc)
	parsed, err := roe.Parse(raw)
	if err != nil {
		t.Fatalf("the draft is not a valid RoE: %v\n%s", err, raw)
	}
	var got sandbox.TargetScope
	if err := json.Unmarshal(parsed.Scope, &got); err != nil || !reflect.DeepEqual(got, scope) {
		t.Errorf("draft scope = %s, want the program's", parsed.Scope)
	}
	denied := map[string]bool{}
	for _, r := range parsed.Tools {
		if r.MatchType != intercept.MatchTool || r.Action != intercept.Deny || r.Reason == "" {
			t.Errorf("rule = %+v", r)
		}
		denied[r.Pattern] = true
	}
	if !denied["hping3"] || !denied["gophish"] || denied["hydra"] || denied["nuclei"] || len(parsed.Tools) != 13 {
		t.Errorf("a dos and social-engineering program denies %v", denied)
	}
	for _, want := range []string{
		"bug-bounty program Example Corp on example (https://bounty.example.org/example-corp)",
		"Program rules, as written:\n- Use your own accounts.",
		"excludes:\n- self-xss\n- missing security headers",
		"not enforced by the harness: test only as the program allows:\n- com.example.app (",
		"not denied by the harness: stay off them:\n- github.com/example/infra (",
	} {
		if !strings.Contains(narr, want) {
			t.Errorf("narrative lacks %q:\n%s", want, narr)
		}
	}
	if strings.Contains(narr, "no tool rule") {
		t.Errorf("every prohibition here has a rule:\n%s", narr)
	}

	// What no tool can hold is said, not dropped; scanning is asked, not denied.
	doc, narr, _ = DraftRoE(Imported{Program: Program{Prohibited: []string{ProhibitPhysical, ProhibitDataExfil, ProhibitAutomated}}}, scope)
	if !strings.Contains(narr, "program named by this authorization's client") ||
		!strings.Contains(narr, "keep to it by hand:\n- physical\n- data_exfiltration\n") {
		t.Errorf("narrative = %s", narr)
	}
	for _, r := range doc.Tools {
		if r.Action != intercept.Ask {
			t.Errorf("automated scanning rule = %+v, want ask", r)
		}
	}
}

// Every prohibition but those no tool can carry out has tool rules.
func TestProhibitedToolsCoverTheList(t *testing.T) {
	for _, x := range prohibitions {
		_, ok := prohibitedTools[x]
		if ok == (x == ProhibitPhysical || x == ProhibitDataExfil) {
			t.Errorf("%s has tool rules = %v", x, ok)
		}
	}
}
