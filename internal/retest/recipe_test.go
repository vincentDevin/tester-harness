package retest

import (
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/proof"
)

func validRecipe() Recipe {
	return Recipe{
		Steps:     []Step{{Tool: "redis-cli", Args: map[string]any{"host": "198.51.100.10", "command": "INFO", "port": 6379.0}}},
		Predicate: proof.Predicate{Kind: proof.KindOutputContains, Marker: "redis_version"},
		Answered: Check{Steps: []Step{{Tool: "nmap", Args: map[string]any{"target": "198.51.100.10", "ports": "6379"}}},
			Predicate: proof.Predicate{Kind: proof.KindOutputMatches, Marker: `6379/tcp\s+open`}},
	}
}

func TestRecipeValidate(t *testing.T) {
	t.Parallel()
	if err := validRecipe().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Recipe){
		"no steps":              func(r *Recipe) { r.Steps = nil },
		"too many steps":        func(r *Recipe) { r.Steps = make([]Step, maxSteps+1) },
		"a step with no tool":   func(r *Recipe) { r.Steps[0].Tool = " " },
		"no predicate":          func(r *Recipe) { r.Predicate = proof.Predicate{} },
		"a bad predicate":       func(r *Recipe) { r.Predicate = proof.Predicate{Kind: proof.KindOutputMatches, Marker: "("} },
		"no answered check":     func(r *Recipe) { r.Answered.Steps = nil },
		"no answered predicate": func(r *Recipe) { r.Answered.Predicate = proof.Predicate{} },
		"a bad answered check":  func(r *Recipe) { r.Answered.Predicate = proof.Predicate{Kind: "guess"} },
	} {
		r := validRecipe()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestRecipeParseToolsTargets(t *testing.T) {
	t.Parallel()
	r, err := Parse([]byte(`{"steps":[{"tool":"curl","args":{"url":"https://app.example.com/admin","verbose":true}}],
		"predicate":{"kind":"output_contains","marker":"Admin panel"},
		"answered":{"steps":[{"tool":"curl","args":{"url":"https://app.example.com/"}},{"tool":"nmap","args":{"target":"app.example.com"}}],
			"predicate":{"kind":"output_contains","marker":"HTTP/"}},"needs_secrets":["password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Tools(); !slices.Equal(got, []string{"curl", "nmap"}) {
		t.Errorf("tools = %v", got)
	}
	if got := r.Targets(); !slices.Equal(got, []string{"https://app.example.com/admin", "https://app.example.com/", "app.example.com"}) {
		t.Errorf("targets = %v", got)
	}
	for name, raw := range map[string]string{
		"not json":       `{`,
		"an extra field": `{"steps":[],"guess":1}`,
		"no steps":       `{"predicate":{"kind":"output_contains","marker":"x"}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// A proven exploit's recipe re-runs the module, keeps its secrets out, and
// checks that the target's port answers first.
func TestFromExploit(t *testing.T) {
	t.Parallel()
	held := proof.Predicate{Kind: proof.KindSessionOpened}
	r, err := FromExploit("exploit/multi/http/example", "app.example.com",
		map[string]any{"RHOSTS": "198.51.100.10", "RPORT": 8080.0, "PASSWORD": "[REDACTED]"}, []string{"PASSWORD"}, held, "external")
	if err != nil {
		t.Fatal(err)
	}
	step := r.Steps[0]
	if step.Tool != "run_exploit" || step.Args["technique"] != "exploit/multi/http/example" || step.Args["target"] != "app.example.com" ||
		r.Predicate != held || r.Sandbox != "external" || !slices.Equal(r.NeedsSecrets, []string{"PASSWORD"}) {
		t.Errorf("recipe = %+v", r)
	}
	probe := r.Answered.Steps[0]
	if probe.Tool != "nmap" || probe.Args["target"] != "198.51.100.10" || probe.Args["ports"] != "8080" ||
		!strings.Contains(r.Answered.Predicate.Marker, "8080/tcp") {
		t.Errorf("answered = %+v", r.Answered)
	}

	// Without a port the host answering is the check; a bad port is no port.
	for _, port := range []any{nil, "http", 70000.0, "0", "-1"} {
		opts := map[string]any{}
		if port != nil {
			opts["RPORT"] = port
		}
		r, err := FromExploit("exploit/x", "app.example.com", opts, nil, held, "")
		if err != nil || r.Answered.Steps[0].Args["scan_type"] != "-sn" || r.Answered.Steps[0].Args["target"] != "app.example.com" {
			t.Errorf("port %v: %+v, %v", port, r.Answered, err)
		}
	}
	if r, _ := FromExploit("exploit/x", "t", map[string]any{"RPORT": "443", "RHOST": "203.0.113.5"}, nil, held, ""); r.Answered.Steps[0].Args["ports"] != "443" ||
		r.Answered.Steps[0].Args["target"] != "203.0.113.5" {
		t.Errorf("a string port and RHOST = %+v", r.Answered)
	}
	if _, err := FromExploit("exploit/x", "t", nil, nil, proof.Predicate{}, ""); err == nil {
		t.Error("an exploit with no predicate cannot make a recipe")
	}
	if portOf(int(22)) != "22" {
		t.Error("an int port")
	}
}
