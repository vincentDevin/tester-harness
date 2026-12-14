// Package retest re-verifies an engagement's findings by re-running each
// one's confirming check. A finding is fixed only when its check ran against
// a target that answered and its predicate no longer held.
package retest

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tester-harness/internal/proof"
)

// Where a recipe came from.
const (
	SourceExploit = "exploit"
	SourceAgent   = "agent"
)

const maxSteps = 10

// Recipe is a finding's stored, re-runnable confirming check. Its predicate
// holds while the target is still vulnerable; its answered check holds when
// the target responded at all, so a target that is down is never read as
// fixed. Secrets are never stored: NeedsSecrets names the arguments whose
// values the retest supplies when it runs.
type Recipe struct {
	Steps        []Step          `json:"steps"`
	Predicate    proof.Predicate `json:"predicate"`
	Answered     Check           `json:"answered"`
	NeedsSecrets []string        `json:"needs_secrets,omitempty"`
	// Sandbox is the named sandbox the original check ran in, if any.
	Sandbox string `json:"sandbox,omitempty"`
}

// Step is one tool call.
type Step struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

// Check is tool calls and the predicate their output must meet.
type Check struct {
	Steps     []Step          `json:"steps"`
	Predicate proof.Predicate `json:"predicate"`
}

// Validate refuses a recipe that could not decide anything.
func (r Recipe) Validate() error {
	if err := validSteps("recipe", r.Steps); err != nil {
		return err
	}
	if !r.Predicate.Declared() {
		return errors.New("retest: a recipe needs a predicate that holds while the target is still vulnerable")
	}
	if err := r.Predicate.Validate(); err != nil {
		return fmt.Errorf("retest: %w", err)
	}
	if err := validSteps("answered check", r.Answered.Steps); err != nil {
		return err
	}
	if !r.Answered.Predicate.Declared() {
		return errors.New("retest: the answered check needs a predicate that holds when the target responds")
	}
	if err := r.Answered.Predicate.Validate(); err != nil {
		return fmt.Errorf("retest: the answered check: %w", err)
	}
	return nil
}

func validSteps(what string, steps []Step) error {
	switch {
	case len(steps) == 0:
		return fmt.Errorf("retest: a %s needs at least one step", what)
	case len(steps) > maxSteps:
		return fmt.Errorf("retest: a %s has at most %d steps", what, maxSteps)
	}
	for i, s := range steps {
		if strings.TrimSpace(s.Tool) == "" {
			return fmt.Errorf("retest: %s step %d names no tool", what, i+1)
		}
	}
	return nil
}

// Tools lists every tool the recipe calls, once each, sorted.
func (r Recipe) Tools() []string {
	seen := map[string]bool{}
	for _, s := range append(append([]Step{}, r.Steps...), r.Answered.Steps...) {
		seen[s.Tool] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Targets lists every string argument of every step: what the scope gate
// reads to decide whether the recipe may run.
func (r Recipe) Targets() []string {
	var out []string
	for _, s := range append(append([]Step{}, r.Steps...), r.Answered.Steps...) {
		keys := make([]string, 0, len(s.Args))
		for k := range s.Args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v, ok := s.Args[k].(string); ok && v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// Parse reads a recipe from JSON, refusing unknown fields.
func Parse(raw []byte) (Recipe, error) {
	var r Recipe
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Recipe{}, fmt.Errorf("retest: the recipe: %w", err)
	}
	return r, r.Validate()
}

// The option names Metasploit modules take the target host and port by.
var (
	hostOptions = []string{"RHOSTS", "RHOST"}
	portOption  = "RPORT"
)

// FromExploit derives the recipe of an exploit that proved a finding: the
// module with its options and the predicate that held. Options whose values
// were masked become NeedsSecrets. The answered check probes the module's
// target port, or, without one, whether the host answers at all.
func FromExploit(module, target string, options map[string]any, masked []string, predicate proof.Predicate, sandbox string) (Recipe, error) {
	host := target
	for _, k := range hostOptions {
		if v, ok := options[k].(string); ok && strings.TrimSpace(v) != "" {
			host = strings.TrimSpace(v)
			break
		}
	}
	answered := Check{
		Steps:     []Step{{Tool: "nmap", Args: map[string]any{"target": host, "scan_type": "-sn"}}},
		Predicate: proof.Predicate{Kind: proof.KindOutputContains, Marker: "Host is up"},
	}
	if port := portOf(options[portOption]); port != "" {
		answered = Check{
			Steps:     []Step{{Tool: "nmap", Args: map[string]any{"target": host, "ports": port}}},
			Predicate: proof.Predicate{Kind: proof.KindOutputMatches, Marker: `\b` + port + `/tcp\s+open\b`},
		}
	}
	r := Recipe{
		Steps:        []Step{{Tool: "run_exploit", Args: map[string]any{"technique": module, "target": target, "options": options}}},
		Predicate:    predicate,
		Answered:     answered,
		NeedsSecrets: append([]string(nil), masked...),
		Sandbox:      sandbox,
	}
	sort.Strings(r.NeedsSecrets)
	return r, r.Validate()
}

var portRE = regexp.MustCompile(`^[0-9]{1,5}$`)

// portOf reads a port option, given as a number or a string.
func portOf(v any) string {
	var s string
	switch p := v.(type) {
	case float64:
		s = strconv.Itoa(int(p))
	case int:
		s = strconv.Itoa(p)
	case string:
		s = strings.TrimSpace(p)
	}
	if !portRE.MatchString(s) {
		return ""
	}
	if n, _ := strconv.Atoi(s); n < 1 || n > 65535 {
		return ""
	}
	return s
}
