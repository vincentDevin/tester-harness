// Package detgen generates detection rules from observed evidence. Given the
// events of a technique (the positive set) and the engagement's ordinary
// traffic (the negative set, plus any near-miss events of a beacon technique),
// it renders a Sigma rule that fires on every positive and stays quiet on the
// rest, or reports that no distinguishing feature survives.
//
// Generation is deterministic: the same evidence in yields a byte-identical
// rule out. There is no model and no judgement — feature selection is a stated
// algorithm:
//
//   - tokenise each considered field of every event;
//   - keep the tokens common to every positive event (this drops per-run
//     markers, session ids and timestamps, which differ between runs);
//   - discard any token that also occurs in the negative or near-miss set (the
//     engagement's own addresses and ordinary recon traffic);
//   - of the remaining candidates, choose the smallest set whose rendered rule
//     validates — matches every positive and none of the negative or near-miss
//     events — trying single tokens first in lexicographic order, then the
//     conjunction of all candidates. An honest null beats a rule that fires on
//     everything, so when nothing distinguishes, no rule is produced.
//
// The rendered body is parsed back and evaluated with the Sigma-subset
// evaluator, so the validation counts describe exactly the stored rule.
package detgen

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"tester-harness/internal/sigma"
)

// FormatSigma is the baseline rule format.
const FormatSigma = "sigma"

// Feature is one (field, token) pair selected from the positive evidence.
type Feature struct {
	Field string
	Token string
}

// Input is the evidence for one technique. Fields lists the event fields to
// consider, in the order a rule should render them; a field absent from an
// event contributes no tokens for that event.
type Input struct {
	Technique string
	Category  string // Sigma logsource category: webserver, dns, process_creation, file_event
	Fields    []string
	Positive  []sigma.Event
	Negative  []sigma.Event
	NearMiss  []sigma.Event
	// Exclude lists values a rule may never key on — per-run markers, session
	// ids and the like — even if they survive feature selection. Each is
	// tokenised the same way as a field value, and the resulting tokens are
	// dropped from the candidate set. This guards the per-run-marker invariant
	// even when only one positive run is available (where the common-to-every-
	// run rule would not drop the marker on its own).
	Exclude []string
}

// Validation records how a rendered rule scored against the evidence.
type Validation struct {
	Positive        int `json:"positive"`
	MatchedPositive int `json:"matched_positive"`
	Negative        int `json:"negative"`
	MatchedNegative int `json:"matched_negative"`
	NearMiss        int `json:"near_miss"`
	MatchedNearMiss int `json:"matched_near_miss"`
}

// ok reports whether the rule fired on every positive and stayed quiet on the
// negative and near-miss sets.
func (v Validation) ok() bool {
	return v.MatchedPositive == v.Positive && v.MatchedNegative == 0 && v.MatchedNearMiss == 0
}

// Rule is a generated detection rule plus the evidence that justifies it.
type Rule struct {
	Title      string
	Format     string
	Body       string
	BodySHA256 string
	Techniques []string
	Features   []Feature
	Validation Validation
}

// Result is the outcome of generation. OK is true when Rule validated; when it
// is false Reason explains why (no distinguishing feature, or the best attempt
// still matched baseline traffic), and Rule holds the rejected attempt when one
// was rendered.
type Result struct {
	OK     bool
	Reason string
	Rule   Rule
}

// tokenRE splits a field value on any run of characters outside a token. Dots,
// hyphens and underscores stay inside tokens so dotted versions and hyphenated
// names (for example "wp-admin" or "1.5") render whole and distinctive.
var tokenRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// tokenize lowercases a value and splits it into distinct tokens of at least
// three characters, trimming leading and trailing punctuation.
func tokenize(v string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tokenRE.Split(strings.ToLower(v), -1) {
		t = strings.Trim(t, "._-")
		if len(t) < 3 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// features returns the set of (field, token) pairs an event contributes.
func features(ev sigma.Event, fields []string) map[Feature]bool {
	out := map[Feature]bool{}
	for _, f := range fields {
		v, ok := ev.Fields[f]
		if !ok {
			continue
		}
		for _, tok := range tokenize(v) {
			out[Feature{Field: f, Token: tok}] = true
		}
	}
	return out
}

// commonFeatures returns the features present in every event. On the positive
// set this is what drops per-run markers, which differ between runs.
func commonFeatures(events []sigma.Event, fields []string) map[Feature]bool {
	if len(events) == 0 {
		return map[Feature]bool{}
	}
	common := features(events[0], fields)
	for _, ev := range events[1:] {
		fs := features(ev, fields)
		for f := range common {
			if !fs[f] {
				delete(common, f)
			}
		}
	}
	return common
}

// unionFeatures returns every feature that occurs in any of the events.
func unionFeatures(events []sigma.Event, fields []string) map[Feature]bool {
	out := map[Feature]bool{}
	for _, ev := range events {
		for f := range features(ev, fields) {
			out[f] = true
		}
	}
	return out
}

func sortFeatures(fs []Feature) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Field != fs[j].Field {
			return fs[i].Field < fs[j].Field
		}
		return fs[i].Token < fs[j].Token
	})
}

// Generate runs feature selection and validation over the evidence.
func Generate(in Input) Result {
	if len(in.Positive) == 0 {
		return Result{Reason: "no positive evidence to generate from"}
	}
	common := commonFeatures(in.Positive, in.Fields)
	exclude := unionFeatures(in.Negative, in.Fields)
	for f := range unionFeatures(in.NearMiss, in.Fields) {
		exclude[f] = true
	}
	denyTokens := map[string]bool{}
	for _, v := range in.Exclude {
		for _, tok := range tokenize(v) {
			denyTokens[tok] = true
		}
	}
	var cands []Feature
	for f := range common {
		if !exclude[f] && !denyTokens[f.Token] {
			cands = append(cands, f)
		}
	}
	sortFeatures(cands)
	if len(cands) == 0 {
		return Result{Reason: "the behaviour is indistinguishable from the baseline traffic recorded"}
	}
	// Smallest validating set, ties lexicographic: each single candidate in
	// order, then the conjunction of all of them.
	for _, c := range cands {
		if r, ok := tryRule(in, []Feature{c}); ok {
			return Result{OK: true, Rule: r}
		}
	}
	r, ok := tryRule(in, cands)
	if ok {
		return Result{OK: true, Rule: r}
	}
	return Result{
		Reason: "no feature set matched every positive while excluding the baseline traffic",
		Rule:   r,
	}
}

// tryRule renders a rule for the given features, validates it and reports
// whether it passed. The rendered Rule (with its counts) is returned either
// way, so a failed attempt is still inspectable.
func tryRule(in Input, feats []Feature) (Rule, bool) {
	r := render(in, feats)
	v := validate(r.Body, in)
	r.Validation = v
	return r, v.ok()
}

// validate parses the rendered body and evaluates it against the evidence, so
// the counts describe exactly the stored rule. A body that fails to parse or
// compile counts as matching nothing.
func validate(body string, in Input) Validation {
	v := Validation{Positive: len(in.Positive), Negative: len(in.Negative), NearMiss: len(in.NearMiss)}
	rule, err := sigma.Parse([]byte(body))
	if err != nil {
		return v
	}
	cr, err := sigma.Compile(rule)
	if err != nil {
		return v
	}
	for _, ev := range in.Positive {
		if ok, _ := cr.Match(ev); ok {
			v.MatchedPositive++
		}
	}
	for _, ev := range in.Negative {
		if ok, _ := cr.Match(ev); ok {
			v.MatchedNegative++
		}
	}
	for _, ev := range in.NearMiss {
		if ok, _ := cr.Match(ev); ok {
			v.MatchedNearMiss++
		}
	}
	return v
}

// render produces the Sigma YAML for a feature set. Title and description name
// only the technique, the category and the field names — never a token value,
// which is target-derived and lives in the detection body. Features are grouped
// by field (fields AND together; tokens of one field AND via |all).
func render(in Input, feats []Feature) Rule {
	sortFeatures(feats)
	byField := map[string][]string{}
	var fieldOrder []string
	for _, f := range feats {
		if _, ok := byField[f.Field]; !ok {
			fieldOrder = append(fieldOrder, f.Field)
		}
		byField[f.Field] = append(byField[f.Field], f.Token)
	}
	sort.Strings(fieldOrder)

	var b strings.Builder
	fmt.Fprintf(&b, "title: %s\n", yamlDQ(fmt.Sprintf("tester-harness generated detection: %s (%s)", in.Technique, in.Category)))
	fmt.Fprintf(&b, "id: %s\n", deterministicID(in, feats))
	b.WriteString("status: experimental\n")
	fmt.Fprintf(&b, "description: %s\n", yamlDQ(fmt.Sprintf("Generated by tester-harness from observed %s evidence; keys on %s.", in.Technique, strings.Join(fieldOrder, ", "))))
	b.WriteString("author: tester-harness (generated)\n")
	b.WriteString("logsource:\n")
	fmt.Fprintf(&b, "    category: %s\n", in.Category)
	b.WriteString("detection:\n")
	b.WriteString("    sel:\n")
	for _, field := range fieldOrder {
		toks := byField[field]
		sort.Strings(toks)
		if len(toks) == 1 {
			fmt.Fprintf(&b, "        %s|contains: '%s'\n", field, toks[0])
			continue
		}
		fmt.Fprintf(&b, "        %s|contains|all:\n", field)
		for _, t := range toks {
			fmt.Fprintf(&b, "            - '%s'\n", t)
		}
	}
	b.WriteString("    condition: sel\n")
	tech := strings.ToLower(in.Technique)
	if tech != "" {
		b.WriteString("tags:\n")
		fmt.Fprintf(&b, "    - attack.%s\n", tech)
	}
	body := b.String()
	sum := sha256.Sum256([]byte(body))
	return Rule{
		Title:      fmt.Sprintf("tester-harness generated detection: %s (%s)", in.Technique, in.Category),
		Format:     FormatSigma,
		Body:       body,
		BodySHA256: hex.EncodeToString(sum[:]),
		Techniques: techniques(in.Technique),
		Features:   append([]Feature(nil), feats...),
	}
}

func techniques(t string) []string {
	if t == "" {
		return nil
	}
	return []string{t}
}

// deterministicID derives a stable UUID-shaped id from the technique, category
// and selected features, so the same evidence yields the same id.
func deterministicID(in Input, feats []Feature) string {
	var b strings.Builder
	b.WriteString(in.Technique)
	b.WriteByte('|')
	b.WriteString(in.Category)
	for _, f := range feats {
		b.WriteByte('|')
		b.WriteString(f.Field)
		b.WriteByte('=')
		b.WriteString(f.Token)
	}
	sum := sha256.Sum256([]byte(b.String()))
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// yamlDQ double-quotes a YAML scalar, escaping backslashes and double quotes,
// so a title or description with a colon parses as one scalar.
func yamlDQ(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
