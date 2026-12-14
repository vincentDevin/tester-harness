package priority

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed default.yaml
var defaultPolicyYAML []byte

var defaultPolicy = mustParsePolicy(defaultPolicyYAML)

// Default returns the built-in policy.
func Default() *Policy { return defaultPolicy }

// Decide decides in against the built-in policy.
func Decide(in Inputs) Decision { return defaultPolicy.Decide(in) }

// ErrInvalidPolicy wraps every reason a policy document is refused.
var ErrInvalidPolicy = errors.New("invalid priority policy")

// Policy is a validated decision table: one outcome for every combination of
// known input values, and the value each Unknown input is read as.
type Policy struct {
	id           string
	reading      Inputs
	table        map[Inputs]Outcome
	exploitation ExploitationPolicy
	digest       string
}

// ExploitationPolicy says when stale exploitation snapshots stop being
// trusted and when an EPSS score lifts an unexploited finding to poc.
type ExploitationPolicy struct {
	EPSSScore      float64 `json:"epss_score" yaml:"epss_score"`
	EPSSPercentile float64 `json:"epss_percentile" yaml:"epss_percentile"`
	EPSSMaxAgeDays int     `json:"epss_max_age_days" yaml:"epss_max_age_days"`
	KEVMaxAgeDays  int     `json:"kev_max_age_days" yaml:"kev_max_age_days"`
}

// Exploitation returns the policy's exploitation thresholds.
func (p *Policy) Exploitation() ExploitationPolicy { return p.exploitation }

// EPSSPromotes reports whether an EPSS reading is at or above either
// threshold and so lifts an otherwise unexploited finding to poc.
func (p ExploitationPolicy) EPSSPromotes(score, percentile float64) bool {
	return score >= p.EPSSScore || percentile >= p.EPSSPercentile
}

// ID identifies the policy on every decision it makes, as name@version.
func (p *Policy) ID() string { return p.id }

// Digest is a hex SHA-256 over what the policy decides: its name, version,
// unknown readings and rows. Comments and layout do not change it.
func (p *Policy) Digest() string { return p.digest }

// Decide maps in to an outcome. It is pure: the same inputs always yield the
// same decision.
func (p *Policy) Decide(in Inputs) Decision {
	in = in.normalize()
	rule := in.resolve(p.reading)
	return Decision{Outcome: p.table[rule], Inputs: in, Rule: rule, Policy: p.id}
}

// document is the YAML form of a policy. Each row is
// [exploitation, automatable, impact, asset, outcome].
type document struct {
	Name         string             `yaml:"name"`
	Version      int                `yaml:"version"`
	Unknown      Inputs             `yaml:"unknown"`
	Exploitation ExploitationPolicy `yaml:"exploitation"`
	Rows         [][]string         `yaml:"rows"`
}

var policyName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ParsePolicy reads and validates a policy document. Unknown keys are refused,
// so a misspelt key is an error rather than a silently missing clause. The
// table must be complete (one row per combination of known values), free of
// duplicates and monotone: raising any one input never lowers the outcome.
func ParsePolicy(doc []byte) (*Policy, error) {
	var d document
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	dec.KnownFields(true)
	if err := dec.Decode(&d); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, invalid("empty document")
		}
		return nil, invalid("%v", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, invalid("more than one YAML document")
	}

	if !policyName.MatchString(d.Name) {
		return nil, invalid("name %q must be 1-64 of a-z 0-9 . _ - and start with a letter or digit", d.Name)
	}
	if d.Version < 1 {
		return nil, invalid("version must be 1 or more")
	}
	if err := checkReading(d.Unknown); err != nil {
		return nil, err
	}
	exploitation := d.Exploitation
	if err := checkExploitation(exploitation); err != nil {
		return nil, err
	}

	table := make(map[Inputs]Outcome, len(everyRow))
	for i, cells := range d.Rows {
		row, out, err := parseRow(cells)
		if err != nil {
			return nil, invalid("row %d: %v", i+1, err)
		}
		if _, dup := table[row]; dup {
			return nil, invalid("row %d: %s is listed twice", i+1, row)
		}
		table[row] = out
	}
	var missing []string
	for _, row := range everyRow {
		if _, ok := table[row]; !ok {
			missing = append(missing, row.String())
		}
	}
	if len(missing) > 0 {
		return nil, invalid("%d of %d rows missing: %s", len(missing), len(everyRow), summarize(missing))
	}
	for _, row := range everyRow {
		for _, up := range row.raised() {
			if table[up].Rank() < table[row].Rank() {
				return nil, invalid("not monotone: %s is %s but %s is only %s", row, table[row], up, table[up])
			}
		}
	}

	return &Policy{
		id:           fmt.Sprintf("%s@%d", d.Name, d.Version),
		reading:      d.Unknown,
		table:        table,
		exploitation: exploitation,
		digest:       digest(d.Name, d.Version, d.Unknown, table, exploitation),
	}, nil
}

func mustParsePolicy(doc []byte) *Policy {
	p, err := ParsePolicy(doc)
	if err != nil {
		panic("priority: built-in policy: " + err.Error())
	}
	return p
}

// checkReading requires every unknown reading to be a known value below its
// dimension's highest, so an absent signal never reads as the worst case.
func checkReading(r Inputs) error {
	errs := []error{
		checkReadingValue(dimensions[0], r.Exploitation, exploitationValues),
		checkReadingValue(dimensions[1], r.Automatable, automatableValues),
		checkReadingValue(dimensions[2], r.Impact, impactValues),
		checkReadingValue(dimensions[3], r.Asset, assetValues),
	}
	return errors.Join(errs...)
}

// checkExploitation requires probabilities in [0,1] and a maximum age of at
// least one day, so a snapshot is never judged stale before it is a day old.
func checkExploitation(e ExploitationPolicy) error {
	var errs []error
	if e.EPSSScore < 0 || e.EPSSScore > 1 {
		errs = append(errs, invalid("exploitation.epss.score must be in [0,1], got %g", e.EPSSScore))
	}
	if e.EPSSPercentile < 0 || e.EPSSPercentile > 1 {
		errs = append(errs, invalid("exploitation.epss.percentile must be in [0,1], got %g", e.EPSSPercentile))
	}
	if e.EPSSMaxAgeDays < 1 {
		errs = append(errs, invalid("exploitation.epss.max_age_days must be 1 or more, got %d", e.EPSSMaxAgeDays))
	}
	if e.KEVMaxAgeDays < 1 {
		errs = append(errs, invalid("exploitation.kev.max_age_days must be 1 or more, got %d", e.KEVMaxAgeDays))
	}
	return errors.Join(errs...)
}

func checkReadingValue[T ~string](dim string, v T, values []T) error {
	switch {
	case !slices.Contains(values, v):
		return invalid("unknown.%s must be one of %s, got %q", dim, list(values), v)
	case v == values[len(values)-1]:
		return invalid("unknown.%s may not read as %s, the highest value", dim, v)
	}
	return nil
}

func parseRow(cells []string) (Inputs, Outcome, error) {
	if len(cells) != len(dimensions)+1 {
		return Inputs{}, "", fmt.Errorf("want %d cells (%s, outcome), got %d", len(dimensions)+1, strings.Join(dimensions[:], ", "), len(cells))
	}
	row := Inputs{
		Exploitation: Exploitation(cells[0]),
		Automatable:  Automatable(cells[1]),
		Impact:       Impact(cells[2]),
		Asset:        Asset(cells[3]),
	}
	if !row.known() {
		return Inputs{}, "", fmt.Errorf("%s is not a combination of known values", row)
	}
	out := Outcome(cells[4])
	if out.Rank() == 0 {
		return Inputs{}, "", fmt.Errorf("outcome must be one of %s, got %q", list(outcomeValues), out)
	}
	return row, out, nil
}

func digest(name string, version int, reading Inputs, table map[Inputs]Outcome, exploitation ExploitationPolicy) string {
	h := sha256.New()
	fmt.Fprintf(h, "name %s\nversion %d\nunknown %s\n", name, version, reading)
	fmt.Fprintf(h, "exploitation epss-score %g epss-percentile %g epss-max-age-days %d kev-max-age-days %d\n",
		exploitation.EPSSScore, exploitation.EPSSPercentile, exploitation.EPSSMaxAgeDays, exploitation.KEVMaxAgeDays)
	for _, row := range everyRow {
		fmt.Fprintf(h, "%s %s\n", row, table[row])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPolicy, fmt.Sprintf(format, args...))
}

func list[T ~string](values []T) string {
	s := make([]string, len(values))
	for i, v := range values {
		s[i] = string(v)
	}
	return strings.Join(s, ", ")
}

func summarize(rows []string) string {
	const show = 3
	if len(rows) <= show {
		return strings.Join(rows, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(rows[:show], ", "), len(rows)-show)
}
