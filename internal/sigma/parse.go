package sigma

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxCondDepth bounds condition-parser recursion so a crafted rule cannot blow
// the stack.
const maxCondDepth = 128

type rawRule struct {
	Title       string               `yaml:"title"`
	ID          string               `yaml:"id"`
	Status      string               `yaml:"status"`
	Level       string               `yaml:"level"`
	Description string               `yaml:"description"`
	Tags        []string             `yaml:"tags"`
	LogSource   rawLogSource         `yaml:"logsource"`
	Detection   map[string]yaml.Node `yaml:"detection"`
	Correlation yaml.Node            `yaml:"correlation"`
}

type rawLogSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// Parse reads one Sigma rule from YAML. It fails only on a rule it cannot read
// structurally (bad YAML, no detection, no condition, an unparsable condition);
// a rule that parses but falls outside the evaluable subset is reported by
// [Supported], not here, so a batch is never aborted by one out-of-subset rule.
func Parse(data []byte) (Rule, error) {
	var raw rawRule
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return Rule{}, fmt.Errorf("sigma: parse rule: %w", err)
	}
	r := Rule{
		Title: raw.Title, ID: raw.ID, Status: raw.Status, Level: raw.Level,
		Description: raw.Description, Tags: raw.Tags,
		LogSource:   LogSource{Category: raw.LogSource.Category, Product: raw.LogSource.Product, Service: raw.LogSource.Service},
		correlation: !raw.Correlation.IsZero(),
	}
	if len(raw.Detection) == 0 {
		// A correlation rule legitimately carries no detection; Supported
		// reports it. Any other rule with no detection is malformed.
		if r.correlation {
			return r, nil
		}
		return Rule{}, errors.New("sigma: rule has no detection block")
	}
	condNode, ok := raw.Detection["condition"]
	if !ok {
		return Rule{}, errors.New("sigma: detection has no condition")
	}
	if err := condNode.Decode(&r.conditionText); err != nil {
		return Rule{}, fmt.Errorf("sigma: condition is not a string: %w", err)
	}
	r.Selections = make(map[string]Selection, len(raw.Detection)-1)
	for name, node := range raw.Detection {
		if name == "condition" {
			continue
		}
		sel, err := parseSelection(node)
		if err != nil {
			return Rule{}, fmt.Errorf("sigma: selection %q: %w", name, err)
		}
		r.Selections[name] = sel
	}
	search, agg := splitAggregation(r.conditionText)
	r.aggregation = agg
	expr, err := parseCondition(search)
	if err != nil {
		return Rule{}, fmt.Errorf("sigma: condition %q: %w", r.conditionText, err)
	}
	r.Condition = expr
	return r, nil
}

// splitAggregation separates a condition's search expression from any
// aggregation or near clause after the first pipe, reporting whether one was
// present.
func splitAggregation(cond string) (search string, aggregation bool) {
	if left, _, found := strings.Cut(cond, "|"); found {
		return strings.TrimSpace(left), true
	}
	return strings.TrimSpace(cond), false
}

func parseSelection(node yaml.Node) (Selection, error) {
	switch node.Kind {
	case yaml.MappingNode:
		fm, err := parseFieldMap(node)
		if err != nil {
			return Selection{}, err
		}
		return Selection{Maps: []FieldMap{fm}}, nil
	case yaml.SequenceNode:
		var maps []FieldMap
		for _, item := range node.Content {
			if item.Kind != yaml.MappingNode {
				// A bare keyword/value list (full-text match) is outside the
				// field-map subset; report it rather than failing the parse.
				return Selection{Unsupported: "keyword-list selection (not a field map)"}, nil
			}
			fm, err := parseFieldMap(*item)
			if err != nil {
				return Selection{}, err
			}
			maps = append(maps, fm)
		}
		return Selection{Maps: maps}, nil
	default:
		return Selection{}, fmt.Errorf("a selection must be a map or a list of maps, got %s", kindName(node.Kind))
	}
}

func parseFieldMap(node yaml.Node) (FieldMap, error) {
	if len(node.Content)%2 != 0 {
		return nil, errors.New("malformed field map")
	}
	fm := make(FieldMap, 0, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		val := node.Content[i+1]
		field, modifiers := splitFieldKey(key)
		values, err := scalarValues(val)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", field, err)
		}
		m := FieldMatcher{Field: field, Values: values}
		for _, mod := range modifiers {
			if mod == "all" {
				m.All = true
				continue
			}
			m.Modifiers = append(m.Modifiers, mod)
		}
		fm = append(fm, m)
	}
	return fm, nil
}

// splitFieldKey splits a field key like "CommandLine|contains|all" into its
// field name and modifiers, lowercasing the modifiers.
func splitFieldKey(key string) (field string, modifiers []string) {
	parts := strings.Split(key, "|")
	field = parts[0]
	for _, m := range parts[1:] {
		modifiers = append(modifiers, strings.ToLower(strings.TrimSpace(m)))
	}
	return field, modifiers
}

// scalarValues reads a field value, which is a scalar or a list of scalars. A
// null scalar reads as the empty string.
func scalarValues(node *yaml.Node) ([]string, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		return []string{node.Value}, nil
	case yaml.SequenceNode:
		out := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return nil, errors.New("a value list must hold scalars")
			}
			out = append(out, item.Value)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("value must be a scalar or a list of scalars, got %s", kindName(node.Kind))
	}
}

func kindName(k yaml.Kind) string {
	switch k {
	case yaml.MappingNode:
		return "a map"
	case yaml.SequenceNode:
		return "a list"
	case yaml.ScalarNode:
		return "a scalar"
	default:
		return "an unexpected node"
	}
}

var techniqueTag = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// ParseTags returns the ATT&CK technique ids a rule's tags name, normalized
// (attack.t1059.001 → T1059.001), de-duplicated, in order. Tags that are not
// technique ids (tactics, groups, software) are skipped.
func ParseTags(tags []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range tags {
		rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(t)), "attack.t")
		if !ok {
			continue
		}
		id := "T" + strings.ToUpper(rest)
		if techniqueTag.MatchString(id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
