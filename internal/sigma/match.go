package sigma

import (
	"fmt"
	"sort"
	"strings"
)

// Event is one piece of recorded evidence as a Sigma rule sees it: a flat set
// of fields and the logsource it belongs to. Field lookups are exact; a rule
// field with no event field reads as empty.
type Event struct {
	LogSource LogSource
	Fields    map[string]string
}

// MatchedSelection names a selection that matched and the fields of the map
// that satisfied it, so a fired rule is explainable.
type MatchedSelection struct {
	Name   string
	Fields []string
}

// CompiledRule is a rule prepared for repeated evaluation: its regexes,
// wildcards and CIDRs are compiled once, so matching it over many events does
// no per-event parsing. Build it with [Compile].
type CompiledRule struct {
	logsource  LogSource
	condition  Expr
	selections map[string]compiledSelection
}

type compiledSelection struct {
	maps []compiledMap
}

type compiledMap struct {
	matchers []compiledFieldMatcher
}

type compiledFieldMatcher struct {
	field  string
	all    bool
	values []valueMatcher
}

// Compile prepares a rule for matching. It returns an error for a rule outside
// the evaluable subset (see [Supported]) or one whose values will not compile
// (a bad regex, a bad CIDR); a caller records such a rule as unsupported with
// the reason rather than letting it abort a batch.
func Compile(rule Rule) (CompiledRule, error) {
	if err := Supported(rule); err != nil {
		return CompiledRule{}, err
	}
	cr := CompiledRule{
		logsource:  rule.LogSource,
		condition:  rule.Condition,
		selections: make(map[string]compiledSelection, len(rule.Selections)),
	}
	for name, sel := range rule.Selections {
		var cs compiledSelection
		for _, fm := range sel.Maps {
			var cm compiledMap
			for _, m := range fm {
				cfm := compiledFieldMatcher{field: m.Field, all: m.All}
				for _, v := range m.Values {
					vm, err := compileValue(m.Modifiers, v)
					if err != nil {
						return CompiledRule{}, fmt.Errorf("sigma: selection %q field %q: %w", name, m.Field, err)
					}
					cfm.values = append(cfm.values, vm)
				}
				cm.matchers = append(cm.matchers, cfm)
			}
			cs.maps = append(cs.maps, cm)
		}
		cr.selections[name] = cs
	}
	return cr, nil
}

// Match compiles rule and evaluates it against event. For matching many events
// against the same rule, or a pack of rules, compile once with [Compile] and
// call [CompiledRule.Match]; this is the one-shot convenience.
func Match(rule Rule, event Event) (bool, []MatchedSelection, error) {
	cr, err := Compile(rule)
	if err != nil {
		return false, nil, err
	}
	matched, sels := cr.Match(event)
	return matched, sels, nil
}

// Match reports whether the rule fires on event, and which selections matched.
// A rule whose logsource does not match the event never fires.
func (cr CompiledRule) Match(event Event) (bool, []MatchedSelection) {
	if !logsourceMatches(cr.logsource, event.LogSource) {
		return false, nil
	}
	matched := make(map[string]bool, len(cr.selections))
	fields := make(map[string][]string, len(cr.selections))
	names := make([]string, 0, len(cr.selections))
	for name, sel := range cr.selections {
		names = append(names, name)
		if ok, f := sel.eval(event); ok {
			matched[name], fields[name] = true, f
		}
	}
	if !evalExpr(cr.condition, matched, names) {
		return false, nil
	}
	sort.Strings(names)
	var out []MatchedSelection
	for _, name := range names {
		if matched[name] {
			out = append(out, MatchedSelection{Name: name, Fields: fields[name]})
		}
	}
	return true, out
}

func (cs compiledSelection) eval(event Event) (bool, []string) {
	for _, m := range cs.maps {
		if f, ok := m.eval(event); ok {
			return true, f
		}
	}
	return false, nil
}

func (cm compiledMap) eval(event Event) ([]string, bool) {
	fields := make([]string, 0, len(cm.matchers))
	for _, fmatch := range cm.matchers {
		if !fmatch.eval(event) {
			return nil, false
		}
		fields = append(fields, fmatch.field)
	}
	return fields, true
}

func (cfm compiledFieldMatcher) eval(event Event) bool {
	val := event.Fields[cfm.field]
	if len(cfm.values) == 0 {
		return false
	}
	if cfm.all {
		for _, vm := range cfm.values {
			if !vm.match(val) {
				return false
			}
		}
		return true
	}
	for _, vm := range cfm.values {
		if vm.match(val) {
			return true
		}
	}
	return false
}

func evalExpr(e Expr, matched map[string]bool, names []string) bool {
	switch n := e.(type) {
	case Ident:
		return matched[n.Name]
	case Not:
		return !evalExpr(n.X, matched, names)
	case And:
		return evalExpr(n.L, matched, names) && evalExpr(n.R, matched, names)
	case Or:
		return evalExpr(n.L, matched, names) || evalExpr(n.R, matched, names)
	case Quantifier:
		return evalQuantifier(n, matched, names)
	default:
		return false
	}
}

func evalQuantifier(q Quantifier, matched map[string]bool, names []string) bool {
	var selected []string
	switch {
	case strings.EqualFold(q.Pattern, "them"):
		selected = names
	case strings.HasSuffix(q.Pattern, "*"):
		prefix := strings.TrimSuffix(q.Pattern, "*")
		for _, nm := range names {
			if strings.HasPrefix(nm, prefix) {
				selected = append(selected, nm)
			}
		}
	default:
		selected = []string{q.Pattern}
	}
	if len(selected) == 0 {
		return false
	}
	if q.All {
		for _, nm := range selected {
			if !matched[nm] {
				return false
			}
		}
		return true
	}
	for _, nm := range selected {
		if matched[nm] {
			return true
		}
	}
	return false
}

func logsourceMatches(rule, event LogSource) bool {
	return logsourceField(rule.Category, event.Category) &&
		logsourceField(rule.Product, event.Product) &&
		logsourceField(rule.Service, event.Service)
}

// logsourceField matches when the rule leaves the field empty (any) or names
// the same value as the event, case-insensitively.
func logsourceField(ruleVal, eventVal string) bool {
	return ruleVal == "" || strings.EqualFold(ruleVal, eventVal)
}
