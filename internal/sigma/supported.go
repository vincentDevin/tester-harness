package sigma

import (
	"fmt"
	"sort"
)

// supportedModifiers are the value modifiers Match implements. The default
// (no modifier) is case-insensitive equality with wildcards, and "all" is
// handled as FieldMatcher.All, so neither appears here.
var supportedModifiers = map[string]bool{
	"contains":   true,
	"startswith": true,
	"endswith":   true,
	"re":         true,
	"cidr":       true,
}

// Supported reports whether a parsed rule is within the subset this package
// evaluates. It returns nil for an evaluable rule, or an error naming the first
// unsupported construct (in a deterministic order), so a caller can record the
// rule as unsupported with the reason instead of matching it.
func Supported(r Rule) error {
	if r.correlation {
		return fmt.Errorf("sigma: correlation rules are not supported")
	}
	if r.aggregation {
		return fmt.Errorf("sigma: aggregation and near conditions are not supported")
	}
	if r.Condition == nil {
		return fmt.Errorf("sigma: rule has no evaluable condition")
	}
	names := make([]string, 0, len(r.Selections))
	for name := range r.Selections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sel := r.Selections[name]
		if sel.Unsupported != "" {
			return fmt.Errorf("sigma: selection %q: %s", name, sel.Unsupported)
		}
		for _, fm := range sel.Maps {
			for _, m := range fm {
				for _, mod := range m.Modifiers {
					if !supportedModifiers[mod] {
						return fmt.Errorf("sigma: selection %q field %q: modifier %q is not supported", name, m.Field, mod)
					}
				}
			}
		}
	}
	return nil
}
