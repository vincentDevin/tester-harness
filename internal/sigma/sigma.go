// Package sigma parses and evaluates a deterministic subset of the Sigma
// detection-rule format over flat events, so the harness can decide offline
// and reproducibly whether a rule matches evidence it recorded.
//
// # Supported subset
//
// Parsing reads a rule's title, id, status, level, description, tags, the
// logsource (category, product, service) and the detection block (named
// selections and a condition). A rule only applies to events whose logsource
// matches.
//
// A selection is a field→value map, a field→list-of-values map, or a list of
// such maps (the maps OR together, the fields within a map AND together, and a
// value list ORs unless the |all modifier is set). Supported value modifiers
// are contains, startswith, endswith, all, re and cidr; the default is
// case-insensitive equality with * and ? wildcards.
//
// Supported condition operators are and, or, not, parentheses, and the
// quantifiers "1 of <pattern>", "all of <pattern>", "1 of them" and
// "all of them", where a pattern is a selection name with an optional trailing
// wildcard.
//
// # Not supported
//
// Aggregations and near, correlation rules, timeframe, the base64*, utf16* and
// windash modifiers, and field references are never silently approximated:
// [Supported] reports such a rule as unsupported, with the reason.
package sigma

// Rule is a parsed Sigma rule. Selections and Condition hold the detection
// block; a nil Condition means the rule carried an aggregation or correlation
// this package does not evaluate (see [Supported]).
type Rule struct {
	Title       string
	ID          string
	Status      string
	Level       string
	Description string
	Tags        []string
	LogSource   LogSource
	Selections  map[string]Selection
	Condition   Expr

	// conditionText is the raw condition, kept for diagnostics.
	conditionText string
	// aggregation is set when the condition carried a `| ...` aggregation or
	// near clause, which this package reports as unsupported.
	aggregation bool
	// correlation is set when the rule is a correlation rule.
	correlation bool
}

// LogSource names the events a rule applies to. An empty field matches any
// value for it.
type LogSource struct {
	Category string
	Product  string
	Service  string
}

// Selection is one named search identifier: a list of field-maps that OR
// together. Within a map the fields AND together. Unsupported is set, and Maps
// left nil, for a selection shape outside the subset (a bare keyword list, for
// one), so [Supported] can report it rather than parsing failing the rule.
type Selection struct {
	Maps        []FieldMap
	Unsupported string
}

// FieldMap is a set of field matchers that all must match (AND).
type FieldMap []FieldMatcher

// FieldMatcher matches one field against its values, as the modifiers direct.
// With no modifier the test is case-insensitive equality with * and ?
// wildcards; the values OR together unless All is set.
type FieldMatcher struct {
	Field     string
	Modifiers []string
	Values    []string
	All       bool
}

// Expr is a parsed condition. Its concrete types are [And], [Or], [Not],
// [Ident] and [Quantifier], which embed exprNode to seal the interface.
type Expr interface{ isExpr() }

type exprNode struct{}

func (exprNode) isExpr() {}

// And matches when both sides match.
type And struct {
	exprNode
	L, R Expr
}

// Or matches when either side matches.
type Or struct {
	exprNode
	L, R Expr
}

// Not matches when its operand does not.
type Not struct {
	exprNode
	X Expr
}

// Ident references a named selection.
type Ident struct {
	exprNode
	Name string
}

// Quantifier is "1 of <pattern>" / "all of <pattern>" / "... of them": it
// matches when one (or all) of the selections named by Pattern match. Pattern
// is "them", an exact selection name, or a prefix ending in '*'.
type Quantifier struct {
	exprNode
	All     bool
	Pattern string
}
