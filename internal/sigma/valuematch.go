package sigma

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// maxRegexLen caps a regular expression's length. Go's regexp is RE2 (linear
// time), so the only budget worth bounding is compile/scan over a huge pattern.
const maxRegexLen = 1024

// valueMatcher tests one event-field value against one rule value, compiled
// once so repeated evaluation does no per-call allocation or parsing.
type valueMatcher interface {
	match(value string) bool
}

// compileValue builds the matcher for one rule value under the given value
// modifiers (the non-"all" ones). It returns an error for a value this package
// cannot compile — a bad or over-long regex, a bad CIDR — so the caller records
// the rule as unsupported rather than matching it.
func compileValue(modifiers []string, value string) (valueMatcher, error) {
	switch mode := matchMode(modifiers); mode {
	case "re":
		return compileRegex(value)
	case "cidr":
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("cidr %q: %w", value, err)
		}
		return cidrMatcher{prefix}, nil
	case "contains":
		return substrMatcher{kind: "contains", needle: strings.ToLower(value)}, nil
	case "startswith":
		return substrMatcher{kind: "startswith", needle: strings.ToLower(value)}, nil
	case "endswith":
		return substrMatcher{kind: "endswith", needle: strings.ToLower(value)}, nil
	default: // case-insensitive equality, with * and ? wildcards
		if strings.ContainsAny(value, "*?") {
			return compileWildcard(value)
		}
		return exactMatcher{strings.ToLower(value)}, nil
	}
}

// matchMode picks the single matching modifier from the set (there is at most
// one in a well-formed rule); anything else is the default.
func matchMode(modifiers []string) string {
	for _, m := range modifiers {
		switch m {
		case "re", "cidr", "contains", "startswith", "endswith":
			return m
		}
	}
	return ""
}

type exactMatcher struct{ lower string }

func (m exactMatcher) match(v string) bool { return strings.EqualFold(v, m.lower) }

type substrMatcher struct {
	kind   string
	needle string
}

func (m substrMatcher) match(v string) bool {
	lv := strings.ToLower(v)
	switch m.kind {
	case "startswith":
		return strings.HasPrefix(lv, m.needle)
	case "endswith":
		return strings.HasSuffix(lv, m.needle)
	default:
		return strings.Contains(lv, m.needle)
	}
}

type reMatcher struct{ re *regexp.Regexp }

func (m reMatcher) match(v string) bool { return m.re.MatchString(v) }

type cidrMatcher struct{ prefix netip.Prefix }

func (m cidrMatcher) match(v string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	return m.prefix.Contains(addr)
}

func compileRegex(pattern string) (valueMatcher, error) {
	if len(pattern) > maxRegexLen {
		return nil, fmt.Errorf("regex longer than %d bytes", maxRegexLen)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("regex %q: %w", pattern, err)
	}
	return reMatcher{re}, nil
}

// compileWildcard turns a case-insensitive glob (* and ?, with \* and \?
// escaping a literal) into an anchored RE2 pattern.
func compileWildcard(glob string) (valueMatcher, error) {
	var b strings.Builder
	b.WriteString("(?i)^")
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; c {
		case '\\':
			if i+1 < len(glob) && (glob[i+1] == '*' || glob[i+1] == '?') {
				b.WriteString(regexp.QuoteMeta(string(glob[i+1])))
				i++
				continue
			}
			b.WriteString(regexp.QuoteMeta(string(c)))
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return compileRegex(b.String())
}
