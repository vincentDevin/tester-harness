package vercmp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Certainty says how far a containment answer can be trusted.
type Certainty string

const (
	// Exact is an answer from versions that were both ordered.
	Exact Certainty = "exact"
	// Unparsed is no answer: the version could not be ordered.
	Unparsed Certainty = "unparsed"
)

// ErrRange is a range that does not parse.
var ErrRange = errors.New("vercmp: invalid range")

// Range is an affected range: the versions inside any of its intervals.
type Range struct {
	intervals []interval
}

// interval is the versions above lower and below upper; a nil bound is
// unbounded.
type interval struct {
	lower, upper *bound
}

type bound struct {
	v         Version
	inclusive bool
}

// Contains says whether v is in the range. A version that cannot be ordered
// is not in it, and the answer says it was not decided.
func (r Range) Contains(v string) (bool, Certainty) {
	ver, err := Parse(v)
	if err != nil {
		return false, Unparsed
	}
	return slices.ContainsFunc(r.intervals, func(in interval) bool { return in.contains(ver) }), Exact
}

func (in interval) contains(v Version) bool {
	if in.lower != nil {
		if c := v.Compare(in.lower.v); c < 0 || c == 0 && !in.lower.inclusive {
			return false
		}
	}
	if in.upper != nil {
		if c := v.Compare(in.upper.v); c > 0 || c == 0 && !in.upper.inclusive {
			return false
		}
	}
	return true
}

// String writes the range as comparator lists, alternatives joined by "||".
func (r Range) String() string {
	parts := make([]string, 0, len(r.intervals))
	for _, in := range r.intervals {
		var cmp []string
		switch {
		case in.lower != nil && in.upper != nil && in.lower.inclusive && in.upper.inclusive && in.lower.v.Compare(in.upper.v) == 0:
			cmp = append(cmp, "= "+in.lower.v.raw)
		default:
			if in.lower != nil {
				cmp = append(cmp, op(">", in.lower.inclusive)+" "+in.lower.v.raw)
			}
			if in.upper != nil {
				cmp = append(cmp, op("<", in.upper.inclusive)+" "+in.upper.v.raw)
			}
		}
		if len(cmp) == 0 {
			cmp = append(cmp, "*")
		}
		parts = append(parts, strings.Join(cmp, ", "))
	}
	return strings.Join(parts, " || ")
}

func op(base string, inclusive bool) string {
	if inclusive {
		return base + "="
	}
	return base
}

// ParseConstraint reads comparator lists as advisories write them:
// "< 1.29.1", ">= 1.27.0, < 1.27.5", "= 2.4.49", or a bare version for
// that version alone; alternatives are joined by "||", and "*" is every
// version. Every bound must be a version that can be ordered.
func ParseConstraint(s string) (Range, error) {
	var r Range
	for alt := range strings.SplitSeq(s, "||") {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			return Range{}, fmt.Errorf("%w: an empty alternative in %q", ErrRange, s)
		}
		var in interval
		if alt != "*" {
			for part := range strings.SplitSeq(alt, ",") {
				if err := in.add(strings.TrimSpace(part)); err != nil {
					return Range{}, fmt.Errorf("%w: %q: %w", ErrRange, s, err)
				}
			}
		}
		r.intervals = append(r.intervals, in)
	}
	return r, nil
}

// add narrows the interval by one comparator.
func (in *interval) add(part string) error {
	opText := strings.TrimRight(part[:len(part)-len(strings.TrimLeft(part, "<>=!"))], " ")
	v, err := Parse(strings.TrimSpace(part[len(opText):]))
	if err != nil {
		return err
	}
	b := &bound{v: v}
	switch opText {
	case "<", "<=":
		b.inclusive = opText == "<="
		if in.upper != nil {
			return errors.New("two upper bounds")
		}
		in.upper = b
	case ">", ">=":
		b.inclusive = opText == ">="
		if in.lower != nil {
			return errors.New("two lower bounds")
		}
		in.lower = b
	case "", "=", "==":
		if in.lower != nil || in.upper != nil {
			return errors.New("an exact version with another bound")
		}
		b.inclusive = true
		in.lower, in.upper = b, &bound{v: v, inclusive: true}
	default:
		return fmt.Errorf("unknown comparator %q", opText)
	}
	return nil
}

// Event is one OSV range event; exactly one field is set. A Limit event
// bounds a git history walk and is ignored here.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// FromEvents reads OSV range events: each introduced version opens an
// affected interval, the next fixed version closes it before itself, and
// the next last_affected closes it after itself; one left open is affected
// to the end. Introduced "0" is the first version of all. The events are
// ordered by version first, as OSV requires.
func FromEvents(events []Event) (Range, error) {
	type ev struct {
		kind string
		v    *Version
	}
	var evs []ev
	for _, e := range events {
		kind, text, err := e.only()
		if err != nil {
			return Range{}, err
		}
		if kind == "limit" {
			continue
		}
		x := ev{kind: kind}
		if !(kind == "introduced" && text == "0") {
			v, err := Parse(text)
			if err != nil {
				return Range{}, fmt.Errorf("%w: %s %q: %w", ErrRange, kind, text, err)
			}
			x.v = &v
		}
		evs = append(evs, x)
	}
	slices.SortStableFunc(evs, func(a, b ev) int {
		switch {
		case a.v == nil && b.v == nil:
			return 0
		case a.v == nil:
			return -1
		case b.v == nil:
			return 1
		}
		return a.v.Compare(*b.v)
	})
	var r Range
	var open *interval
	for _, e := range evs {
		switch {
		case e.kind == "introduced" && open == nil:
			open = &interval{}
			if e.v != nil {
				open.lower = &bound{v: *e.v, inclusive: true}
			}
		case e.kind != "introduced" && open != nil:
			open.upper = &bound{v: *e.v, inclusive: e.kind == "last_affected"}
			r.intervals = append(r.intervals, *open)
			open = nil
		}
	}
	if open != nil {
		r.intervals = append(r.intervals, *open)
	}
	if len(r.intervals) == 0 {
		return Range{}, fmt.Errorf("%w: no event introduces an affected version", ErrRange)
	}
	return r, nil
}

func (e Event) only() (string, string, error) {
	var kind, text string
	n := 0
	for _, f := range []struct{ kind, text string }{
		{"introduced", e.Introduced}, {"fixed", e.Fixed}, {"last_affected", e.LastAffected}, {"limit", e.Limit},
	} {
		if f.text != "" {
			kind, text = f.kind, f.text
			n++
		}
	}
	if n != 1 {
		return "", "", fmt.Errorf("%w: an event sets %d of introduced, fixed, last_affected and limit, not one", ErrRange, n)
	}
	return kind, text, nil
}
