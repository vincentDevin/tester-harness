// Package proof decides whether an exploit attempt produced evidence of success.
// A Predicate declares the success condition (a Metasploit session opening, or
// the output containing or matching a marker); Evaluate checks it against tool
// output and returns a Result with a quoted excerpt, and a predicate's Kind
// carries a Strength grade for reporting weight.
package proof

import (
	"fmt"
	"regexp"
	"strings"
)

// Kind names a success predicate form.
type Kind string

const (
	// KindNone means no success predicate was declared.
	KindNone Kind = ""
	// KindSessionOpened means an interactive session opens.
	KindSessionOpened Kind = "session_opened"
	// KindOutputContains means the output contains Marker.
	KindOutputContains Kind = "output_contains"
	// KindOutputMatches means the output matches the Marker regular expression.
	KindOutputMatches Kind = "output_matches"
)

var sessionBanner = regexp.MustCompile(`(?i)\bsession\s+(\d+)\s+opened\b`)

// Predicate is a declared success condition for an exploit attempt.
type Predicate struct {
	Kind Kind `json:"kind"`

	Marker string `json:"marker,omitempty"`

	Source string `json:"source,omitempty"`
}

// Declared reports whether a success predicate was set.
func (p Predicate) Declared() bool { return p.Kind != KindNone }

// Describe renders the predicate in words for failure reasons and reports.
func (p Predicate) Describe() string {
	switch p.Kind {
	case KindSessionOpened:
		return "a Metasploit session opens"
	case KindOutputContains:
		return fmt.Sprintf("the output contains %q", p.Marker)
	case KindOutputMatches:
		return fmt.Sprintf("the output matches /%s/", p.Marker)
	default:
		return "no success predicate was declared"
	}
}

// Validate checks that the predicate's kind and marker are usable.
func (p Predicate) Validate() error {
	switch p.Kind {
	case KindNone, KindSessionOpened:
		return nil
	case KindOutputContains:
		if strings.TrimSpace(p.Marker) == "" {
			return fmt.Errorf("proof: %s needs a marker to look for", KindOutputContains)
		}
		return nil
	case KindOutputMatches:
		if strings.TrimSpace(p.Marker) == "" {
			return fmt.Errorf("proof: %s needs a pattern", KindOutputMatches)
		}
		if _, err := regexp.Compile(p.Marker); err != nil {
			return fmt.Errorf("proof: %s pattern does not compile: %w", KindOutputMatches, err)
		}
		return nil
	default:
		return fmt.Errorf("proof: unknown predicate kind %q", p.Kind)
	}
}

// Result is the outcome of evaluating a predicate against tool output.
type Result struct {
	Predicate Predicate `json:"predicate"`

	Held bool `json:"held"`

	Reason string `json:"reason"`

	Excerpt string `json:"excerpt,omitempty"`
}

const excerptRadius = 160

// Evaluate checks output against p and returns the quoted result.
func Evaluate(p Predicate, output string) Result {
	res := Result{Predicate: p}

	if !p.Declared() {
		res.Reason = "no success predicate was declared for this technique, so the attempt cannot be " +
			"promoted to proof; it is recorded as inconclusive"
		return res
	}
	if strings.TrimSpace(output) == "" {
		res.Reason = fmt.Sprintf("expected %s, but the tool produced no output", p.Describe())
		return res
	}

	switch p.Kind {
	case KindSessionOpened:
		if loc := sessionBanner.FindStringIndex(output); loc != nil {
			res.Held = true
			res.Excerpt = excerpt(output, loc[0], loc[1])
			res.Reason = "a Metasploit session opened, which is direct evidence that code ran on the target"
			return res
		}
		res.Reason = "expected a Metasploit session to open; no session banner appeared in the output"

	case KindOutputContains:
		if i := strings.Index(output, p.Marker); i >= 0 {
			res.Held = true
			res.Excerpt = excerpt(output, i, i+len(p.Marker))
			res.Reason = fmt.Sprintf("the output contains the expected marker %q", p.Marker)
			return res
		}
		res.Reason = fmt.Sprintf("expected the output to contain %q; it did not", p.Marker)

	case KindOutputMatches:
		re, err := regexp.Compile(p.Marker)
		if err != nil {

			res.Reason = fmt.Sprintf("the success pattern /%s/ does not compile (%v), so nothing was proven", p.Marker, err)
			return res
		}
		if loc := re.FindStringIndex(output); loc != nil {
			res.Held = true
			res.Excerpt = excerpt(output, loc[0], loc[1])
			res.Reason = fmt.Sprintf("the output matches the expected pattern /%s/", p.Marker)
			return res
		}
		res.Reason = fmt.Sprintf("expected the output to match /%s/; it did not", p.Marker)

	default:
		res.Reason = fmt.Sprintf("unknown predicate kind %q, so nothing was proven", p.Kind)
	}
	return res
}

func excerpt(s string, start, end int) string {
	from := max(start-excerptRadius, 0)
	to := min(end+excerptRadius, len(s))
	out := s[from:to]
	if from > 0 {
		out = "…" + out
	}
	if to < len(s) {
		out += "…"
	}
	return out
}

// DefaultFor returns the default predicate for an exploit's session types.
func DefaultFor(sessionTypes []string) Predicate {
	if len(sessionTypes) == 0 {
		return Predicate{}
	}
	return Predicate{
		Kind:   KindSessionOpened,
		Source: "catalogue default (module yields " + strings.Join(sessionTypes, "/") + " sessions)",
	}
}
