// Package vercmp orders software versions as advisories write them and
// decides whether a version falls in an affected range. When a version
// cannot be ordered it says so; it never guesses.
//
// A version is an optional epoch ("2:" before the rest), then segments: runs
// of digits and runs of letters, split also at '.', '-', '_' and '+', which
// are not significant ("1.2-3" equals "1.2.3"). Versions compare segment by
// segment, the shorter padded with an end marker. At one position:
//
//   - a pre-release segment sorts before the end: the words dev, alpha,
//     beta, pre (or preview) and rc, in that order; a, b and c, read as
//     alpha, beta and rc, when a number follows them (1.0a1, 2.0b3,
//     1.0c1); and any segment after a '~' (1.0~rc1, 1.0~git5), as Debian
//     orders them, an unknown word or a number there sorting first;
//   - other words sort after the end and before any number, by their
//     lower-case spelling (9.6 < 9.6p1 < 9.6.1, and 1.1.1 < 1.1.1a);
//   - numbers sort by value, however long, ignoring leading zeros.
//
// A zero that no number follows is dropped, so 1.2 equals 1.2.0 and 1.0rc1
// sorts before 1.0.
package vercmp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Limits on what is ordered rather than refused.
const (
	maxLen      = 128
	maxSegments = 32
)

// ErrUnordered is a version that cannot be ordered.
var ErrUnordered = errors.New("vercmp: version cannot be ordered")

// Version is a parsed version.
type Version struct {
	raw   string
	epoch string
	segs  []segment
}

type class int

// The order of segment classes at one position.
const (
	classPre class = iota
	classEnd
	classWord
	classNumber
)

type segment struct {
	class  class
	rank   int    // a pre-release segment's place: -1 for one only a '~' made
	number bool   // a pre-release segment of digits
	text   string // lower-case letters, or digits without leading zeros
}

// preRelease spells each pre-release word one way, in its order.
var preRelease = map[string]struct {
	rank  int
	canon string
}{
	"dev": {0, "dev"}, "alpha": {1, "alpha"}, "a": {1, "alpha"}, "beta": {2, "beta"}, "b": {2, "beta"},
	"pre": {3, "pre"}, "preview": {3, "pre"}, "rc": {4, "rc"}, "c": {4, "rc"},
}

// Parse parses a version, or returns ErrUnordered for one that cannot be
// ordered: empty, longer than 128 bytes, without a digit, with a character
// outside letters, digits and ".-_+~:", or with more than 32 segments.
func Parse(s string) (Version, error) {
	raw := s
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && isDigit(s[1]) {
		s = s[1:]
	}
	if s == "" || len(s) > maxLen || !strings.ContainsAny(s, "0123456789") {
		return Version{}, fmt.Errorf("%w: %q", ErrUnordered, raw)
	}
	v := Version{raw: raw}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		if i == 0 || !allDigits(s[:i]) || strings.IndexByte(s[i+1:], ':') >= 0 {
			return Version{}, fmt.Errorf("%w: %q", ErrUnordered, raw)
		}
		v.epoch, s = trimZeros(s[:i]), s[i+1:]
	}
	tilde := false
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '~':
			tilde = true
			i++
			continue
		case c == '.' || c == '-' || c == '_' || c == '+':
			i++
			continue
		case !isDigit(c) && !isLetter(c):
			return Version{}, fmt.Errorf("%w: %q", ErrUnordered, raw)
		}
		j := i
		for j < len(s) && isDigit(s[j]) == isDigit(c) && (isDigit(s[j]) || isLetter(s[j])) {
			j++
		}
		seg := segment{class: classNumber, text: trimZeros(s[i:j])}
		if !isDigit(c) {
			seg = word(strings.ToLower(s[i:j]), j < len(s) && isDigit(s[j]))
		}
		if tilde && seg.class != classPre {
			seg = segment{class: classPre, rank: -1, number: seg.class == classNumber, text: seg.text}
		}
		tilde = false
		v.segs = append(v.segs, seg)
		if len(v.segs) > maxSegments {
			return Version{}, fmt.Errorf("%w: %q has more than %d segments", ErrUnordered, raw, maxSegments)
		}
		i = j
	}
	v.segs = dropZeros(v.segs)
	return v, nil
}

// dropZeros drops each zero no number follows, so 1.2.0 is 1.2 and 1.0rc1
// is 1rc1, while the zeros in 1.0.1 stay.
func dropZeros(segs []segment) []segment {
	out := make([]segment, 0, len(segs))
	numberNext := false
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		if s.class == classNumber && s.text == "0" && !numberNext {
			continue
		}
		out = append(out, s)
		numberNext = s.class == classNumber
	}
	slices.Reverse(out)
	return out
}

// word classes a run of letters; numbered says a number follows it.
func word(w string, numbered bool) segment {
	if p, ok := preRelease[w]; ok && (len(w) > 1 || numbered) {
		return segment{class: classPre, rank: p.rank, text: p.canon}
	}
	return segment{class: classWord, text: w}
}

// Compare orders v and o: -1, 0 or +1.
func (v Version) Compare(o Version) int {
	if c := compareNumbers(v.epoch, o.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(v.segs), len(o.segs)); i++ {
		if c := compareSegments(at(v.segs, i), at(o.segs, i)); c != 0 {
			return c
		}
	}
	return 0
}

func at(segs []segment, i int) segment {
	if i < len(segs) {
		return segs[i]
	}
	return segment{class: classEnd}
}

func compareSegments(a, b segment) int {
	switch {
	case a.class != b.class:
		return sign(int(a.class) - int(b.class))
	case a.class == classNumber:
		return compareNumbers(a.text, b.text)
	case a.class == classPre && a.rank != b.rank:
		return sign(a.rank - b.rank)
	case a.class == classPre && a.number != b.number:
		// After a '~', a word sorts before a number.
		if a.number {
			return 1
		}
		return -1
	case a.number:
		return compareNumbers(a.text, b.text)
	}
	return strings.Compare(a.text, b.text)
}

// compareNumbers orders digit strings without leading zeros; "" is zero.
func compareNumbers(a, b string) int {
	if a == "0" {
		a = ""
	}
	if b == "0" {
		b = ""
	}
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func trimZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}
