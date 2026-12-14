// Package cvss parses CVSS v3.0, v3.1 and v4.0 vector strings into their
// metrics and computes the v3 base score, so a score stored beside a vector
// can be checked against it. It does not compute v3 temporal or environmental
// scores, or v4.0 scores.
package cvss

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Version is a CVSS specification version.
type Version string

// Supported versions.
const (
	V30 Version = "3.0"
	V31 Version = "3.1"
	V40 Version = "4.0"
)

// ErrInvalid wraps every reason a vector string is refused.
var ErrInvalid = errors.New("invalid CVSS vector")

// metric is one metric of a version's vector string: its abbreviation, the
// values it accepts and whether a vector must carry it.
type metric struct {
	name     string
	required bool
	values   []string
}

// base is a required metric.
func base(name string, values ...string) metric {
	return metric{name: name, required: true, values: values}
}

// optional is a metric that may be omitted or written as Not Defined (X).
func optional(name string, values ...string) metric {
	return metric{name: name, values: append([]string{"X"}, values...)}
}

// v3Metrics is the CVSS v3.0 and v3.1 vector string in its preferred order:
// base, temporal, environmental.
var v3Metrics = [...]metric{
	base("AV", "N", "A", "L", "P"),
	base("AC", "L", "H"),
	base("PR", "N", "L", "H"),
	base("UI", "N", "R"),
	base("S", "U", "C"),
	base("C", "H", "L", "N"),
	base("I", "H", "L", "N"),
	base("A", "H", "L", "N"),
	optional("E", "U", "P", "F", "H"),
	optional("RL", "O", "T", "W", "U"),
	optional("RC", "U", "R", "C"),
	optional("CR", "L", "M", "H"),
	optional("IR", "L", "M", "H"),
	optional("AR", "L", "M", "H"),
	optional("MAV", "N", "A", "L", "P"),
	optional("MAC", "L", "H"),
	optional("MPR", "N", "L", "H"),
	optional("MUI", "N", "R"),
	optional("MS", "U", "C"),
	optional("MC", "N", "L", "H"),
	optional("MI", "N", "L", "H"),
	optional("MA", "N", "L", "H"),
}

// v4Metrics is the CVSS v4.0 vector string in its required order: base,
// threat, environmental, supplemental.
var v4Metrics = [...]metric{
	base("AV", "N", "A", "L", "P"),
	base("AC", "L", "H"),
	base("AT", "N", "P"),
	base("PR", "N", "L", "H"),
	base("UI", "N", "P", "A"),
	base("VC", "H", "L", "N"),
	base("VI", "H", "L", "N"),
	base("VA", "H", "L", "N"),
	base("SC", "H", "L", "N"),
	base("SI", "H", "L", "N"),
	base("SA", "H", "L", "N"),
	optional("E", "A", "P", "U"),
	optional("CR", "H", "M", "L"),
	optional("IR", "H", "M", "L"),
	optional("AR", "H", "M", "L"),
	optional("MAV", "N", "A", "L", "P"),
	optional("MAC", "L", "H"),
	optional("MAT", "N", "P"),
	optional("MPR", "N", "L", "H"),
	optional("MUI", "N", "P", "A"),
	optional("MVC", "H", "L", "N"),
	optional("MVI", "H", "L", "N"),
	optional("MVA", "H", "L", "N"),
	optional("MSC", "H", "L", "N"),
	optional("MSI", "S", "H", "L", "N"),
	optional("MSA", "S", "H", "L", "N"),
	optional("S", "N", "P"),
	optional("AU", "N", "Y"),
	optional("R", "A", "U", "I"),
	optional("V", "D", "C"),
	optional("RE", "L", "M", "H"),
	optional("U", "Clear", "Green", "Amber", "Red"),
}

func metricsFor(v Version) []metric {
	switch v {
	case V30, V31:
		return v3Metrics[:]
	case V40:
		return v4Metrics[:]
	}
	return nil
}

func indexOf(metrics []metric, name string) int {
	return slices.IndexFunc(metrics, func(m metric) bool { return m.name == name })
}

// Vector is a parsed vector string. The zero Vector has no version and no
// metrics.
type Vector struct {
	version Version
	// values holds each metric's value as written, at its index in the
	// version's metric list; an omitted metric is empty.
	values [len(v4Metrics)]string
}

// Parse reads a vector string such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
// Abbreviations are case-sensitive. Every base metric is required and no
// metric may repeat. v3 metrics may come in any order; v4.0 metrics must come
// in the specification's order. Surrounding white space is ignored.
func Parse(s string) (Vector, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "CVSS:")
	if !ok {
		return Vector{}, invalid("missing the CVSS: prefix")
	}
	ver, body, _ := strings.Cut(rest, "/")
	metrics := metricsFor(Version(ver))
	if metrics == nil {
		return Vector{}, invalid("unsupported version %q (want 3.0, 3.1 or 4.0)", ver)
	}

	v := Vector{version: Version(ver)}
	last := -1
	if body != "" {
		for part := range strings.SplitSeq(body, "/") {
			name, value, ok := strings.Cut(part, ":")
			if !ok {
				return Vector{}, invalid("malformed metric %q (want NAME:VALUE)", part)
			}
			i := indexOf(metrics, name)
			switch {
			case i < 0:
				return Vector{}, invalid("CVSS %s has no metric %q", ver, name)
			case v.values[i] != "":
				return Vector{}, invalid("metric %s appears more than once", name)
			case !slices.Contains(metrics[i].values, value):
				return Vector{}, invalid("metric %s: value %q is not one of %s", name, value, strings.Join(metrics[i].values, ", "))
			case v.version == V40 && i < last:
				return Vector{}, invalid("metric %s is out of order: CVSS 4.0 requires it before %s", name, metrics[last].name)
			}
			v.values[i] = value
			last = max(last, i)
		}
	}

	var missing []string
	for i, m := range metrics {
		if m.required && v.values[i] == "" {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return Vector{}, invalid("missing base metric %s", strings.Join(missing, ", "))
	}
	return v, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Version is the vector's CVSS version.
func (v Vector) Version() Version { return v.version }

// Metric returns the value of the named metric: as written, "X" (Not Defined)
// for an omitted optional metric, or "" if v's version has no such metric.
func (v Vector) Metric(name string) string {
	i := indexOf(metricsFor(v.version), name)
	switch {
	case i < 0:
		return ""
	case v.values[i] == "":
		return "X"
	}
	return v.values[i]
}

// setsOptional reports whether v gives any optional metric a value other
// than Not Defined.
func (v Vector) setsOptional() bool {
	for i, m := range metricsFor(v.version) {
		if !m.required && v.values[i] != "" && v.values[i] != "X" {
			return true
		}
	}
	return false
}

// String renders v in canonical form: the specification's metric order, with
// Not Defined metrics left out. Vectors that mean the same render the same.
// The zero Vector renders as "".
func (v Vector) String() string {
	if v.version == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("CVSS:")
	b.WriteString(string(v.version))
	for i, m := range metricsFor(v.version) {
		if val := v.values[i]; val != "" && val != "X" {
			b.WriteByte('/')
			b.WriteString(m.name)
			b.WriteByte(':')
			b.WriteString(val)
		}
	}
	return b.String()
}
