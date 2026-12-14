package bounty

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"

	"tester-harness/internal/sandbox"
)

// Formats Import reads; FormatHackerOneCSV and FormatBurpSuite are beside
// their parsers.
const FormatNeutral = "neutral"

// ErrUnknownFormat is a format Import does not read.
var ErrUnknownFormat = errors.New("bounty: unknown program format")

// parsers are the formats a program file is read from, each with its parser's
// version: stored with an imported program, it changes whenever the parser
// would read the same file differently.
var parsers = map[string]struct {
	version int
	parse   func(io.Reader) (Program, error)
}{
	FormatNeutral:      {1, ParseNeutral},
	FormatHackerOneCSV: {1, ParseHackerOneCSV},
	FormatBurpSuite:    {1, ParseBurpSuite},
}

// FormatNames lists the formats Import reads.
func FormatNames() []string { return slices.Sorted(maps.Keys(parsers)) }

// Imported is a program read from a file, with what of its scope the gate
// cannot enforce and the format and parser version that read it.
type Imported struct {
	Program
	Unsupported   []Unsupported `json:"unsupported,omitempty"`
	Format        string        `json:"format"`
	ParserVersion int           `json:"parser_version"`
}

// Import reads a program file in the named format and maps its scope. A
// program the gate can enforce none of returns what was read with
// ErrAllowsNothing, so the caller can say why.
func Import(format string, r io.Reader) (Imported, sandbox.TargetScope, error) {
	p, ok := parsers[format]
	if !ok {
		return Imported{}, sandbox.TargetScope{}, fmt.Errorf("%w %q: want one of %s", ErrUnknownFormat, format, strings.Join(FormatNames(), ", "))
	}
	prog, err := p.parse(r)
	if err != nil {
		return Imported{}, sandbox.TargetScope{}, err
	}
	m, err := Map(prog)
	return Imported{Program: prog, Unsupported: m.Unsupported, Format: format, ParserVersion: p.version}, m.Scope, err
}

// Excludes returns the program's name for the excluded vulnerability class
// vulnType is, matched case-insensitively with hyphens, underscores and spaces
// alike, or "" when the program does not exclude it.
func (p Program) Excludes(vulnType string) string {
	want := classKey(vulnType)
	if want == "" {
		return ""
	}
	for _, x := range p.ExcludedVulnTypes {
		if classKey(x) == want {
			return x
		}
	}
	return ""
}

func classKey(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == '-' || r == '_' || unicode.IsSpace(r)
	}), " ")
}
