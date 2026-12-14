// Package cve reads CVE advisories as the feeds publish them (OSV and CVE
// JSON 5) into one model: what each source says is affected, by product and
// version range, and how severe it says the CVE is. A range whose versions
// cannot be ordered is counted and left out, never guessed.
package cve

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"tester-harness/internal/cvss"
)

// The formats a feed is read in; each is also the source its records name.
const (
	FormatOSV  = "osv"
	FormatCVE5 = "cve5"
)

// ErrFormat is a format this package does not read.
var ErrFormat = errors.New("cve: unknown format")

// Record is what one source says about one CVE.
type Record struct {
	ID string
	// SourceID is the source's own id for the record, such as an OSV id.
	SourceID   string
	Summary    string
	Published  *time.Time
	Modified   *time.Time
	Affected   []Affected
	Severities []Severity
	// Unordered counts affected entries left out because their versions
	// could not be ordered.
	Unordered int
}

// Affected is a product and the versions of it the source says are
// affected, as comparator lists (vercmp.ParseConstraint reads them back).
type Affected struct {
	Vendor     string
	Product    string
	Ecosystem  string
	Constraint string
}

// Severity is one score the source gives, with its vector.
type Severity struct {
	Kind   string
	Score  *float64
	Vector string
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Parse reads one record in format. It returns false for one that names no
// CVE or that its source withdrew.
func Parse(format string, raw json.RawMessage) (Record, bool, error) {
	switch format {
	case FormatOSV:
		return parseOSV(raw)
	case FormatCVE5:
		return parseCVE5(raw)
	}
	return Record{}, false, fmt.Errorf("%w: %q", ErrFormat, format)
}

// Decode reads records from r: one JSON object, a JSON array of them, or
// objects one after another (as newline-delimited JSON is), and passes each
// to fn as it is read.
func Decode(r io.Reader, fn func(json.RawMessage) error) error {
	br := bufio.NewReader(r)
	first, err := firstByte(br)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	dec := json.NewDecoder(br)
	if first == '[' {
		if _, err := dec.Token(); err != nil {
			return err
		}
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			if err := fn(raw); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if err := fn(raw); err != nil {
			return err
		}
	}
}

func firstByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\t' && b != '\n' && b != '\r' {
			return b, br.UnreadByte()
		}
	}
}

// Summary counts what an import read.
type Summary struct {
	Records   int `json:"records"`
	Ignored   int `json:"ignored"`
	Affected  int `json:"affected"`
	Unordered int `json:"unordered"`
}

// Import reads the records in r and passes each that names a CVE to put.
func Import(r io.Reader, format string, put func(Record) error) (Summary, error) {
	var s Summary
	err := Decode(r, func(raw json.RawMessage) error {
		rec, ok, err := Parse(format, raw)
		if err != nil {
			return fmt.Errorf("record %d: %w", s.Records+s.Ignored+1, err)
		}
		if !ok {
			s.Ignored++
			return nil
		}
		if err := put(rec); err != nil {
			return fmt.Errorf("%s: %w", rec.ID, err)
		}
		s.Records++
		s.Affected += len(rec.Affected)
		s.Unordered += rec.Unordered
		return nil
	})
	return s, err
}

func parseTime(s string) *time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// scoreOf is the base score of a CVSS vector this build can score.
func scoreOf(vector string) *float64 {
	v, err := cvss.Parse(vector)
	if err != nil {
		return nil
	}
	if s, ok := v.BaseScore(); ok {
		return &s
	}
	return nil
}

// summarize is a summary of at most 500 bytes.
func summarize(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 500 {
		return s
	}
	cut := 500
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
