package cve

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The exploitation-intelligence snapshots read beside advisory records.
const (
	FormatKEV  = "kev"
	FormatEPSS = "epss"
)

// KEVEntry is a CVE a known-exploited catalogue lists, and the day it was
// added.
type KEVEntry struct {
	CVE   string
	Added string
}

// ParseKEV reads a known exploited vulnerabilities catalogue (CISA's JSON
// feed): its entries and the day it was released. Entries that name no CVE
// are skipped.
func ParseKEV(r io.Reader) ([]KEVEntry, string, error) {
	var feed struct {
		Released        string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE   string `json:"cveID"`
			Added string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&feed); err != nil {
		return nil, "", fmt.Errorf("kev: %w", err)
	}
	if feed.Vulnerabilities == nil {
		return nil, "", errors.New("kev: no vulnerabilities list: not a known exploited catalogue")
	}
	out := make([]KEVEntry, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		if !cveID.MatchString(id) {
			continue
		}
		out = append(out, KEVEntry{CVE: id, Added: day(v.Added)})
	}
	return out, day(feed.Released), nil
}

// EPSSEntry is a CVE's exploit prediction score and its percentile.
type EPSSEntry struct {
	CVE        string
	EPSS       float64
	Percentile float64
}

// ParseEPSS reads an EPSS scores file (CSV: an optional "#model_version:…,
// score_date:…" line, a cve,epss,percentile header, then a row per CVE),
// passing each row to fn as it is read. The score date goes to onDate when
// the file states it, before any row; it is also returned.
func ParseEPSS(r io.Reader, fn func(EPSSEntry) error, onDate func(string)) (string, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.Comment = 0
	asOf, header := "", false
	for line := 1; ; line++ {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			if !header {
				return "", errors.New("epss: no cve,epss,percentile header")
			}
			return asOf, nil
		}
		if err != nil {
			return "", fmt.Errorf("epss: %w", err)
		}
		switch {
		case len(rec) > 0 && strings.HasPrefix(rec[0], "#"):
			for _, f := range rec {
				if k, v, ok := strings.Cut(strings.TrimPrefix(f, "#"), ":"); ok && k == "score_date" {
					asOf = day(v)
					if onDate != nil {
						onDate(asOf)
					}
				}
			}
			continue
		case !header:
			if len(rec) < 3 || rec[0] != "cve" || rec[1] != "epss" || rec[2] != "percentile" {
				return "", fmt.Errorf("epss: line %d is not the cve,epss,percentile header", line)
			}
			header = true
			continue
		}
		e, err := epssRow(rec)
		if err != nil {
			return "", fmt.Errorf("epss: line %d: %w", line, err)
		}
		if err := fn(e); err != nil {
			return "", err
		}
	}
}

func epssRow(rec []string) (EPSSEntry, error) {
	if len(rec) < 3 {
		return EPSSEntry{}, errors.New("fewer than three fields")
	}
	e := EPSSEntry{CVE: strings.ToUpper(strings.TrimSpace(rec[0]))}
	if !cveID.MatchString(e.CVE) {
		return EPSSEntry{}, fmt.Errorf("%q is not a CVE id", rec[0])
	}
	var err error
	if e.EPSS, err = probability(rec[1]); err != nil {
		return EPSSEntry{}, fmt.Errorf("epss: %w", err)
	}
	if e.Percentile, err = probability(rec[2]); err != nil {
		return EPSSEntry{}, fmt.Errorf("percentile: %w", err)
	}
	return e, nil
}

func probability(s string) (float64, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f < 0 || f > 1 {
		return 0, fmt.Errorf("%q is not between 0 and 1", s)
	}
	return f, nil
}

// day is the date part of a timestamp or date ("2026-03-01T…" → "2026-03-01").
func day(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	return ""
}
