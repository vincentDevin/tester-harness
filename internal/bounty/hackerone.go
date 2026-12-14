package bounty

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// FormatHackerOneCSV is a HackerOne program's scope as its CSV export.
const FormatHackerOneCSV = "hackerone-csv"

// hackerOneHeader is the export's header, column for column.
var hackerOneHeader = []string{
	"identifier", "asset_type", "instruction", "eligible_for_bounty", "eligible_for_submission",
	"availability_requirement", "confidentiality_requirement", "integrity_requirement",
	"max_severity", "system_tags", "created_at", "updated_at",
}

// hackerOneTypes maps the export's asset types to the model's: a host, a
// wildcard, a URL or a network to what the gate enforces, and anything else
// (an app, a repository, a binary) to other, whatever its identifier looks
// like. A type not listed here is refused.
var hackerOneTypes = map[string]string{
	"URL":      AssetURL,
	"WILDCARD": AssetWildcard,
	"DOMAIN":   AssetDomain,
	"CIDR":     AssetCIDR,

	"SOURCE_CODE":              AssetOther,
	"DOWNLOADABLE_EXECUTABLES": AssetOther,
	"GOOGLE_PLAY_APP_ID":       AssetOther,
	"APPLE_STORE_APP_ID":       AssetOther,
	"TESTFLIGHT":               AssetOther,
	"OTHER_APK":                AssetOther,
	"OTHER_IPA":                AssetOther,
	"WINDOWS_APP_STORE_APP_ID": AssetOther,
	"HARDWARE":                 AssetOther,
	"SMART_CONTRACT":           AssetOther,
	"AI_MODEL":                 AssetOther,
	"OTHER":                    AssetOther,
}

// ParseHackerOneCSV reads a HackerOne scope export. A row open for
// submission is in scope and any other is out of it. The export does not
// name its program: the authorization's client does. An unknown header,
// asset type or flag is refused rather than guessed at.
func ParseHackerOneCSV(r io.Reader) (Program, error) {
	cr := csv.NewReader(r)
	header, err := cr.Read()
	if err != nil {
		return Program{}, fmt.Errorf("%w: not a HackerOne scope export: %w", ErrFormat, err)
	}
	header[0] = strings.TrimPrefix(header[0], "\ufeff")
	if !slices.Equal(header, hackerOneHeader) {
		return Program{}, fmt.Errorf("%w: not a HackerOne scope export: the header is %q, want %q",
			ErrFormat, strings.Join(header, ","), strings.Join(hackerOneHeader, ","))
	}
	p := Program{Platform: "hackerone"}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Program{}, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		line, _ := cr.FieldPos(0)
		a, inScope, err := hackerOneAsset(rec)
		if err != nil {
			return Program{}, fmt.Errorf("%w: line %d: %w", ErrFormat, line, err)
		}
		if inScope {
			p.InScope = append(p.InScope, a)
		} else {
			p.OutOfScope = append(p.OutOfScope, a)
		}
	}
	if err := p.validate(); err != nil {
		return Program{}, err
	}
	return p, nil
}

func hackerOneAsset(rec []string) (Asset, bool, error) {
	typ, ok := hackerOneTypes[rec[1]]
	if !ok {
		return Asset{}, false, fmt.Errorf("asset type %q is not one this parser knows", rec[1])
	}
	bounty, err := flag(rec[3])
	if err != nil {
		return Asset{}, false, fmt.Errorf("eligible_for_bounty: %w", err)
	}
	submit, err := flag(rec[4])
	if err != nil {
		return Asset{}, false, fmt.Errorf("eligible_for_submission: %w", err)
	}
	note := strings.TrimSpace(rec[2])
	if typ == AssetOther {
		kind := strings.ToLower(strings.ReplaceAll(rec[1], "_", " "))
		note = strings.TrimSuffix(kind+": "+note, ": ")
	}
	return Asset{Type: typ, Value: strings.TrimSpace(rec[0]), Eligible: &bounty, MaxSeverity: rec[8], Note: note}, submit, nil
}

func flag(s string) (bool, error) {
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%q is not true or false", s)
}
