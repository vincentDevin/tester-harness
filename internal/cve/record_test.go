package cve

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/vercmp"
)

const osvSample = `{
  "id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-2026-10001", "OTHER-1"],
  "summary": "Heap overflow in the HTTP/2 module", "published": "2026-03-01T10:00:00Z", "modified": "2026-03-05T10:00:00Z",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "UNKNOWN", "score": "high"}],
  "affected": [
    {"package": {"ecosystem": "Debian:12", "name": "nginx"},
     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.22.1-9+deb12u1"}]},
                {"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]},
    {"package": {"ecosystem": "Go", "name": "example.org/mod"},
     "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "1.2.7"}, {"introduced": "2.0.0"}, {"last_affected": "2.0.3"}]}]},
    {"package": {"ecosystem": "PyPI", "name": "listed"}, "versions": ["0.9", "1.0", "next one"]},
    {"package": {"ecosystem": "npm", "name": "broken"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0"}]}]},
    {"package": {"ecosystem": "npm", "name": ""}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}
  ]
}`

func TestParseOSV(t *testing.T) {
	rec, ok, err := Parse(FormatOSV, json.RawMessage(osvSample))
	if err != nil || !ok {
		t.Fatalf("Parse = %v, %v", ok, err)
	}
	if rec.ID != "CVE-2026-10001" || rec.SourceID != "GHSA-xxxx-yyyy-zzzz" || rec.Summary != "Heap overflow in the HTTP/2 module" ||
		rec.Published == nil || rec.Modified == nil || rec.Modified.Day() != 5 {
		t.Errorf("record = %+v", rec)
	}
	if len(rec.Severities) != 1 || rec.Severities[0].Kind != "cvss_v3" || rec.Severities[0].Score == nil || *rec.Severities[0].Score != 9.8 {
		t.Errorf("severities = %+v", rec.Severities)
	}
	want := []Affected{
		{Product: "nginx", Ecosystem: "Debian:12", Constraint: "< 1.22.1-9+deb12u1"},
		{Product: "example.org/mod", Ecosystem: "Go", Constraint: ">= 1.2.0, < 1.2.7 || >= 2.0.0, <= 2.0.3"},
		{Product: "listed", Ecosystem: "PyPI", Constraint: "= 0.9 || = 1.0"},
	}
	if !reflect.DeepEqual(rec.Affected, want) {
		t.Errorf("affected = %+v\nwant %+v", rec.Affected, want)
	}
	if rec.Unordered != 2 {
		t.Errorf("unordered = %d, want the version it cannot order and the range with no introduction", rec.Unordered)
	}
	for _, a := range rec.Affected {
		if _, err := vercmp.ParseConstraint(a.Constraint); err != nil {
			t.Errorf("%s's constraint %q does not read back: %v", a.Product, a.Constraint, err)
		}
	}

	for name, raw := range map[string]string{
		"no CVE":    `{"id": "GHSA-1", "aliases": ["PYSEC-1"]}`,
		"withdrawn": `{"id": "CVE-2026-10002", "withdrawn": "2026-03-02T00:00:00Z"}`,
	} {
		if _, ok, err := Parse(FormatOSV, json.RawMessage(raw)); ok || err != nil {
			t.Errorf("%s: kept = %v, %v", name, ok, err)
		}
	}
	long, ok, err := Parse(FormatOSV, json.RawMessage(`{"id": "CVE-2026-10003", "details": "`+strings.Repeat("é", 400)+`"}`))
	if err != nil || !ok || len(long.Summary) > 500+len("…") || !strings.HasSuffix(long.Summary, "…") || !json.Valid([]byte(`"`+long.Summary+`"`)) {
		t.Errorf("a long details text summarized as %d bytes, %v %v", len(long.Summary), ok, err)
	}
	if _, _, err := Parse(FormatOSV, json.RawMessage(`[1]`)); err == nil {
		t.Error("a record that is not an object was read")
	}
}

// TestParseOSVUpstreamCVE: a distribution export names its own id and puts the
// upstream CVE in upstream, so the record must import under the real CVE.
func TestParseOSVUpstreamCVE(t *testing.T) {
	raw := json.RawMessage(`{"id":"ALPINE-CVE-2026-10004","upstream":["CVE-2026-10004"],` +
		`"summary":"alpine advisory","affected":[{"package":{"ecosystem":"Alpine:v3.19","name":"openssl"},` +
		`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.1.4-r0"}]}]}]}`)
	rec, ok, err := Parse(FormatOSV, raw)
	if err != nil || !ok {
		t.Fatalf("Parse = %v, %v", ok, err)
	}
	if rec.ID != "CVE-2026-10004" || rec.SourceID != "ALPINE-CVE-2026-10004" {
		t.Errorf("record = %q from %q, want the upstream CVE id", rec.ID, rec.SourceID)
	}
	// A CVE-shaped id or alias is preferred to an upstream entry.
	rec, ok, err = Parse(FormatOSV, json.RawMessage(`{"id":"GHSA-1","aliases":["CVE-2026-10005"],"upstream":["CVE-2026-10006"]}`))
	if err != nil || !ok || rec.ID != "CVE-2026-10005" {
		t.Errorf("record = %q, %v %v; want the alias CVE", rec.ID, ok, err)
	}
}

const cve5Sample = `{
  "dataType": "CVE_RECORD", "dataVersion": "5.1",
  "cveMetadata": {"cveId": "CVE-2026-20001", "state": "PUBLISHED", "datePublished": "2026-04-01T00:00:00", "dateUpdated": "2026-04-03T12:00:00.000Z"},
  "containers": {
    "cna": {
      "title": "Short title",
      "descriptions": [{"lang": "es", "value": "Desbordamiento"}, {"lang": "en", "value": "Request smuggling in the proxy"}],
      "affected": [
        {"vendor": "Example", "product": "Proxy", "versions": [
          {"version": "1.27.0", "status": "affected", "lessThan": "1.27.5", "versionType": "semver"},
          {"version": "0", "status": "affected", "lessThanOrEqual": "1.24.9"},
          {"version": "2.0.1", "status": "affected"},
          {"version": "1.26.0", "status": "unaffected"},
          {"version": "3.0", "status": "affected", "lessThan": "*"},
          {"version": "abc123", "status": "affected", "lessThan": "def456", "versionType": "git"},
          {"version": "unspecified", "status": "affected", "lessThan": "n/a"}
        ]},
        {"vendor": "n/a", "product": "n/a", "versions": [{"version": "1.0", "status": "affected"}]},
        {"vendor": "Example", "product": "Kernel", "defaultStatus": "affected", "versions": [{"version": "6.1.5", "status": "unaffected"}]},
        {"vendor": "n/a", "product": "Agent", "versions": [{"version": "0", "status": "affected", "lessThan": "*"}]}
      ],
      "metrics": [{"cvssV3_1": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]
    },
    "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 5.3, "vectorString": "other"}}, {"cvssV4_0": {"baseScore": 8.7, "vectorString": "CVSS:4.0/AV:N"}}]}]
  }
}`

func TestParseCVE5(t *testing.T) {
	rec, ok, err := Parse(FormatCVE5, json.RawMessage(cve5Sample))
	if err != nil || !ok {
		t.Fatalf("Parse = %v, %v", ok, err)
	}
	if rec.ID != "CVE-2026-20001" || rec.Summary != "Request smuggling in the proxy" || rec.Published == nil || rec.Modified == nil {
		t.Errorf("record = %+v", rec)
	}
	want := []Affected{
		{Vendor: "Example", Product: "Proxy", Constraint: "<= 1.24.9 || = 2.0.1 || >= 1.27.0, < 1.27.5 || >= 3.0"},
		{Product: "Agent", Constraint: "*"},
	}
	if !reflect.DeepEqual(rec.Affected, want) {
		t.Errorf("affected = %+v\nwant %+v", rec.Affected, want)
	}
	if rec.Unordered != 4 {
		t.Errorf("unordered = %d, want the git range, the unspecified range, the n/a product and the all-but kernel", rec.Unordered)
	}
	kinds := map[string]float64{}
	for _, s := range rec.Severities {
		kinds[s.Kind] = *s.Score
	}
	if !reflect.DeepEqual(kinds, map[string]float64{"cvssv3_1": 7.5, "cvssv4_0": 8.7}) {
		t.Errorf("severities = %v, want the CNA's v3.1 and the ADP's v4.0", kinds)
	}
	for name, raw := range map[string]string{
		"rejected": `{"cveMetadata": {"cveId": "CVE-2026-20002", "state": "REJECTED"}}`,
		"no id":    `{"cveMetadata": {"cveId": "not-a-cve"}}`,
	} {
		if _, ok, err := Parse(FormatCVE5, json.RawMessage(raw)); ok || err != nil {
			t.Errorf("%s: kept = %v, %v", name, ok, err)
		}
	}
	if _, _, err := Parse(FormatCVE5, json.RawMessage(`"x"`)); err == nil {
		t.Error("a record that is not an object was read")
	}
	if _, _, err := Parse("nvd", json.RawMessage(`{}`)); !errors.Is(err, ErrFormat) {
		t.Errorf("an unknown format: %v", err)
	}
}

func TestImportShapes(t *testing.T) {
	one := `{"id": "CVE-2026-30001", "affected": [{"package": {"name": "a"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}]}`
	two := `{"id": "CVE-2026-30002"}`
	skip := `{"id": "GHSA-only"}`
	for name, body := range map[string]string{
		"an object":                 one,
		"an array":                  "[" + one + ", " + two + ", " + skip + "]",
		"newline-delimited objects": one + "\n" + two + "\n" + skip + "\n",
		"nothing":                   "  \n",
	} {
		var got []string
		s, err := Import(strings.NewReader(body), FormatOSV, func(r Record) error { got = append(got, r.ID); return nil })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s.Records != len(got) || (name != "an object" && name != "nothing" && (s.Records != 2 || s.Ignored != 1)) || s.Affected != min(1, len(got)) {
			t.Errorf("%s: summary %+v, got %v", name, s, got)
		}
	}
	if _, err := Import(strings.NewReader(`[`+one+`, {`), FormatOSV, func(Record) error { return nil }); err == nil {
		t.Error("a truncated array was read")
	}
	if _, err := Import(strings.NewReader(`[`+one), FormatOSV, func(Record) error { return nil }); err == nil {
		t.Error("an array without its end was read")
	}
	if _, err := Import(strings.NewReader(`{"id": 5}`), FormatOSV, func(Record) error { return nil }); err == nil || !strings.Contains(err.Error(), "record 1") {
		t.Errorf("a bad record = %v, want it named", err)
	}
	stop := errors.New("store down")
	if s, err := Import(strings.NewReader(one+"\n"+two), FormatOSV, func(Record) error { return stop }); !errors.Is(err, stop) || s.Records != 0 {
		t.Errorf("a store that fails = %+v, %v", s, err)
	}
	if _, err := Import(strings.NewReader(`[`+one+`]`), FormatOSV, func(Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a store that fails inside an array = %v", err)
	}
	if _, err := Import(strings.NewReader("x"), FormatOSV, func(Record) error { return nil }); err == nil {
		t.Error("a body that is not JSON was read")
	}
}

func TestParseTime(t *testing.T) {
	for in, ok := range map[string]bool{"2026-03-01T10:00:00Z": true, "2026-03-01T10:00:00.123Z": true, "2026-03-01T10:00:00": true, "2026-03-01": true, "": false, "soon": false} {
		if got := parseTime(in); (got != nil) != ok {
			t.Errorf("parseTime(%q) = %v", in, got)
		}
	}
	if scoreOf("not a vector") != nil {
		t.Error("an unreadable vector was scored")
	}
}
