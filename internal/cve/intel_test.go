package cve

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseKEV(t *testing.T) {
	entries, asOf, err := ParseKEV(strings.NewReader(`{"title": "Known Exploited Vulnerabilities", "dateReleased": "2026-04-02T15:00:01.1234Z",
		"vulnerabilities": [{"cveID": "CVE-2026-90001", "dateAdded": "2026-03-30"}, {"cveID": "cve-2026-90002", "dateAdded": ""}, {"cveID": "not-a-cve"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if asOf != "2026-04-02" || !reflect.DeepEqual(entries, []KEVEntry{{CVE: "CVE-2026-90001", Added: "2026-03-30"}, {CVE: "CVE-2026-90002"}}) {
		t.Errorf("kev = %+v as of %q", entries, asOf)
	}
	for name, body := range map[string]string{"not JSON": "x", "no list": `{"title": "something else"}`} {
		if _, _, err := ParseKEV(strings.NewReader(body)); err == nil {
			t.Errorf("%s was read as a catalogue", name)
		}
	}
}

func TestParseEPSS(t *testing.T) {
	file := "#model_version:v2025.03.14,score_date:2026-04-01T00:00:00+0000\ncve,epss,percentile\nCVE-2026-90001,0.97,0.999\ncve-2026-90002,0.0004,0.12\n"
	var got []EPSSEntry
	var early string
	asOf, err := ParseEPSS(strings.NewReader(file), func(e EPSSEntry) error {
		if early == "" {
			t.Error("a row came before the score date")
		}
		got = append(got, e)
		return nil
	}, func(d string) { early = d })
	if err != nil || asOf != "2026-04-01" || early != "2026-04-01" {
		t.Fatalf("epss as of %q (%q), %v", asOf, early, err)
	}
	if !reflect.DeepEqual(got, []EPSSEntry{{"CVE-2026-90001", 0.97, 0.999}, {"CVE-2026-90002", 0.0004, 0.12}}) {
		t.Errorf("rows = %+v", got)
	}
	if asOf, err := ParseEPSS(strings.NewReader("cve,epss,percentile\nCVE-2026-90003,0.5,0.5\n"), func(EPSSEntry) error { return nil }, nil); err != nil || asOf != "" {
		t.Errorf("a file without a date = %q, %v", asOf, err)
	}
	for name, body := range map[string]string{
		"empty":                 "",
		"another header":        "id,score\n",
		"a short row":           "cve,epss,percentile\nCVE-2026-90003,0.5\n",
		"not a CVE":             "cve,epss,percentile\nGHSA-1,0.5,0.5\n",
		"a score over one":      "cve,epss,percentile\nCVE-2026-90003,1.5,0.5\n",
		"a percentile not read": "cve,epss,percentile\nCVE-2026-90003,0.5,high\n",
		"a quote left open":     "cve,epss,percentile\n\"CVE-2026-90003,0.5,0.5\n",
	} {
		if _, err := ParseEPSS(strings.NewReader(body), func(EPSSEntry) error { return nil }, nil); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	stop := errors.New("store down")
	if _, err := ParseEPSS(strings.NewReader(file), func(EPSSEntry) error { return stop }, nil); !errors.Is(err, stop) {
		t.Errorf("a store that fails = %v", err)
	}
	if day("2026") != "" || day("2026-04-01") != "2026-04-01" {
		t.Error("day")
	}
}
