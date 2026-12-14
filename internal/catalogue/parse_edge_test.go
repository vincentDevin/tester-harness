package catalogue

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseMetasploitEdgeCases(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "modules_metadata_edge.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := ParseMetasploit(f, "v1")
	if err != nil {
		t.Fatal(err)
	}
	var mods []string
	for _, e := range entries {
		mods = append(mods, e.Module)
	}
	want := []string{"exploit/linux/http/zeta_rce", "exploit/multi/misc/alpha", "exploit/multi/misc/beta", "exploit/unix/misc/keyonly"}
	if !reflect.DeepEqual(mods, want) {
		t.Fatalf("modules = %v, want %v", mods, want)
	}

	z := find(t, entries, "exploit/linux/http/zeta_rce")
	if z.Name != "Zeta RCE" || z.Description != "desc" || z.Platform != "Linux" || z.Arch != "x64" {
		t.Errorf("fields not trimmed: %+v", z)
	}
	if !z.SupportsCheck || !z.PostAuth || z.Catalogue != SourceMetasploit || z.CatalogueVersion != "v1" {
		t.Errorf("flags/provenance wrong: %+v", z)
	}
	if !reflect.DeepEqual(z.CVEs, []string{"CVE-2020-9999", "CVE-2021-0001"}) {
		t.Errorf("CVEs = %v", z.CVEs)
	}
	if !reflect.DeepEqual(z.ATTCKTechniqueIDs, []string{"T1190"}) || !reflect.DeepEqual(z.EDBIDs, []string{"123"}) {
		t.Errorf("attck/edb = %v / %v", z.ATTCKTechniqueIDs, z.EDBIDs)
	}
	if !reflect.DeepEqual(z.Ports, []int{80, 443}) {
		t.Errorf("ports = %v", z.Ports)
	}
	if !reflect.DeepEqual(z.SessionTypes, []string{"meterpreter", "shell"}) {
		t.Errorf("session types = %v", z.SessionTypes)
	}
	if z.DisclosureDate == nil || !z.DisclosureDate.Equal(time.Date(2021, 3, 4, 5, 6, 7, 0, time.UTC)) {
		t.Errorf("RFC3339 date = %v", z.DisclosureDate)
	}

	k := find(t, entries, "exploit/unix/misc/keyonly")
	if k.DisclosureDate == nil || !k.DisclosureDate.Equal(time.Date(2019, 7, 8, 7, 10, 11, 0, time.UTC)) {
		t.Errorf("offset date = %v", k.DisclosureDate)
	}
	if len(k.SessionTypes) != 0 {
		t.Errorf("false session_types = %v", k.SessionTypes)
	}

	// Malformed session_types and dates degrade to empty rather than failing the import.
	a := find(t, entries, "exploit/multi/misc/alpha")
	if a.DisclosureDate != nil || len(a.SessionTypes) != 0 {
		t.Errorf("malformed fields kept: %+v", a)
	}
	if b := find(t, entries, "exploit/multi/misc/beta"); len(b.SessionTypes) != 0 || len(b.Ports) != 0 {
		t.Errorf("null fields kept: %+v", b)
	}
}

func TestParseMetasploitMalformed(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{"truncated", `{"a": {"type": "exploit"`, "parse metasploit metadata"},
		{"wrong shape", `[1,2]`, "parse metasploit metadata"},
		{"wrong field type", `{"a": {"type": "exploit", "rank": "high"}}`, "parse metasploit metadata"},
		{"blank module name", `{"  ": {"type": "exploit"}}`, "no exploit modules"},
		{"empty object", `{}`, "no modules"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseMetasploit(strings.NewReader(tt.body), "v1")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestRankNameAll(t *testing.T) {
	for rank, want := range map[int]string{
		RankExcellent: "Excellent", RankGreat: "Great", RankGood: "Good", RankNormal: "Normal",
		RankAverage: "Average", RankLow: "Low", RankManual: "Manual", -1: "Unknown",
	} {
		if got := RankName(rank); got != want {
			t.Errorf("RankName(%d) = %q, want %q", rank, got, want)
		}
	}
}

func TestHasCVE(t *testing.T) {
	e := Entry{CVEs: []string{"CVE-2021-0001"}}
	if !e.HasCVE(" cve-2021-0001 ") {
		t.Error("case/space-insensitive match failed")
	}
	if e.HasCVE("CVE-2021-0002") || (Entry{}).HasCVE("CVE-2021-0001") {
		t.Error("unexpected match")
	}
}

func TestRankTieBreakers(t *testing.T) {
	d := func(y int) *time.Time { v := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC); return &v }
	base := func(mod string) Entry {
		return Entry{Module: mod, CVEs: []string{"CVE-2024-1"}}
	}
	hi, lo := base("exploit/x/hi"), base("exploit/x/lo")
	hi.Rank, lo.Rank = RankGreat, RankLow

	chk, nochk := base("exploit/x/chk"), base("exploit/x/nochk")
	chk.SupportsCheck = true

	newer, older, undated := base("exploit/x/newer"), base("exploit/x/older"), base("exploit/x/undated")
	newer.DisclosureDate, older.DisclosureDate = d(2023), d(2020)

	sameA, sameB := base("exploit/x/a"), base("exploit/x/b")
	sameA.DisclosureDate, sameB.DisclosureDate = d(2022), d(2022)

	tests := []struct {
		name    string
		in      []Entry
		wantTop string
	}{
		{"rank", []Entry{lo, hi}, "exploit/x/hi"},
		{"newer date", []Entry{older, newer}, "exploit/x/newer"},
		{"dated beats undated", []Entry{undated, older}, "exploit/x/older"},
		{"undated loses (reversed)", []Entry{older, undated}, "exploit/x/older"},
		{"module name on full tie", []Entry{sameB, sameA}, "exploit/x/a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Rank(tt.in, Criteria{CVEs: []string{"CVE-2024-1"}})
			if len(got) != len(tt.in) || got[0].Module != tt.wantTop {
				t.Errorf("got %v, want top %s", modules(got), tt.wantTop)
			}
		})
	}

	// Equal score and rank: SupportsCheck decides.
	if !less(Candidate{Entry: chk, Score: 5}, Candidate{Entry: nochk, Score: 5}) ||
		less(Candidate{Entry: nochk, Score: 5}, Candidate{Entry: chk, Score: 5}) {
		t.Error("SupportsCheck should break score/rank ties")
	}
}
