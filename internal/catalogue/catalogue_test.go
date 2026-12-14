package catalogue

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadSample(t *testing.T) []Entry {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "modules_metadata_sample.json"))
	if err != nil {
		t.Fatalf("open sample: %v", err)
	}
	defer f.Close()
	entries, err := ParseMetasploit(f, "6.5.2-0kali1@sha256:deadbeefcafe")
	if err != nil {
		t.Fatalf("ParseMetasploit: %v", err)
	}
	return entries
}

func find(t *testing.T, entries []Entry, module string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Module == module {
			return e
		}
	}
	t.Fatalf("module %q not in parsed entries", module)
	return Entry{}
}

func TestParseMetasploit(t *testing.T) {
	entries := loadSample(t)

	// Auxiliary modules are excluded: this catalogue answers "what can exploit
	// this", and C2 has no meaningful way to gate a module that cannot.
	for _, e := range entries {
		if strings.HasPrefix(e.Module, "auxiliary/") {
			t.Errorf("auxiliary module %q was imported as an exploit", e.Module)
		}
	}
	if len(entries) != 5 {
		t.Fatalf("parsed %d exploit entries, want 5 (6 modules, one auxiliary)", len(entries))
	}

	// Entries are sorted, so two imports of the same source are diffable.
	if !slices.IsSortedFunc(entries, func(a, b Entry) int { return strings.Compare(a.Module, b.Module) }) {
		t.Error("entries are not sorted by module")
	}

	eb := find(t, entries, "exploit/windows/smb/ms17_010_eternalblue")
	if eb.Rank != RankAverage {
		t.Errorf("EternalBlue rank = %d, want %d (Average — it can crash the target)", eb.Rank, RankAverage)
	}
	if !eb.SupportsCheck {
		t.Error("EternalBlue should report a non-exploitative check")
	}
	if eb.DisclosureDate == nil || eb.DisclosureDate.Format("2006-01-02") != "2017-03-14" {
		t.Errorf("disclosure date = %v", eb.DisclosureDate)
	}
	if eb.CatalogueVersion != "6.5.2-0kali1@sha256:deadbeefcafe" {
		t.Errorf("catalogue version not stamped: %q", eb.CatalogueVersion)
	}

	// References are split by kind, uppercased, deduped and sorted. URL- and
	// MSB- entries are dropped because nothing selects on them.
	if !slices.Equal(eb.CVEs, []string{"CVE-2017-0143", "CVE-2017-0144"}) {
		t.Errorf("CVEs = %v", eb.CVEs)
	}
	if !slices.Equal(eb.ATTCKTechniqueIDs, []string{"T1210"}) {
		t.Errorf("ATT&CK ids = %v — must be stored bare to match internal/attck", eb.ATTCKTechniqueIDs)
	}
	if !slices.Equal(eb.EDBIDs, []string{"42030"}) {
		t.Errorf("EDB ids = %v", eb.EDBIDs)
	}
	if !eb.HasCVE("cve-2017-0144") {
		t.Error("HasCVE is not case-insensitive")
	}

	// A date that will not parse is dropped, never defaulted — a zero date
	// would sort as the oldest exploit in the catalogue and bias the ranking.
	nd := find(t, entries, "exploit/linux/http/no_date_module")
	if nd.DisclosureDate != nil {
		t.Errorf("unparseable date became %v instead of being dropped", nd.DisclosureDate)
	}
	// Ports are deduped, sorted, and out-of-range values discarded.
	if !slices.Equal(nd.Ports, []int{80}) {
		t.Errorf("ports = %v, want [80] (0 and 99999 are not ports; 80 was duplicated)", nd.Ports)
	}
}

// An import with no version cannot support a retest, so it is refused rather
// than stamped with a placeholder.
func TestParseMetasploitRequiresVersion(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "modules_metadata_sample.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	if _, err := ParseMetasploit(f, "  "); err == nil {
		t.Fatal("parsed a catalogue with no version")
	}
}

// Pointing the parser at the wrong file must fail loudly. Importing nothing
// silently would leave selection answering "no candidates" forever, with no
// error anywhere to explain it.
func TestParseMetasploitRejectsEmpty(t *testing.T) {
	for _, body := range []string{`{}`, `{"x":{"type":"auxiliary","fullname":"auxiliary/x"}}`} {
		if _, err := ParseMetasploit(strings.NewReader(body), "v1"); err == nil {
			t.Errorf("accepted a source with no exploit modules: %s", body)
		}
	}
	if _, err := ParseMetasploit(strings.NewReader("not json"), "v1"); err == nil {
		t.Error("accepted a non-JSON source")
	}
}

func TestRankName(t *testing.T) {
	if RankName(RankExcellent) != "Excellent" || RankName(RankManual) != "Manual" {
		t.Error("known ranks render wrongly")
	}
	// An unrecognised rank must not be rounded to a neighbour: presenting an
	// unparsed rank as "Normal" would misstate how reliable an exploit is.
	if got := RankName(451); got != "Unknown" {
		t.Errorf("RankName(451) = %q, want Unknown", got)
	}
}

func TestFormatVersion(t *testing.T) {
	if got := FormatVersion("6.5.2", "sha256:abc"); got != "6.5.2@sha256:abc" {
		t.Errorf("FormatVersion = %q", got)
	}
	if got := FormatVersion("", "sha256:abc"); got != "sha256:abc" {
		t.Errorf("digest-only version = %q", got)
	}
	if got := FormatVersion("6.5.2", ""); got != "6.5.2" {
		t.Errorf("version-only = %q", got)
	}
}
