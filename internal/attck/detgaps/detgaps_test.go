package detgaps

import (
	"testing"

	"tester-harness/internal/attck"
)

func TestEmbeddedDatasetLoads(t *testing.T) {
	if data.DatasetVersion == "" {
		t.Fatal("dataset version empty — embed/parse failed")
	}
	if len(data.Techniques) < 100 {
		t.Fatalf("expected ~123 techniques, got %d", len(data.Techniques))
	}
	if Source() == "" {
		t.Error("source should be set")
	}
}

// TestSummaryReleaseMatchesCatalogue is the #116 guard: the embedded coverage
// summary and the attck catalogue must name the same ATT&CK release, and every
// technique the summary scores must exist in that catalogue. Otherwise a gap
// report resolves names against a release the IDs don't belong to and prints
// blank or wrong names.
func TestSummaryReleaseMatchesCatalogue(t *testing.T) {
	if data.DatasetVersion != attck.DatasetVersion {
		t.Fatalf("detection summary release %q != catalogue release %q — regenerate one so both name the same ATT&CK release",
			data.DatasetVersion, attck.DatasetVersion)
	}
	if data.TechniqueCount != len(data.Techniques) {
		t.Errorf("technique_count %d != actual technique entries %d", data.TechniqueCount, len(data.Techniques))
	}
	for id := range data.Techniques {
		if !attck.Valid(id) {
			t.Errorf("summary technique %s is not in the v%s catalogue — a release mismatch will print blank names in gap reports",
				id, attck.DatasetVersion)
		}
	}
}

func TestLookupKnownAndUnknown(t *testing.T) {
	if !Covered("T1595.002") {
		t.Error("T1595.002 (vulnerability scanning) should be covered by the pack")
	}
	// T1003 (OS Credential Dumping) is a known blind spot in this pack.
	if Covered("T1003") {
		t.Error("T1003 unexpectedly covered; dataset changed — revisit the blind-spot assertion")
	}
	if _, ok := Lookup("T9999"); ok {
		t.Error("nonexistent technique must not be covered")
	}
}

func TestBuildGapReportSeparatesBlindSpots(t *testing.T) {
	tt := map[string][]string{
		"impacket": {"T1003", "T1021.002", "T1558.003"},
		"nmap":     {"T1046"},
	}
	rep := BuildGapReport(tt, "19.2")
	if rep.TechniquesExercised != 4 {
		t.Fatalf("exercised = %d, want 4", rep.TechniquesExercised)
	}
	if rep.BlindSpots < 1 {
		t.Fatalf("expected at least one blind spot (T1003), got %d", rep.BlindSpots)
	}
	if rep.WithDetection+rep.BlindSpots != rep.TechniquesExercised {
		t.Errorf("covered(%d)+blind(%d) != exercised(%d)", rep.WithDetection, rep.BlindSpots, rep.TechniquesExercised)
	}
	if rep.Techniques[0].DetectionAvailable {
		t.Errorf("blind spots should sort first, got %+v", rep.Techniques[0])
	}
	for _, row := range rep.Techniques {
		if row.Technique == "T1003" {
			if row.DetectionAvailable {
				t.Error("T1003 should be a blind spot")
			}
			if len(row.Tools) == 0 || row.Tools[0] != "impacket" {
				t.Errorf("T1003 should be attributed to impacket, got %v", row.Tools)
			}
		}
	}
	if rep.DetectionATTCKVersion == "" || rep.OffensiveATTCKVersion != "19.2" {
		t.Error("report should carry both ATT&CK versions")
	}
}

func TestBuildGapReportOrder(t *testing.T) {
	rep := BuildGapReport(map[string][]string{
		"a": {"T1021.006", "T1046", "T1003", "T1021.002"},
		"b": {"T1558.003", "T1001"},
	}, "19.2")
	want := []string{"T1001", "T1003", "T1046", "T1021.002", "T1021.006", "T1558.003"}
	if len(rep.Techniques) != len(want) {
		t.Fatalf("techniques = %+v", rep.Techniques)
	}
	for i, row := range rep.Techniques {
		if row.Technique != want[i] {
			t.Errorf("row %d = %s, want %s: blind spots first, then strongest detection, then by ID", i, row.Technique, want[i])
		}
	}
}
