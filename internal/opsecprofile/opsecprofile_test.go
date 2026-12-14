package opsecprofile

import (
	"testing"

	"tester-harness/internal/attck"
)

func TestSignalsWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for _, s := range All() {
		if s.ID == "" || s.Signal == "" || s.Detection == "" || s.Category == "" || s.Fragility == "" {
			t.Errorf("signal %q has an empty required field: %+v", s.ID, s)
		}
		if ids[s.ID] {
			t.Errorf("duplicate signal id %q", s.ID)
		}
		ids[s.ID] = true
		if s.Technique != "" {
			if _, err := attck.Validate(s.Technique); err != nil {
				t.Errorf("signal %s technique %q invalid in ATT&CK v%s: %v", s.ID, s.Technique, attck.DatasetVersion, err)
			}
		}
	}
}

func TestByCategoryPartitionsAll(t *testing.T) {
	cats := Categories()
	if len(cats) == 0 {
		t.Fatal("no categories")
	}
	total := 0
	for _, c := range cats {
		n := len(ByCategory(c))
		if n == 0 {
			t.Errorf("category %q is listed but empty", c)
		}
		total += n
	}
	if total != len(All()) {
		t.Errorf("category partition (%d) != total signals (%d)", total, len(All()))
	}
	if ByCategory("nonexistent") != nil {
		t.Error("unknown category should return nil")
	}
}
