package beacontest

import (
	"strings"
	"testing"

	"tester-harness/internal/attck"
)

func TestCatalogWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for _, tc := range Catalog() {
		if tc.ID == "" || tc.Name == "" || tc.OS == "" {
			t.Errorf("technique %q missing id/name/os", tc.ID)
		}
		if ids[tc.ID] {
			t.Errorf("duplicate technique id %q", tc.ID)
		}
		ids[tc.ID] = true
		if _, err := attck.Validate(tc.ATTCK); err != nil {
			t.Errorf("%s: ATT&CK %q invalid in v%s: %v", tc.ID, tc.ATTCK, attck.DatasetVersion, err)
		}
		if tc.Kind != KindBeacon && tc.Kind != KindPersistence {
			t.Errorf("%s: bad kind %q", tc.ID, tc.Kind)
		}
		if tc.Deploy == "" || tc.Teardown == "" {
			t.Errorf("%s: must have both deploy and teardown", tc.ID)
		}
		if tc.NeedsListener && !strings.Contains(tc.Deploy, "{listener}") {
			t.Errorf("%s: NeedsListener but deploy has no {listener} placeholder", tc.ID)
		}
		// Persistence techniques must reference the marker in teardown so cleanup
		// targets only this test's artifact.
		if tc.Kind == KindPersistence && !strings.Contains(tc.Teardown, "{marker}") && !strings.Contains(tc.Teardown, "{name}") {
			t.Errorf("%s: persistence teardown must reference {marker} or {name}", tc.ID)
		}
	}
}

func TestRenderSubstitutes(t *testing.T) {
	tc, ok := Lookup("linux-cron-beacon")
	if !ok {
		t.Fatal("linux-cron-beacon missing")
	}
	r := tc.Render("e1-abcd", "http://listener.test/cb")
	if strings.Contains(r.Deploy, "{marker}") || strings.Contains(r.Deploy, "{listener}") {
		t.Errorf("deploy not fully rendered: %s", r.Deploy)
	}
	if !strings.Contains(r.Deploy, "e1-abcd") || !strings.Contains(r.Deploy, "http://listener.test/cb") {
		t.Errorf("deploy missing substituted values: %s", r.Deploy)
	}
	if !strings.Contains(r.Teardown, "e1-abcd") {
		t.Errorf("teardown must target the marker: %s", r.Teardown)
	}
}

func TestLookupUnknown(t *testing.T) {
	if _, ok := Lookup("does-not-exist"); ok {
		t.Error("unknown technique should not be found")
	}
}

// Render fills the marker into the files a technique declares, and a
// technique that writes no file the harness can name declares none.
func TestRenderFiles(t *testing.T) {
	t.Parallel()
	systemd, _ := Lookup("linux-systemd-user-timer")
	got := systemd.Render("m9", "http://l.test").Files
	if len(got) != 2 || got[0] != "$HOME/.config/systemd/user/m9.service" || got[1] != "$HOME/.config/systemd/user/m9.timer" {
		t.Errorf("systemd files = %v", got)
	}
	for _, id := range []string{"linux-cron-beacon", "windows-run-key", "beacon-http"} {
		tech, _ := Lookup(id)
		if files := tech.Render("m9", "http://l.test").Files; files != nil {
			t.Errorf("%s declares files %v; its artifact has no path the harness knows", id, files)
		}
	}
}
