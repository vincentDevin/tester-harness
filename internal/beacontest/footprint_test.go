package beacontest

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

func TestBeaconMarkerAndArtifactNamesCarryNoInternalID(t *testing.T) {
	for _, engID := range []int64{123456, 654321} {
		e, store, _, _ := newEngine(t)
		req := deployReq()
		req.EngagementID = engID
		req.TechniqueID = "linux-systemd-user-timer"
		row, err := e.Deploy(context.Background(), req)
		if err != nil {
			t.Fatalf("deploy for %d: %v", engID, err)
		}
		got, _ := store.Get(context.Background(), row.ID)
		id := strconv.FormatInt(engID, 10)
		all := got.Marker + " " + got.DeployCmd + " " + got.TeardownCmd + " " + got.VerifyCmd + " " + strings.Join(got.Files, " ")
		if strings.Contains(all, id) {
			t.Errorf("engagement %d: outbound artifact carries the internal id: %s", engID, all)
		}
		if strings.Contains(all, "HARNESS-TEST") || strings.Contains(all, "harness-") || strings.Contains(all, "com.harness") {
			t.Errorf("engagement %d: outbound artifact carries a fixed harness string: %s", engID, all)
		}
		if len(got.Marker) < 16 {
			t.Errorf("marker %q is too short to be random", got.Marker)
		}
	}

	// Configurable naming changes the names inside the rendered commands and
	// declared files.
	e, store, _, _ := newEngine(t)
	if err := e.SetArtifactPrefix("acme"); err != nil {
		t.Fatal(err)
	}
	req := deployReq()
	req.TechniqueID = "linux-systemd-user-timer"
	row, err := e.Deploy(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := store.Get(context.Background(), row.ID)
	wantName := "acme-" + got.Marker
	if !strings.Contains(got.DeployCmd, wantName) || !strings.Contains(strings.Join(got.Files, " "), wantName) {
		t.Errorf("configured artifact name %q missing from %q / %v", wantName, got.DeployCmd, got.Files)
	}
	if err := e.SetArtifactPrefix("bad prefix"); err == nil {
		t.Error("an invalid artifact prefix was accepted")
	}
	if err := e.SetArtifactPrefix(""); err != nil {
		t.Errorf("clearing the prefix = %v", err)
	}
}

// Every rendered technique is placeholder-complete and carries neither a
// fixed harness string nor an internal id.
func TestCatalogRendersCleanArtifacts(t *testing.T) {
	for _, tech := range Catalog() {
		r := tech.RenderNamed("cfg-marker", "marker-xyz", "http://listener.test/cb")
		all := r.Deploy + " " + r.Teardown + " " + r.Verify + " " + strings.Join(r.Files, " ")
		if strings.Contains(all, "{name}") || strings.Contains(all, "{marker}") || strings.Contains(all, "{listener}") {
			t.Errorf("%s: unrendered placeholder in %q", tech.ID, all)
		}
		if strings.Contains(all, "HARNESS-TEST") || strings.Contains(all, "com.harness") || strings.Contains(all, "harness-") {
			t.Errorf("%s: fixed harness string in rendered artifact: %q", tech.ID, all)
		}
	}
}
