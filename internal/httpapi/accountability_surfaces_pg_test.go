package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/vantage"
)

// TestConsoleSurfacesListMetadataNeverCapturedValues plants captured material
// and proves every console read returns its metadata but never its value.
func TestConsoleSurfacesListMetadataNeverCapturedValues(t *testing.T) {
	f := newPGFixture(t)
	ctx := context.Background()

	vantageStore := pgdb.NewVantageArtifacts(f.pool)
	f.deps.VantageArtifacts = vantageStore
	f.deps.CreatedArtifacts = pgdb.NewCreatedArtifacts(f.pool)
	vault, err := secretvault.New(pgdb.NewCapturedSecrets(f.pool), []byte("0123456789abcdef0123456789abcdef"), "test", zap.NewNop())
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	f.deps.Secrets = vault
	f.deps.Approvals = pgdb.NewApprovals(f.pool)
	f.deps.VantageNames = []string{"dmz"}
	f.deps.FootprintSeed = "instance-1"
	f.deps.EgressChain = "http://proxy.example:3128"

	const secretValue = "sup3r-s3cret-value-9f1c2"
	if _, err := vantageStore.Record(ctx, vantage.RecordInput{
		EngagementID: f.eng.ID, Kind: vantage.KindCredential, Label: "dmz login",
		Value: secretValue, Vantage: "dmz", Source: "test",
	}); err != nil {
		t.Fatalf("record vantage artifact: %v", err)
	}
	if _, err := f.deps.CreatedArtifacts.Create(ctx, artifactledger.Artifact{
		EngagementID: f.eng.ID, Kind: artifactledger.KindToken, Label: "demo token",
		Box: "lab-box", Teardown: "remove demo token", Status: artifactledger.StatusOutstanding,
	}); err != nil {
		t.Fatalf("create artifact: %v", err)
	}
	if _, err := vault.Capture(ctx, secretvault.CaptureInput{
		EngagementID: f.eng.ID, Kind: secretvault.KindPassword, Label: "dmz password",
		Value: secretValue, Source: "test",
	}); err != nil {
		t.Fatalf("capture secret: %v", err)
	}

	h := New(f.deps).Handler()
	paths := []string{
		"/api/engagements/" + f.id,
		"/api/engagements/" + f.id + "/findings",
		"/api/engagements/" + f.id + "/vantages",
		"/api/engagements/" + f.id + "/created-artifacts",
		"/api/engagements/" + f.id + "/captured-secrets",
		"/api/accountability/floor",
		"/api/activity?engagement_id=" + f.id,
		"/api/approvals",
		"/api/vulnerabilities?limit=200",
		"/api/engagements/" + f.id + "/report",
		"/api/mcp-connections",
	}
	for _, path := range paths {
		rec := get(h, path)
		if rec.Code != 200 {
			t.Errorf("GET %s = %d %s", path, rec.Code, rec.Body)
			continue
		}
		if strings.Contains(rec.Body.String(), secretValue) {
			t.Errorf("GET %s returned the captured secret value", path)
		}
	}

	var surfaces struct {
		Items []VantageSurface `json:"items"`
	}
	rec := get(h, "/api/engagements/"+f.id+"/vantages")
	if err := json.Unmarshal(rec.Body.Bytes(), &surfaces); err != nil {
		t.Fatal(err)
	}
	if len(surfaces.Items) != 1 || surfaces.Items[0].Vantage != "dmz" {
		t.Fatalf("vantages = %+v, want exactly the dmz vantage", surfaces.Items)
	}
	dmz := surfaces.Items[0]
	if dmz.Profile.UserAgent == "" || dmz.Profile.TLSProfile == "" || dmz.Profile.H2Profile == "" ||
		dmz.Profile.PacingDistribution == "" || len(dmz.Profile.HeaderOrder) == 0 {
		t.Errorf("vantage profile is incomplete: %+v", dmz.Profile)
	}
	if dmz.Credentials != 1 || len(dmz.Captured) != 1 || dmz.EgressChain != "http://proxy.example:3128" {
		t.Errorf("vantage material = %+v", dmz)
	}
	if strings.Contains(rec.Body.String(), secretValue) {
		t.Error("the vantage surface returned the captured value")
	}

	rec = get(h, "/api/engagements/"+f.id+"/created-artifacts")
	if !strings.Contains(rec.Body.String(), "demo token") || !strings.Contains(rec.Body.String(), "outstanding") {
		t.Errorf("created artifacts = %s", rec.Body)
	}
	rec = get(h, "/api/engagements/"+f.id+"/captured-secrets")
	if !strings.Contains(rec.Body.String(), secretvault.KindPassword) || !strings.Contains(rec.Body.String(), "dmz password") {
		t.Errorf("captured-secret metadata = %s", rec.Body)
	}
}
