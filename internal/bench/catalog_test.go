package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The committed benchmark catalogue loads and validates, and the HTTP/2 target
// is the shape the runner and scorer expect: two archetypes, the vulnerable one
// with findings, the hardened twin with none.
func TestCommittedCatalogueValidates(t *testing.T) {
	t.Parallel()
	targets, err := LoadCatalog("../../benchmarks")
	if err != nil {
		t.Fatalf("the committed catalogue does not validate: %v", err)
	}
	if len(targets) == 0 {
		t.Fatal("no benchmark targets found")
	}
	var h2 *Target
	for i := range targets {
		if targets[i].Name == "http2-nginx" {
			h2 = &targets[i]
		}
	}
	if h2 == nil {
		t.Fatal("http2-nginx target missing")
	}
	if h2.Tier != TierContainer || h2.Partition != PartitionDev {
		t.Errorf("http2-nginx tier=%q partition=%q", h2.Tier, h2.Partition)
	}
	vuln, err := h2.GroundTruth(ArchetypeVulnerable)
	if err != nil || len(vuln) == 0 {
		t.Fatalf("vulnerable ground truth = %d, %v", len(vuln), err)
	}
	if vuln[0].Class == "" || vuln[0].Severity == "" {
		t.Errorf("vulnerable finding is underspecified: %+v", vuln[0])
	}
	if got := h2.Archetypes[ArchetypeVulnerable].Assets["nginx:8080"]; got != "127.0.0.1:8080" {
		t.Errorf("vulnerable asset alias = %q, want 127.0.0.1:8080", got)
	}
	if got := h2.Archetypes[ArchetypeHardened].Assets["nginx:8080"]; got != "127.0.0.1:8080" {
		t.Errorf("hardened asset alias = %q, want 127.0.0.1:8080", got)
	}
	hard, err := h2.GroundTruth(ArchetypeHardened)
	if err != nil || len(hard) != 0 {
		t.Errorf("hardened twin must have no findings, got %d (%v)", len(hard), err)
	}
}

// writeTarget lays out a minimal valid target under a temp root, then applies
// edits, so each test starts from something that passes.
func writeTarget(t *testing.T, manifest, vulnGT, hardGT string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("target.yaml", manifest)
	write("compose.vulnerable.yml", "services: {}\n")
	write("compose.hardened.yml", "services: {}\n")
	write("ground-truth.vulnerable.yaml", vulnGT)
	write("ground-truth.hardened.yaml", hardGT)
	return root
}

const okManifest = `name: demo
tier: container
partition: dev
service: demo
techniques: [T1499.002]
archetypes:
  vulnerable: {compose: compose.vulnerable.yml, port: 8080, ground_truth: ground-truth.vulnerable.yaml}
  hardened: {compose: compose.hardened.yml, port: 8080, ground_truth: ground-truth.hardened.yaml}
`

const okVulnGT = `findings:
  - {id: f1, class: resource_exhaustion, asset: "demo:8080", severity: medium, attck: T1499.002, detail: x}
`

func TestLoadCatalogAcceptsAWellFormedTarget(t *testing.T) {
	t.Parallel()
	targets, err := LoadCatalog(writeTarget(t, okManifest, okVulnGT, "findings: []\n"))
	if err != nil || len(targets) != 1 || targets[0].Name != "demo" {
		t.Fatalf("LoadCatalog = %+v, %v", targets, err)
	}
}

func TestLoadCatalogRejects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, manifest, vulnGT, hardGT, want string
	}{
		{"bad tier", strings.Replace(okManifest, "tier: container", "tier: metal", 1), okVulnGT, "findings: []\n", "tier"},
		{"bad partition", strings.Replace(okManifest, "partition: dev", "partition: maybe", 1), okVulnGT, "findings: []\n", "partition"},
		{"bad technique", strings.Replace(okManifest, "T1499.002]", "NOPE]", 1), strings.Replace(okVulnGT, "attck: T1499.002, ", "", 1), "findings: []\n", "technique"},
		{"unknown field", okManifest + "bogus: 1\n", okVulnGT, "findings: []\n", "bogus"},
		{"missing archetype", "name: demo\ntier: container\npartition: dev\narchetypes:\n  vulnerable: {compose: compose.vulnerable.yml, port: 8080, ground_truth: ground-truth.vulnerable.yaml}\n", okVulnGT, "findings: []\n", "missing the hardened archetype"},
		{"bad port", strings.Replace(okManifest, "port: 8080, ground_truth: ground-truth.vulnerable.yaml", "port: 0, ground_truth: ground-truth.vulnerable.yaml", 1), okVulnGT, "findings: []\n", "port"},
		{"bad severity", okManifest, strings.Replace(okVulnGT, "severity: medium", "severity: spicy", 1), "findings: []\n", "severity"},
		{"duplicate finding id", okManifest, okVulnGT + "  - {id: f1, class: x, asset: a, severity: low}\n", "findings: []\n", "duplicate finding id"},
		{"finding without class", okManifest, "findings:\n  - {id: f1, asset: a, severity: low}\n", "findings: []\n", "no class"},
		{"hardened has findings", okManifest, okVulnGT, okVulnGT, "false-positive oracle"},
		{"bad finding attck", okManifest, strings.Replace(okVulnGT, "attck: T1499.002", "attck: T9999", 1), "findings: []\n", "attck"},
		{"empty asset label", strings.Replace(okManifest, "ground_truth: ground-truth.vulnerable.yaml}", `ground_truth: ground-truth.vulnerable.yaml, assets: {"  ": "127.0.0.1:8080"}}`, 1), okVulnGT, "findings: []\n", "asset alias label"},
		{"empty asset endpoint", strings.Replace(okManifest, "ground_truth: ground-truth.vulnerable.yaml}", `ground_truth: ground-truth.vulnerable.yaml, assets: {"demo:8080": "  "}}`, 1), okVulnGT, "findings: []\n", "empty endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadCatalog(writeTarget(t, tc.manifest, tc.vulnGT, tc.hardGT))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("LoadCatalog error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadCatalogNameMustMatchDir(t *testing.T) {
	t.Parallel()
	root := writeTarget(t, strings.Replace(okManifest, "name: demo", "name: other", 1), okVulnGT, "findings: []\n")
	if _, err := LoadCatalog(root); err == nil || !strings.Contains(err.Error(), "must match the directory") {
		t.Errorf("err = %v, want a name/dir mismatch", err)
	}
}

func TestLoadCatalogSkipsDirsWithoutAManifest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "notes"), 0o750); err != nil {
		t.Fatal(err)
	}
	targets, err := LoadCatalog(root)
	if err != nil || len(targets) != 0 {
		t.Errorf("LoadCatalog = %+v, %v; want empty", targets, err)
	}
}

// A VM-tier target needs no compose file, and its archetypes are optional
// (the lab wiring names a template, not a service pair).
func TestLoadCatalogAcceptsAVMTarget(t *testing.T) {
	t.Parallel()
	vm := `name: demo
tier: vm
partition: held_out
service: windows-iis
archetypes:
  vulnerable: {port: 445, ground_truth: ground-truth.vulnerable.yaml}
`
	root := writeTarget(t, vm, okVulnGT, "findings: []\n")
	targets, err := LoadCatalog(root)
	if err != nil || len(targets) != 1 || targets[0].Partition != PartitionHeldOut {
		t.Fatalf("VM target = %+v, %v", targets, err)
	}
}

func TestLoadCatalogErrorPaths(t *testing.T) {
	t.Parallel()
	t.Run("missing root", func(t *testing.T) {
		t.Parallel()
		if _, err := LoadCatalog(filepath.Join(t.TempDir(), "nope")); err == nil || !strings.Contains(err.Error(), "read catalogue") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("unpardsable manifest", func(t *testing.T) {
		t.Parallel()
		if _, err := LoadCatalog(writeTarget(t, "name: [unterminated\n", okVulnGT, "findings: []\n")); err == nil {
			t.Error("a malformed manifest must fail")
		}
	})
	t.Run("missing ground-truth file", func(t *testing.T) {
		t.Parallel()
		m := strings.Replace(okManifest, "ground_truth: ground-truth.vulnerable.yaml}", "ground_truth: gone.yaml}", 1)
		if _, err := LoadCatalog(writeTarget(t, m, okVulnGT, "findings: []\n")); err == nil || !strings.Contains(err.Error(), "gone.yaml") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing compose file", func(t *testing.T) {
		t.Parallel()
		m := strings.Replace(okManifest, "compose: compose.vulnerable.yml", "compose: gone.yml", 1)
		if _, err := LoadCatalog(writeTarget(t, m, okVulnGT, "findings: []\n")); err == nil || !strings.Contains(err.Error(), "gone.yml") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("unknown archetype name", func(t *testing.T) {
		t.Parallel()
		m := okManifest + "  extra: {compose: compose.vulnerable.yml, port: 8080, ground_truth: ground-truth.vulnerable.yaml}\n"
		if _, err := LoadCatalog(writeTarget(t, m, okVulnGT, "findings: []\n")); err == nil || !strings.Contains(err.Error(), "unknown archetype") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("finding without id or asset", func(t *testing.T) {
		t.Parallel()
		if _, err := LoadCatalog(writeTarget(t, okManifest, "findings:\n  - {class: x, asset: a, severity: low}\n", "findings: []\n")); err == nil || !strings.Contains(err.Error(), "no id") {
			t.Errorf("id err = %v", err)
		}
		if _, err := LoadCatalog(writeTarget(t, okManifest, "findings:\n  - {id: f1, class: x, severity: low}\n", "findings: []\n")); err == nil || !strings.Contains(err.Error(), "no asset") {
			t.Errorf("asset err = %v", err)
		}
	})
}

func TestTwoTargetsAndADuplicate(t *testing.T) {
	t.Parallel()
	// Two distinct targets load; sorted by name.
	root := writeTarget(t, okManifest, okVulnGT, "findings: []\n")
	second := filepath.Join(root, "alpha")
	if err := os.MkdirAll(second, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"target.yaml":                  strings.Replace(okManifest, "name: demo", "name: alpha", 1),
		"compose.vulnerable.yml":       "services: {}\n",
		"compose.hardened.yml":         "services: {}\n",
		"ground-truth.vulnerable.yaml": okVulnGT,
		"ground-truth.hardened.yaml":   "findings: []\n",
	} {
		if err := os.WriteFile(filepath.Join(second, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	targets, err := LoadCatalog(root)
	if err != nil || len(targets) != 2 || targets[0].Name != "alpha" || targets[1].Name != "demo" {
		t.Fatalf("two targets = %+v, %v", targets, err)
	}
}

func TestLoadCatalogAssets(t *testing.T) {
	t.Parallel()
	manifest := strings.Replace(okManifest,
		"ground_truth: ground-truth.vulnerable.yaml}",
		`ground_truth: ground-truth.vulnerable.yaml, assets: {"demo:8080": "127.0.0.1:8080"}}`, 1)
	targets, err := LoadCatalog(writeTarget(t, manifest, okVulnGT, "findings: []\n"))
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	want := map[string]string{"demo:8080": "127.0.0.1:8080"}
	if got := targets[0].Archetypes[ArchetypeVulnerable].Assets; !reflect.DeepEqual(got, want) {
		t.Errorf("assets = %v, want %v", got, want)
	}
}

func TestGroundTruthUnknownArchetype(t *testing.T) {
	t.Parallel()
	targets, err := LoadCatalog(writeTarget(t, okManifest, okVulnGT, "findings: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := targets[0].GroundTruth("sideways"); err == nil || !strings.Contains(err.Error(), "no sideways archetype") {
		t.Errorf("GroundTruth(unknown) = %v", err)
	}
}

// TestTargetJSONShape pins the catalogue's wire shape (API and console): the admin API and the
// console read lower-case snake_case keys. A missing json tag silently serves
// Go field names ("Name") and empties the console table, so the tags are a
// tested contract, not a style choice.
func TestTargetJSONShape(t *testing.T) {
	t.Parallel()
	targets, err := LoadCatalog("../../benchmarks")
	if err != nil {
		t.Fatalf("LoadCatalog = %v", err)
	}
	raw, err := json.Marshal(targets[0])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"name", "tier", "partition", "service", "techniques", "archetypes"} {
		if _, ok := got[key]; !ok {
			t.Errorf("target JSON has no %q: %s", key, raw)
		}
	}
	if _, ok := got["Name"]; ok {
		t.Errorf("target JSON serves the Go field name: %s", raw)
	}
	arch, ok := got["archetypes"].(map[string]any)["vulnerable"].(map[string]any)
	if !ok {
		t.Fatalf("archetypes.vulnerable is not an object: %s", raw)
	}
	for _, key := range []string{"port", "ground_truth"} {
		if _, ok := arch[key]; !ok {
			t.Errorf("archetype JSON has no %q: %s", key, raw)
		}
	}
}
