package attck

import (
	"slices"
	"strings"
	"testing"
)

// The pinned dataset. Bumping ATT&CK means changing DATASET in
// scripts/gen-attck-techniques.py and these two constants together, as one
// reviewable act — see BACKLOG.md for the full procedure.
const (
	wantVersion = "19.2"
	wantCount   = 858
)

// TestCatalogueIsComplete guards against a truncated, partially-written or
// version-drifting regeneration. These are EXACT assertions, not floors: the
// generator's source is version-pinned, so "roughly the right number of
// techniques from roughly the right dataset" is not a thing we accept. A
// regeneration that silently pulled v20 and dropped to 810 techniques used to
// pass this suite green.
func TestCatalogueIsComplete(t *testing.T) {
	if got := Count(); got != wantCount {
		t.Fatalf("catalogue has %d techniques, want exactly %d — regeneration drifted or truncated", got, wantCount)
	}
	if DatasetVersion != wantVersion {
		t.Fatalf("DatasetVersion = %q, want %q — the pinned source and the assertions disagree", DatasetVersion, wantVersion)
	}
}

// TestTacticOrderIsKillChainOrder is a hard-coded tripwire against a generated
// axis. The axis is derived from the bundle's matrix object, so this test is
// the thing that makes an upstream reorder or rename LOUD rather than silent.
//
// Note v19 renamed TA0005 defense-evasion → stealth and added TA0112
// defense-impairment: there are 15 tactics, not the 14 most references list.
func TestTacticOrderIsKillChainOrder(t *testing.T) {
	want := []string{
		"reconnaissance", "resource-development", "initial-access", "execution",
		"persistence", "privilege-escalation", "stealth", "defense-impairment",
		"credential-access", "discovery", "lateral-movement", "collection",
		"command-and-control", "exfiltration", "impact",
	}
	got := TacticOrder()
	if len(got) != len(want) {
		t.Fatalf("TacticOrder() has %d tactics, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("TacticOrder()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if _, ok := TacticName("defense-evasion"); !ok {
		t.Error("TacticName(\"defense-evasion\") should resolve via the legacy alias")
	}
}

// TestEveryTechniqueHasATacticAndPlatform is the assertion the whole item
// exists for: a silently empty tactic set is the failure mode that would make
// D4's heatmap quietly wrong. Verified to hold for all 858 entries in v19.2,
// deprecated ones included, so it runs unconditionally rather than carving out
// exceptions.
func TestEveryTechniqueHasATacticAndPlatform(t *testing.T) {
	known := make(map[string]bool, len(tacticAxis))
	for _, tac := range tacticAxis {
		known[tac.Shortname] = true
	}
	for id := range techniques {
		tactics := Tactics(id)
		if len(tactics) == 0 {
			t.Errorf("%s has no tactics", id)
		}
		for _, short := range tactics {
			if !known[short] {
				t.Errorf("%s cites tactic %q, absent from TacticOrder()", id, short)
			}
		}
		if len(Platforms(id)) == 0 {
			t.Errorf("%s has no platforms", id)
		}
	}
}

// TestTacticsAreInMatrixOrder proves the generator normalized MITRE's ordering.
// The raw bundle ships T1055.011 as [stealth, privilege-escalation]; without
// normalization every regeneration produces reordering noise that hides real
// changes.
func TestTacticsAreInMatrixOrder(t *testing.T) {
	rank := make(map[string]int, len(tacticAxis))
	for i, tac := range tacticAxis {
		rank[tac.Shortname] = i
	}
	for id := range techniques {
		tactics := Tactics(id)
		for i := 1; i < len(tactics); i++ {
			if rank[tactics[i-1]] >= rank[tactics[i]] {
				t.Errorf("%s tactics %v are not in matrix order", id, tactics)
				break
			}
		}
	}
	if got := Tactics("T1055.011"); len(got) != 2 || got[0] != "privilege-escalation" || got[1] != "stealth" {
		t.Errorf("Tactics(T1055.011) = %v, want [privilege-escalation stealth]", got)
	}
}

// TestSubTechniqueTacticsMatchParent encodes an EMPIRICAL property of v19.2 —
// all 493 sub-techniques carry their parent's exact tactic set — not a
// structural guarantee of ATT&CK. It is deliberately a tripwire: if MITRE ever
// gives a sub-technique a narrower set, a human should look rather than have
// the heatmap silently change shape. Whoever bumps the dataset may need to
// relax it to a subset check.
func TestSubTechniqueTacticsMatchParent(t *testing.T) {
	subs := 0
	for id := range techniques {
		parent, _, found := strings.Cut(id, ".")
		if !found {
			continue
		}
		subs++
		if _, ok := techniques[parent]; !ok {
			t.Errorf("%s is an orphan — parent %s is not catalogued", id, parent)
			continue
		}
		got, want := Tactics(id), Tactics(parent)
		if !slices.Equal(got, want) {
			t.Errorf("%s tactics %v differ from parent %s %v", id, got, parent, want)
		}
	}
	if subs == 0 {
		t.Fatal("no sub-techniques found — the catalogue looks wrong")
	}
}

// TestAccessorsReturnCopies: the catalogue is package state shared by every
// caller. A heatmap that sorts a cell's tactics in place must not corrupt it.
func TestAccessorsReturnCopies(t *testing.T) {
	const id = "T1055.011"
	first := Tactics(id)
	if len(first) < 2 {
		t.Fatalf("Tactics(%s) = %v, want at least 2 for this test", id, first)
	}
	first[0] = "mutated"
	if second := Tactics(id); second[0] == "mutated" {
		t.Error("Tactics returned a live reference to the catalogue")
	}

	p := Platforms(id)
	if len(p) == 0 {
		t.Fatalf("Platforms(%s) is empty", id)
	}
	p[0] = "mutated"
	if second := Platforms(id); second[0] == "mutated" {
		t.Error("Platforms returned a live reference to the catalogue")
	}

	order := TacticOrder()
	order[0] = "mutated"
	if TacticOrder()[0] == "mutated" {
		t.Error("TacticOrder returned a live reference to the axis")
	}
}

// TestUnknownIDHasNoTactics: nil must mean "unknown ID", never "known but
// empty" — a caller may treat an empty result as unknown without a re-lookup.
func TestUnknownIDHasNoTactics(t *testing.T) {
	for _, id := range []string{"T9999", "T9999.001", "", "nonsense"} {
		if got := Tactics(id); got != nil {
			t.Errorf("Tactics(%q) = %v, want nil", id, got)
		}
		if got := Platforms(id); got != nil {
			t.Errorf("Platforms(%q) = %v, want nil", id, got)
		}
	}
}

// TestDeprecatedTechniquesKeepTactics: findings recorded against a retired ID
// must stay renderable on the heatmap. Deprecated entries are still valid (see
// Valid's doc comment), so they keep their axis too.
func TestDeprecatedTechniquesKeepTactics(t *testing.T) {
	found := false
	for id := range techniques {
		if !Deprecated(id) {
			continue
		}
		found = true
		if len(Tactics(id)) == 0 {
			t.Errorf("deprecated %s lost its tactics", id)
		}
	}
	if !found {
		t.Fatal("no deprecated techniques in the catalogue — expected 161 in v19.2")
	}
}

// TestAllEnumeratesTheCatalogue: D4 renders a cell per technique, including
// ones never attempted, so it needs the universe rather than point lookups.
func TestAllEnumeratesTheCatalogue(t *testing.T) {
	all := All()
	if len(all) != wantCount {
		t.Fatalf("All() returned %d entries, want %d", len(all), wantCount)
	}
	if !slices.IsSortedFunc(all, func(a, b Entry) int { return strings.Compare(a.ID, b.ID) }) {
		t.Error("All() is not sorted by ID — callers depend on deterministic output")
	}
	for _, e := range all {
		if e.ID == "" || e.Name == "" || len(e.Tactics) == 0 || len(e.Platforms) == 0 {
			t.Errorf("All() entry %+v is incomplete", e)
			break
		}
	}
	// Defensive copies: the catalogue is shared package state.
	all[0].Tactics[0] = "mutated"
	if All()[0].Tactics[0] == "mutated" {
		t.Error("All() returned live references into the catalogue")
	}
}

// TestTechniquesForCoversEveryTactic: the heatmap builds one column per tactic,
// and every column must be populated and consistent with the per-ID accessor.
func TestTechniquesForCoversEveryTactic(t *testing.T) {
	seen := 0
	for _, short := range TacticOrder() {
		ids := TechniquesFor(short)
		if len(ids) == 0 {
			t.Errorf("tactic %q has no techniques", short)
			continue
		}
		if !slices.IsSorted(ids) {
			t.Errorf("TechniquesFor(%q) is not sorted", short)
		}
		for _, id := range ids {
			if !slices.Contains(Tactics(id), short) {
				t.Errorf("TechniquesFor(%q) returned %s, which does not list that tactic", short, id)
				break
			}
		}
		seen += len(ids)
	}
	if seen < wantCount {
		t.Errorf("tactic columns cover %d technique slots, want at least %d", seen, wantCount)
	}
	if got := TechniquesFor("not-a-tactic"); got != nil {
		t.Errorf("TechniquesFor(not-a-tactic) = %v, want nil", got)
	}
	// The legacy alias must resolve to the same column as the current name.
	if !slices.Equal(TechniquesFor("defense-evasion"), TechniquesFor("stealth")) {
		t.Error("TechniquesFor(defense-evasion) should be the stealth column")
	}
}

// TestNormalizeTactic covers the curated rename map and its pass-through.
func TestNormalizeTactic(t *testing.T) {
	cases := map[string]string{
		"defense-evasion":   "stealth",
		"Defense-Evasion":   "stealth",
		"  defense-evasion": "stealth",
		"stealth":           "stealth",
		"execution":         "execution",
		"not-a-tactic":      "not-a-tactic",
	}
	for in, want := range cases {
		if got := NormalizeTactic(in); got != want {
			t.Errorf("NormalizeTactic(%q) = %q, want %q", in, got, want)
		}
	}
	if name, ok := TacticName("defense-evasion"); !ok || name != "Stealth" {
		t.Errorf("TacticName(defense-evasion) = (%q, %v), want (Stealth, true)", name, ok)
	}
	if id, ok := TacticID("stealth"); !ok || id != "TA0005" {
		t.Errorf("TacticID(stealth) = (%q, %v), want (TA0005, true)", id, ok)
	}
	if _, ok := TacticName("not-a-tactic"); ok {
		t.Error("TacticName(not-a-tactic) should report unknown")
	}
}

func TestValidKnownTechniques(t *testing.T) {
	// A parent technique and a sub-technique, both long-standing.
	for _, id := range []string{"T1059", "T1059.001", "T1078", "T1190"} {
		if !Valid(id) {
			t.Errorf("Valid(%q) = false, want true", id)
		}
		if name, ok := Name(id); !ok || name == "" {
			t.Errorf("Name(%q) = (%q, %v), want a name", id, name, ok)
		}
	}
	if !IsSubTechnique("T1059.001") {
		t.Error("IsSubTechnique(T1059.001) = false, want true")
	}
	if IsSubTechnique("T1059") {
		t.Error("IsSubTechnique(T1059) = true, want false")
	}
}

// The whole point of the package: an ID that is well-FORMED but does not exist
// must be rejected. This is the shape an LLM hallucination takes — plausible
// structure, no referent.
func TestRejectsWellFormedButUnknown(t *testing.T) {
	for _, id := range []string{"T9999", "T1059.999", "T0000"} {
		if Valid(id) {
			t.Errorf("Valid(%q) = true, want false — structure is not existence", id)
		}
		if _, err := Validate(id); err == nil {
			t.Errorf("Validate(%q) = nil error, want rejection", id)
		}
	}
}

func TestRejectsMalformed(t *testing.T) {
	for _, id := range []string{"TA0001", "1059", "T105", "T10590", "nmap", "T1059.1", "T1059.0001"} {
		if _, err := Validate(id); err == nil {
			t.Errorf("Validate(%q) = nil error, want rejection", id)
		}
	}
}

func TestNormalizeAndValidate(t *testing.T) {
	got, err := Validate("  t1059.001 ")
	if err != nil {
		t.Fatalf("Validate(lowercase, padded) = %v, want success", err)
	}
	if got != "T1059.001" {
		t.Fatalf("Validate() = %q, want normalized T1059.001", got)
	}
}

// The field is optional: refusing to guess is a legitimate answer, and storing
// nothing beats storing a fabrication.
func TestEmptyIsAllowed(t *testing.T) {
	got, err := Validate("   ")
	if err != nil || got != "" {
		t.Fatalf("Validate(blank) = (%q, %v), want (\"\", nil)", got, err)
	}
}

// Deprecated techniques stay valid so historical findings do not become invalid
// when MITRE retires an ID.
func TestDeprecatedTechniquesRemainValid(t *testing.T) {
	var deprecated string
	for id, tech := range techniques {
		if tech.Deprecated {
			deprecated = id
			break
		}
	}
	if deprecated == "" {
		t.Skip("catalogue contains no deprecated techniques")
	}
	if !Valid(deprecated) {
		t.Errorf("Valid(%s) = false for a deprecated technique, want true", deprecated)
	}
	if !Deprecated(deprecated) {
		t.Errorf("Deprecated(%s) = false, want true", deprecated)
	}
	if _, err := Validate(deprecated); err != nil {
		t.Errorf("Validate(%s) = %v, want acceptance", deprecated, err)
	}
	if Deprecated("T9999") {
		t.Error("Deprecated() reported true for an unknown ID")
	}
}
