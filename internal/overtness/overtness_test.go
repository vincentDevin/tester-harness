package overtness

import (
	"strings"
	"testing"
)

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }

func TestPresetsAreComposableOverToggles(t *testing.T) {
	base := Baseline()
	if !base.DeconflictionMarkers || base.Fingerprint != FingerprintFixed || base.Pacing != PacingNormal ||
		base.TargetVerifiableBeacon || base.SelfSignatureEmission {
		t.Errorf("deconflicted baseline = %+v", base)
	}
	for _, mode := range Modes() {
		s, ok := Preset(mode)
		if !ok || s.Fingerprint == "" || s.Pacing == "" {
			t.Errorf("Preset(%q) = %+v, %v", mode, s, ok)
		}
	}
	if _, ok := Preset("invisible"); ok {
		t.Error("unknown preset reported ok")
	}
	if got, err := Resolve(); err != nil || got.Mode != ModeDeconflicted || got.BelowBaseline ||
		got.Toggles != base || got.Covert != nil {
		t.Errorf("default Resolve = %+v, %v; want deconflicted baseline", got, err)
	}
}

func TestBelowBaselineRequiresCovertClause(t *testing.T) {
	cases := []string{
		`{"mode":"stealth"}`,
		`{"mode":"deconflicted","toggles":{"deconfliction_markers":false}}`,
		`{"mode":"deconflicted","toggles":{"fingerprint":"randomized"}}`,
		`{"mode":"deconflicted","toggles":{"pacing":"slow"}}`,
		`{"mode":"loud","toggles":{"deconfliction_markers":false}}`,
		`{"mode":"stealth","covert":{"client_authorizer":"   "}}`,
	}
	for _, raw := range cases {
		p := parsePolicy(t, raw)
		if _, err := Resolve(p); err == nil || !strings.Contains(err.Error(), "covert") {
			t.Errorf("Resolve(%s) = %v, want a covert-clause refusal", raw, err)
		}
	}
}

func TestStealthWithCovertClauseResolves(t *testing.T) {
	p := parsePolicy(t, `{"mode":"stealth","covert":{"client_authorizer":" Example CISO ","reference":"MSA-7","rationale":" agreed red-team window "}}`)
	got, err := Resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.BelowBaseline || got.Mode != ModeStealth || got.Toggles.DeconflictionMarkers ||
		got.Toggles.Fingerprint != FingerprintRandomized || got.Toggles.Pacing != PacingSlow {
		t.Errorf("resolved = %+v", got)
	}
	if got.Covert == nil || got.Covert.ClientAuthorizer != "Example CISO" || got.Covert.Reference != "MSA-7" || got.Covert.Rationale != "agreed red-team window" {
		t.Errorf("covert = %+v", got.Covert)
	}
}

func TestToggleOverridesAndValidation(t *testing.T) {
	got, err := Resolve(&Policy{Mode: "loud", Toggles: &Toggles{TargetVerifiableBeacon: boolPtr(false)}})
	if err != nil || got.Mode != ModeLoud || got.Toggles.TargetVerifiableBeacon || got.Toggles.Pacing != PacingFast {
		t.Errorf("loud override resolved = %+v, %v", got, err)
	}
	got, err = Resolve(&Policy{Mode: "stealth", Toggles: &Toggles{Pacing: strPtr(PacingNormal)},
		Covert: &Covert{ClientAuthorizer: "Client"}})
	if err != nil || !got.BelowBaseline || got.Toggles.Pacing != PacingNormal {
		t.Errorf("stealth with pacing override = %+v, %v", got, err)
	}
	// Raising every toggle above baseline cannot silence the explicit stealth
	// mode: selecting stealth itself always needs the covert clause.
	if _, err := Resolve(&Policy{Mode: "stealth", Toggles: &Toggles{
		DeconflictionMarkers: boolPtr(true), Fingerprint: strPtr(FingerprintFixed), Pacing: strPtr(PacingFast),
		SelfSignatureEmission: boolPtr(true), TargetVerifiableBeacon: boolPtr(true),
	}}); err == nil {
		t.Error("stealth mode was allowed without a covert clause")
	}
	for _, raw := range []string{
		`{"mode":"invisible"}`,
		`{"toggles":{"fingerprint":"random"}}`,
		`{"toggles":{"pacing":"turbo"}}`,
		`{"covert":{"reference":"no authorizer"}}`,
	} {
		if _, err := Resolve(parsePolicy(t, raw)); err == nil {
			t.Errorf("Resolve(%s) succeeded, want an error", raw)
		}
	}
	// Long covert fields are refused.
	long := strings.Repeat("x", 301)
	if _, err := Resolve(&Policy{Mode: "stealth", Covert: &Covert{ClientAuthorizer: long}}); err == nil {
		t.Error("overlong covert authorizer accepted")
	}
}

func parsePolicy(t *testing.T, raw string) *Policy {
	t.Helper()
	return unmarshalPolicy(t, raw)
}
