// Package overtness models the target-facing overtness dial: named presets
// composed from composable toggles. It is orthogonal to the immutable
// accountability floor — quieter externally is louder internally, because
// dropping below the deconflicted baseline requires an explicit covert clause
// in the signed Rules of Engagement.
package overtness

import (
	"fmt"
	"strings"
)

// Preset mode names.
const (
	ModeStealth      = "stealth"
	ModeDeconflicted = "deconflicted"
	ModeLoud         = "loud"
	// DefaultMode is safe and attributable: deconfliction markers on, a
	// fixed per-engagement fingerprint, normal pacing. It is never stealth.
	DefaultMode = ModeDeconflicted
)

// Toggle values.
const (
	FingerprintFixed      = "fixed"
	FingerprintRandomized = "randomized"

	PacingFast   = "fast"
	PacingNormal = "normal"
	PacingSlow   = "slow"
)

// Toggles are the composable controls a mode is built from. Pointer fields in
// a Policy's toggles override individual preset values; nil keeps the preset.
type Toggles struct {
	DeconflictionMarkers   *bool   `json:"deconfliction_markers,omitempty"`
	Fingerprint            *string `json:"fingerprint,omitempty"`
	Pacing                 *string `json:"pacing,omitempty"`
	TargetVerifiableBeacon *bool   `json:"target_verifiable_beacon,omitempty"`
	SelfSignatureEmission  *bool   `json:"self_signature_emission,omitempty"`
}

// Settings are the resolved toggles.
type Settings struct {
	DeconflictionMarkers   bool   `json:"deconfliction_markers"`
	Fingerprint            string `json:"fingerprint"`
	Pacing                 string `json:"pacing"`
	TargetVerifiableBeacon bool   `json:"target_verifiable_beacon"`
	SelfSignatureEmission  bool   `json:"self_signature_emission"`
}

// Covert is the explicit authorization a below-baseline posture requires; it
// names the client-side authorizer and optionally cites the approval or reason.
type Covert struct {
	ClientAuthorizer string `json:"client_authorizer"`
	Reference        string `json:"reference,omitempty"`
	Rationale        string `json:"rationale,omitempty"`
}

// Policy is the RoE overtness clause: a named mode, optional toggle overrides,
// and the covert authorization when the result is below the deconflicted
// baseline.
type Policy struct {
	Mode    string   `json:"mode,omitempty"`
	Toggles *Toggles `json:"toggles,omitempty"`
	Covert  *Covert  `json:"covert,omitempty"`
}

// Resolved is the effective overtness of a policy.
type Resolved struct {
	Mode          string   `json:"mode"`
	Toggles       Settings `json:"toggles"`
	Covert        *Covert  `json:"covert,omitempty"`
	BelowBaseline bool     `json:"below_baseline"`
}

var presets = map[string]Settings{
	ModeDeconflicted: {
		DeconflictionMarkers: true, Fingerprint: FingerprintFixed, Pacing: PacingNormal,
		TargetVerifiableBeacon: false, SelfSignatureEmission: false,
	},
	ModeStealth: {
		DeconflictionMarkers: false, Fingerprint: FingerprintRandomized, Pacing: PacingSlow,
		TargetVerifiableBeacon: false, SelfSignatureEmission: false,
	},
	ModeLoud: {
		DeconflictionMarkers: true, Fingerprint: FingerprintFixed, Pacing: PacingFast,
		TargetVerifiableBeacon: true, SelfSignatureEmission: true,
	},
}

// Modes lists the named presets.
func Modes() []string { return []string{ModeStealth, ModeDeconflicted, ModeLoud} }

// Preset returns the toggles for a preset name.
func Preset(mode string) (Settings, bool) {
	s, ok := presets[strings.ToLower(strings.TrimSpace(mode))]
	return s, ok
}

// Baseline returns the deconflicted baseline toggles.
func Baseline() Settings {
	s, _ := Preset(ModeDeconflicted)
	return s
}

// Resolve validates policy and returns its effective mode, toggles and covert
// state. A nil policy is the default deconflicted mode. Any result below the
// deconflicted baseline — stealth, or a toggle that drops below it — refuses
// without a covert clause naming the client-side authorizer.
func Resolve(policies ...*Policy) (Resolved, error) {
	var p *Policy
	if len(policies) > 0 {
		p = policies[0]
	}
	mode := DefaultMode
	var toggles *Toggles
	var covert *Covert
	if p != nil {
		if m := strings.ToLower(strings.TrimSpace(p.Mode)); m != "" {
			mode = m
		}
		toggles, covert = p.Toggles, p.Covert
	}
	settings, ok := Preset(mode)
	if !ok {
		return Resolved{}, fmt.Errorf("unknown overtness mode %q: want %s", mode, strings.Join(Modes(), ", "))
	}
	if toggles != nil {
		if e := applyOverrides(&settings, toggles); e != "" {
			return Resolved{}, fmt.Errorf("%s", e)
		}
	}
	baseline := Baseline()
	below := mode == ModeStealth ||
		settings.DeconflictionMarkers != baseline.DeconflictionMarkers ||
		settings.Fingerprint != baseline.Fingerprint ||
		settings.Pacing == PacingSlow
	if below && (covert == nil || strings.TrimSpace(covert.ClientAuthorizer) == "") {
		return Resolved{}, fmt.Errorf("overtness %q is below the deconflicted baseline and needs a covert clause naming the client-side authorizer", mode)
	}
	var outCovert *Covert
	if covert != nil {
		c := Covert{
			ClientAuthorizer: strings.TrimSpace(covert.ClientAuthorizer),
			Reference:        strings.TrimSpace(covert.Reference),
			Rationale:        strings.TrimSpace(covert.Rationale),
		}
		if c.ClientAuthorizer == "" {
			return Resolved{}, fmt.Errorf("the covert clause must name the client-side authorizer")
		}
		if len(c.ClientAuthorizer) > 300 || len(c.Reference) > 300 || len(c.Rationale) > 2000 {
			return Resolved{}, fmt.Errorf("the covert clause is too long")
		}
		outCovert = &c
	}
	return Resolved{Mode: mode, Toggles: settings, Covert: outCovert, BelowBaseline: below}, nil
}

func applyOverrides(s *Settings, t *Toggles) string {
	if t.DeconflictionMarkers != nil {
		s.DeconflictionMarkers = *t.DeconflictionMarkers
	}
	if t.Fingerprint != nil {
		v := strings.ToLower(strings.TrimSpace(*t.Fingerprint))
		if v != FingerprintFixed && v != FingerprintRandomized {
			return fmt.Sprintf("overtness.toggles.fingerprint must be %s or %s, got %q", FingerprintFixed, FingerprintRandomized, *t.Fingerprint)
		}
		s.Fingerprint = v
	}
	if t.Pacing != nil {
		v := strings.ToLower(strings.TrimSpace(*t.Pacing))
		if v != PacingFast && v != PacingNormal && v != PacingSlow {
			return fmt.Sprintf("overtness.toggles.pacing must be %s, %s or %s, got %q", PacingFast, PacingNormal, PacingSlow, *t.Pacing)
		}
		s.Pacing = v
	}
	if t.TargetVerifiableBeacon != nil {
		s.TargetVerifiableBeacon = *t.TargetVerifiableBeacon
	}
	if t.SelfSignatureEmission != nil {
		s.SelfSignatureEmission = *t.SelfSignatureEmission
	}
	return ""
}
