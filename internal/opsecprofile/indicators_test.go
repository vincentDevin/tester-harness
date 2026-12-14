package opsecprofile

import (
	"regexp"
	"testing"

	"tester-harness/internal/h2engine"
)

// TestSignalIndicatorsAreWellFormed is the drift guard for the machine-readable
// footprint: every indicator names a known kind, every pattern compiles as RE2
// and names a field, the target-observable signals carry indicators, and the
// easiest tell (the tool user agent) matches a scanner and not a browser.
func TestSignalIndicatorsAreWellFormed(t *testing.T) {
	validKinds := map[string]bool{
		IndicatorUserAgent: true, IndicatorURIPath: true, IndicatorHeader: true,
		IndicatorDNSName: true, IndicatorArtifactName: true, IndicatorTiming: true, IndicatorH2Fingerprint: true,
	}
	withIndicators := 0
	for _, s := range All() {
		for _, ind := range s.Indicators {
			if !validKinds[ind.Kind] {
				t.Errorf("signal %q: indicator kind %q is not a known kind", s.ID, ind.Kind)
			}
			if ind.Pattern != "" {
				if _, err := regexp.Compile(ind.Pattern); err != nil {
					t.Errorf("signal %q: pattern %q does not compile: %v", s.ID, ind.Pattern, err)
				}
				if ind.Field == "" {
					t.Errorf("signal %q: a pattern indicator must name a field", s.ID)
				}
			}
		}
		if len(s.Indicators) > 0 {
			withIndicators++
		}
	}
	if withIndicators < 4 {
		t.Errorf("only %d signals carry machine-readable indicators; the target-observable ones must", withIndicators)
	}

	ua := signalByIDForTest(t, "web-tool-user-agent")
	if len(ua.Indicators) == 0 || ua.Indicators[0].Kind != IndicatorUserAgent {
		t.Fatalf("the user-agent signal must carry a user_agent indicator: %+v", ua.Indicators)
	}
	re := regexp.MustCompile(ua.Indicators[0].Pattern)
	if !re.MatchString("sqlmap/1.5") || re.MatchString("Mozilla/5.0 (Windows NT 10.0)") {
		t.Errorf("the user-agent pattern should match sqlmap and not a browser")
	}
}

func signalByIDForTest(t *testing.T, id string) Signal {
	t.Helper()
	for _, s := range All() {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no signal %q", id)
	return Signal{}
}

// The published HTTP/2 fingerprint is the one the engine sends; a change to
// the engine's preface fails here until the signal changes with it.
func TestH2FingerprintMatchesTheEngine(t *testing.T) {
	var found bool
	for _, s := range All() {
		for _, ind := range s.Indicators {
			if ind.Kind != IndicatorH2Fingerprint {
				continue
			}
			found = true
			if !regexp.MustCompile(ind.Pattern).MatchString(h2engine.ClientFingerprint()) {
				t.Errorf("signal %q pattern %q does not match the engine's fingerprint %q", s.ID, ind.Pattern, h2engine.ClientFingerprint())
			}
		}
	}
	if !found {
		t.Error("no signal publishes the HTTP/2 engine fingerprint")
	}
}
