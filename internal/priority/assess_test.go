package priority_test

import (
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/assets"
	"tester-harness/internal/priority"
	"tester-harness/internal/proof"
)

const (
	rceVector     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	xssVector     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
	v4AutoVector  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	v4LocalVector = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
)

func score(v float64) *float64 { return &v }

func TestAssess(t *testing.T) {
	tests := []struct {
		name  string
		s     priority.Signals
		want  string // exploitation/automatable/impact/asset
		basis priority.Basis
	}{
		{
			name: "nothing known",
			want: "unknown/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "no succeeded exploit attempt, no catalogue module for its CVEs and no known-exploited data",
				Automatable:  "no CVSS vector",
				Impact:       "no CVSS vector",
				Asset:        "unclassified: no operator-declared asset class matches",
			},
		},
		{
			name: "known exploited outranks a proof",
			s: priority.Signals{
				Proofs: []priority.Proof{{AttemptID: 7, Predicate: proof.KindSessionOpened}},
				KnownExploited: []priority.KnownExploited{
					{CVE: "CVE-2026-9002", Added: "2026-03-01"}, {CVE: "CVE-2026-9001", Added: "2026-02-01"},
				},
			},
			want: "active/unknown/total/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9001 is listed as known exploited (added 2026-02-01)",
				Automatable:  "no CVSS vector",
				Impact:       "attempt #7 opened a session on the target",
			},
		},
		{
			name: "known exploited without a date",
			s:    priority.Signals{KnownExploited: []priority.KnownExploited{{CVE: "CVE-2026-9003"}}},
			want: "active/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9003 is listed as known exploited",
				Automatable:  "no CVSS vector",
				Impact:       "no CVSS vector",
			},
		},
		{
			name: "session opened: proven, total",
			s: priority.Signals{
				CVSSVector: xssVector,
				Proofs:     []priority.Proof{{AttemptID: 7, Predicate: proof.KindSessionOpened}},
			},
			want: "proven/no/total/unknown",
			basis: priority.Basis{
				Exploitation: "attempt #7 held its session_opened predicate (strong proof)",
				Automatable:  "CVSS UI:R (automatable needs AV:N/AC:L/PR:N/UI:N)",
				Impact:       "attempt #7 opened a session on the target",
			},
		},
		{
			name: "anchored match: proven, impact from the vector",
			s: priority.Signals{
				CVSSVector: xssVector,
				Proofs:     []priority.Proof{{AttemptID: 3, Predicate: proof.KindOutputMatches}},
			},
			want: "proven/no/partial/unknown",
			basis: priority.Basis{
				Exploitation: "attempt #3 held its output_matches predicate (strong proof)",
				Impact:       "CVSS C:L/I:L/A:N (total needs all three high)",
			},
		},
		{
			name:  "substring match: poc",
			s:     priority.Signals{Proofs: []priority.Proof{{AttemptID: 4, Predicate: proof.KindOutputContains}}},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "attempt #4 held its output_contains predicate (moderate proof)"},
		},
		{
			name:  "success recorded before predicates were",
			s:     priority.Signals{Proofs: []priority.Proof{{AttemptID: 2}}},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "attempt #2 succeeded but its predicate was not recorded"},
		},
		{
			name:  "unrecognised predicate",
			s:     priority.Signals{Proofs: []priority.Proof{{AttemptID: 2, Predicate: "hunch"}}},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: `attempt #2 succeeded but its predicate "hunch" is not a known kind`},
		},
		{
			name: "the strongest proof wins, the earliest among equals",
			s: priority.Signals{Proofs: []priority.Proof{
				{AttemptID: 9, Predicate: proof.KindOutputMatches},
				{AttemptID: 3, Predicate: proof.KindOutputContains},
				{AttemptID: 5, Predicate: proof.KindOutputMatches},
			}},
			want:  "proven/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "attempt #5 held its output_matches predicate (strong proof)"},
		},
		{
			name: "a proof outranks a catalogue module",
			s: priority.Signals{
				Proofs:     []priority.Proof{{AttemptID: 1, Predicate: proof.KindOutputContains}},
				PoCModules: []string{"exploit/multi/http/example"},
			},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "attempt #1 held its output_contains predicate (moderate proof)"},
		},
		{
			name:  "catalogue modules: poc",
			s:     priority.Signals{PoCModules: []string{"exploit/b", " exploit/a ", "exploit/d", "exploit/b", "exploit/c", ""}},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "the exploit catalogue has a module for its CVE: exploit/a, exploit/b, exploit/c and 1 more"},
		},
		{
			name: "a KEV row outranks EPSS",
			s: priority.Signals{
				KnownExploited: []priority.KnownExploited{{CVE: "CVE-2026-9001", Added: "2026-02-01", AsOf: "2026-12-13"}},
				EPSS:           []priority.EPSPScore{{CVE: "CVE-2026-9001", Score: 0.99, Percentile: 0.99, AsOf: "2026-12-13"}},
			},
			want: "active/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9001 is listed as known exploited (added 2026-02-01, catalogue as of 2026-12-13)",
			},
		},
		{
			name: "a proof outranks EPSS",
			s: priority.Signals{
				Proofs: []priority.Proof{{AttemptID: 1, Predicate: proof.KindOutputContains}},
				EPSS:   []priority.EPSPScore{{CVE: "CVE-2026-9002", Score: 0.99, Percentile: 0.99, AsOf: "2026-12-13"}},
			},
			want:  "poc/unknown/unknown/unknown",
			basis: priority.Basis{Exploitation: "attempt #1 held its output_contains predicate (moderate proof)"},
		},
		{
			name: "EPSS score promotes to poc",
			s:    priority.Signals{EPSS: []priority.EPSPScore{{CVE: "CVE-2026-9004", Score: 0.42, Percentile: 0.5, AsOf: "2026-12-13"}}},
			want: "poc/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9004 EPSS 0.42 (percentile 0.50, as of 2026-12-13) is at or above the policy threshold (score 0.10 or percentile 0.90)",
			},
		},
		{
			name: "EPSS percentile promotes to poc",
			s:    priority.Signals{EPSS: []priority.EPSPScore{{CVE: "CVE-2026-9005", Score: 0.02, Percentile: 0.97, AsOf: "2026-12-13"}}},
			want: "poc/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9005 EPSS 0.02 (percentile 0.97, as of 2026-12-13) is at or above the policy threshold (score 0.10 or percentile 0.90)",
			},
		},
		{
			name: "EPSS below both reads none",
			s:    priority.Signals{EPSS: []priority.EPSPScore{{CVE: "CVE-2026-9006", Score: 0.02, Percentile: 0.10, AsOf: "2026-12-13"}}},
			want: "none/unknown/unknown/unknown",
			basis: priority.Basis{
				Exploitation: "CVE-2026-9006 EPSS 0.02 (percentile 0.10, as of 2026-12-13) is below the policy threshold",
			},
		},
		{
			name: "v3 all high: total and automatable",
			s:    priority.Signals{CVSSVector: rceVector},
			want: "unknown/yes/total/unknown",
			basis: priority.Basis{
				Automatable: "CVSS AV:N/AC:L/PR:N/UI:N",
				Impact:      "CVSS C:H/I:H/A:H",
			},
		},
		{
			name: "v3 two of three high: partial",
			s:    priority.Signals{CVSSVector: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N"},
			want: "unknown/no/partial/unknown",
			basis: priority.Basis{
				Automatable: "CVSS AV:L/AC:H/PR:L (automatable needs AV:N/AC:L/PR:N/UI:N)",
				Impact:      "CVSS C:H/I:H/A:N (total needs all three high)",
			},
		},
		{
			name: "v4.0 derives automatable including AT",
			s:    priority.Signals{CVSSVector: v4AutoVector},
			want: "unknown/yes/total/unknown",
			basis: priority.Basis{
				Automatable: "CVSS AV:N/AC:L/AT:N/PR:N/UI:N",
				Impact:      "CVSS VC:H/VI:H/VA:H",
			},
		},
		{
			name: "v4.0 not automatable",
			s:    priority.Signals{CVSSVector: v4LocalVector},
			want: "unknown/no/partial/unknown",
			basis: priority.Basis{
				Automatable: "CVSS AV:L/PR:L (automatable needs AV:N/AC:L/AT:N/PR:N/UI:N)",
				Impact:      "CVSS VC:H/VI:L/VA:N (total needs all three high)",
			},
		},
		{
			name:  "v4.0 AU states automatable outright",
			s:     priority.Signals{CVSSVector: v4LocalVector + "/AU:Y"},
			want:  "unknown/yes/partial/unknown",
			basis: priority.Basis{Automatable: "CVSS AU:Y"},
		},
		{
			name:  "v4.0 AU:N overrides favourable metrics",
			s:     priority.Signals{CVSSVector: v4AutoVector + "/AU:N"},
			want:  "unknown/no/total/unknown",
			basis: priority.Basis{Automatable: "CVSS AU:N"},
		},
		{
			name: "unreadable vector",
			s:    priority.Signals{CVSSVector: "CVSS:3.1/AV:N"},
			want: "unknown/unknown/unknown/unknown",
			basis: priority.Basis{
				Automatable: "CVSS vector not readable: invalid CVSS vector: missing base metric AC, PR, UI, S, C, I, A",
				Impact:      "CVSS vector not readable: invalid CVSS vector: missing base metric AC, PR, UI, S, C, I, A",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := priority.Assess(tc.s)
			if got := a.Inputs.String(); got != tc.want {
				t.Errorf("inputs = %s, want %s", got, tc.want)
			}
			for field, pair := range map[string][2]string{
				"exploitation": {a.Basis.Exploitation, tc.basis.Exploitation},
				"automatable":  {a.Basis.Automatable, tc.basis.Automatable},
				"impact":       {a.Basis.Impact, tc.basis.Impact},
				"asset":        {a.Basis.Asset, tc.basis.Asset},
			} {
				if got, want := pair[0], pair[1]; want != "" && got != want {
					t.Errorf("basis.%s\n got %q\nwant %q", field, got, want)
				}
			}
		})
	}
}

func TestAssessDoesNotReorderSignals(t *testing.T) {
	proofs := []priority.Proof{{AttemptID: 9, Predicate: proof.KindOutputMatches}, {AttemptID: 1}}
	priority.Assess(priority.Signals{Proofs: proofs})
	if proofs[0].AttemptID != 9 {
		t.Error("Assess sorted the caller's slice")
	}
}

func TestAssessScoreCheck(t *testing.T) {
	tests := []struct {
		name   string
		s      priority.Signals
		status priority.ScoreStatus
		reason string
	}{
		{"no score", priority.Signals{CVSSVector: rceVector}, priority.ScoreNotGiven, "no CVSS score"},
		{"matches", priority.Signals{CVSSVector: rceVector, CVSSScore: score(9.8)}, priority.ScoreConsistent, "9.8 is the vector's base score"},
		{"inflated", priority.Signals{CVSSVector: rceVector, CVSSScore: score(10)}, priority.ScoreInconsistent, "the vector's base score is 9.8, not 10.0"},
		{"no vector", priority.Signals{CVSSScore: score(7.5)}, priority.ScoreUnverified, "no CVSS vector"},
		{"unreadable vector", priority.Signals{CVSSVector: "CVSS:9.9/AV:N", CVSSScore: score(7.5)}, priority.ScoreUnverified, "CVSS vector not readable"},
		{"temporal vector", priority.Signals{CVSSVector: rceVector + "/E:U", CVSSScore: score(9.0)}, priority.ScoreUnverified, "may be a temporal or environmental score"},
		{"v4.0", priority.Signals{CVSSVector: v4AutoVector, CVSSScore: score(9.3)}, priority.ScoreUnverified, "CVSS 4.0 scores are not computed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := priority.Assess(tc.s).Score
			if c.Status != tc.status || !strings.Contains(c.Reason, tc.reason) {
				t.Errorf("score check = %+v, want %s containing %q", c, tc.status, tc.reason)
			}
		})
	}
}

// TestInflatedScoreDoesNotRaisePriority: the score is checked, never used, so
// claiming 10.0 for a 6.1 vector changes the score check and nothing else.
func TestInflatedScoreDoesNotRaisePriority(t *testing.T) {
	honest := priority.Assess(priority.Signals{CVSSVector: xssVector, CVSSScore: score(6.1)})
	inflated := priority.Assess(priority.Signals{CVSSVector: xssVector, CVSSScore: score(10)})
	if honest.Inputs != inflated.Inputs || honest.Basis != inflated.Basis {
		t.Errorf("an inflated score changed the inputs: %s vs %s", honest.Inputs, inflated.Inputs)
	}
	if honest.Score.Status != priority.ScoreConsistent || inflated.Score.Status != priority.ScoreInconsistent {
		t.Errorf("score checks = %s, %s", honest.Score.Status, inflated.Score.Status)
	}
}

// TestProvenRCEOnUnclassifiedAsset is the case the proven exploitation value
// exists for: a session on an unclassified host attends rather than tracks.
func TestProvenRCEOnUnclassifiedAsset(t *testing.T) {
	a := priority.Assess(priority.Signals{
		CVSSVector: rceVector,
		CVSSScore:  score(9.8),
		Proofs:     []priority.Proof{{AttemptID: 12, Predicate: proof.KindSessionOpened}},
	})
	d := priority.Decide(a.Inputs)
	const want = "attend (policy default@3): exploitation proven, automatable yes, impact total, asset unknown (read as normal)"
	if got := d.Explain(); got != want {
		t.Errorf("Explain\n got %s\nwant %s", got, want)
	}
}

func TestAssessmentJSON(t *testing.T) {
	a := priority.Assess(priority.Signals{CVSSVector: rceVector, CVSSScore: score(9.8)})
	got, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"inputs":{"exploitation":"unknown","automatable":"yes","impact":"total","asset":"unknown"},` +
		`"basis":{"exploitation":"no succeeded exploit attempt, no catalogue module for its CVEs and no known-exploited data",` +
		`"automatable":"CVSS AV:N/AC:L/PR:N/UI:N","impact":"CVSS C:H/I:H/A:H","asset":"unclassified: no operator-declared asset class matches"},` +
		`"score_check":{"status":"consistent","reason":"9.8 is the vector's base score"},"provenance":{}}`
	if string(got) != want {
		t.Errorf("JSON\n got %s\nwant %s", got, want)
	}
}

func TestAssessReadsTheAssetClass(t *testing.T) {
	t.Parallel()
	for crit, want := range map[assets.Criticality]priority.Asset{
		assets.CrownJewel: priority.AssetCritical, assets.High: priority.AssetHigh,
		assets.Normal: priority.AssetNormal, assets.Low: priority.AssetLow,
	} {
		a := priority.Assess(priority.Signals{Asset: assets.Resolution{Known: true, Class: assets.Class{Criticality: crit}, MatchedBy: "hostname db.example.com"}})
		if a.Inputs.Asset != want || !strings.Contains(a.Basis.Asset, "operator-declared "+string(crit)+" (hostname db.example.com)") {
			t.Errorf("%s: asset %s, basis %q", crit, a.Inputs.Asset, a.Basis.Asset)
		}
	}
	for name, r := range map[string]assets.Resolution{
		"unmatched":           {},
		"unknown criticality": {Known: true, Class: assets.Class{Criticality: "vital"}},
	} {
		if a := priority.Assess(priority.Signals{Asset: r}); a.Inputs.Asset != priority.Unknown || !strings.HasPrefix(a.Basis.Asset, "unclassified") {
			t.Errorf("%s: asset %s, basis %q", name, a.Inputs.Asset, a.Basis.Asset)
		}
	}
	jewel := priority.Signals{CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Asset: assets.Resolution{Known: true, Class: assets.Class{Criticality: assets.CrownJewel}}}
	if d := priority.Decide(priority.Assess(jewel).Inputs); d.Outcome != priority.OutcomeAct || d.Inputs.Asset != priority.AssetCritical {
		t.Errorf("an unexploited critical RCE on a crown jewel = %s", d.Explain())
	}
}
