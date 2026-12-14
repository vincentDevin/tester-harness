package priority_test

import (
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/priority"
)

// The known values of each input, lowest first, kept apart from the package's
// own lists so the tests are an independent statement of the domain.
var (
	exploitations = []priority.Exploitation{priority.ExploitationNone, priority.ExploitationPoC, priority.ExploitationProven, priority.ExploitationActive}
	automatables  = []priority.Automatable{priority.AutomatableNo, priority.AutomatableYes}
	impacts       = []priority.Impact{priority.ImpactPartial, priority.ImpactTotal}
	assetValues   = []priority.Asset{priority.AssetLow, priority.AssetNormal, priority.AssetHigh, priority.AssetCritical}
)

// withUnknown returns Unknown followed by values.
func withUnknown[T ~string](values []T) []T {
	return append([]T{priority.Unknown}, values...)
}

// tuple parses "exploitation/automatable/impact/asset".
func tuple(t testing.TB, s string) priority.Inputs {
	t.Helper()
	c := strings.Split(s, "/")
	if len(c) != 4 {
		t.Fatalf("tuple %q: want 4 parts", s)
	}
	return priority.Inputs{
		Exploitation: priority.Exploitation(c[0]),
		Automatable:  priority.Automatable(c[1]),
		Impact:       priority.Impact(c[2]),
		Asset:        priority.Asset(c[3]),
	}
}

// TestDefaultPolicyRows states every row of the built-in table.
func TestDefaultPolicyRows(t *testing.T) {
	const (
		track  = priority.OutcomeTrack
		attend = priority.OutcomeAttend
		act    = priority.OutcomeAct
	)
	rows := []struct {
		row  string
		want priority.Outcome
	}{
		{"none/no/partial/low", track},
		{"none/no/partial/normal", track},
		{"none/no/partial/high", track},
		{"none/no/partial/critical", attend},
		{"none/no/total/low", track},
		{"none/no/total/normal", track},
		{"none/no/total/high", track},
		{"none/no/total/critical", attend},
		{"none/yes/partial/low", track},
		{"none/yes/partial/normal", track},
		{"none/yes/partial/high", attend},
		{"none/yes/partial/critical", act},
		{"none/yes/total/low", track},
		{"none/yes/total/normal", track},
		{"none/yes/total/high", attend},
		{"none/yes/total/critical", act},
		{"poc/no/partial/low", track},
		{"poc/no/partial/normal", track},
		{"poc/no/partial/high", track},
		{"poc/no/partial/critical", attend},
		{"poc/no/total/low", track},
		{"poc/no/total/normal", track},
		{"poc/no/total/high", attend},
		{"poc/no/total/critical", act},
		{"poc/yes/partial/low", track},
		{"poc/yes/partial/normal", track},
		{"poc/yes/partial/high", attend},
		{"poc/yes/partial/critical", act},
		{"poc/yes/total/low", track},
		{"poc/yes/total/normal", track},
		{"poc/yes/total/high", attend},
		{"poc/yes/total/critical", act},
		{"proven/no/partial/low", track},
		{"proven/no/partial/normal", track},
		{"proven/no/partial/high", attend},
		{"proven/no/partial/critical", act},
		{"proven/no/total/low", track},
		{"proven/no/total/normal", attend},
		{"proven/no/total/high", act},
		{"proven/no/total/critical", act},
		{"proven/yes/partial/low", track},
		{"proven/yes/partial/normal", track},
		{"proven/yes/partial/high", attend},
		{"proven/yes/partial/critical", act},
		{"proven/yes/total/low", track},
		{"proven/yes/total/normal", attend},
		{"proven/yes/total/high", act},
		{"proven/yes/total/critical", act},
		{"active/no/partial/low", track},
		{"active/no/partial/normal", track},
		{"active/no/partial/high", attend},
		{"active/no/partial/critical", act},
		{"active/no/total/low", track},
		{"active/no/total/normal", attend},
		{"active/no/total/high", act},
		{"active/no/total/critical", act},
		{"active/yes/partial/low", attend},
		{"active/yes/partial/normal", attend},
		{"active/yes/partial/high", act},
		{"active/yes/partial/critical", act},
		{"active/yes/total/low", attend},
		{"active/yes/total/normal", act},
		{"active/yes/total/high", act},
		{"active/yes/total/critical", act},
	}
	if want := len(exploitations) * len(automatables) * len(impacts) * len(assetValues); len(rows) != want {
		t.Fatalf("test lists %d rows, the domain has %d", len(rows), want)
	}
	for _, tc := range rows {
		t.Run(tc.row, func(t *testing.T) {
			in := tuple(t, tc.row)
			d := priority.Decide(in)
			if d.Outcome != tc.want {
				t.Errorf("outcome = %s, want %s", d.Outcome, tc.want)
			}
			if d.Inputs != in || d.Rule != in {
				t.Errorf("a fully known tuple must be its own rule: inputs %s, rule %s", d.Inputs, d.Rule)
			}
			if d.Policy != "default@3" {
				t.Errorf("policy = %q, want default@3", d.Policy)
			}
		})
	}
}

func TestDecideReadsUnknown(t *testing.T) {
	u := priority.Inputs{
		Exploitation: priority.Unknown,
		Automatable:  priority.Unknown,
		Impact:       priority.Unknown,
		Asset:        priority.Unknown,
	}
	tests := []struct {
		name     string
		in       priority.Inputs
		inputs   string
		rule     string
		want     priority.Outcome
		explains string
	}{
		{
			name:   "nothing known",
			in:     u,
			inputs: "unknown/unknown/unknown/unknown",
			rule:   "none/no/partial/normal",
			want:   priority.OutcomeTrack,
		},
		{
			name:   "zero value reads as unknown",
			in:     priority.Inputs{},
			inputs: "unknown/unknown/unknown/unknown",
			rule:   "none/no/partial/normal",
			want:   priority.OutcomeTrack,
		},
		{
			name:   "unrecognised values read as unknown",
			in:     tuple(t, "PoC/YES/ total/crown_jewel"),
			inputs: "unknown/unknown/unknown/unknown",
			rule:   "none/no/partial/normal",
			want:   priority.OutcomeTrack,
		},
		{
			name:   "unclassified asset reads as normal",
			in:     priority.Inputs{Exploitation: priority.ExploitationActive, Automatable: priority.AutomatableYes, Impact: priority.ImpactTotal},
			inputs: "active/yes/total/unknown",
			rule:   "active/yes/total/normal",
			want:   priority.OutcomeAct,
		},
		{
			name:   "proven compromise of an unclassified asset attends",
			in:     priority.Inputs{Exploitation: priority.ExploitationProven, Automatable: priority.AutomatableYes, Impact: priority.ImpactTotal},
			inputs: "proven/yes/total/unknown",
			rule:   "proven/yes/total/normal",
			want:   priority.OutcomeAttend,
		},
		{
			name:   "unknown automatable reads as no",
			in:     priority.Inputs{Exploitation: priority.ExploitationActive, Impact: priority.ImpactTotal, Asset: priority.AssetHigh},
			inputs: "active/unknown/total/high",
			rule:   "active/no/total/high",
			want:   priority.OutcomeAct,
		},
		{
			name:   "unknown exploitation never reads as exploited",
			in:     priority.Inputs{Automatable: priority.AutomatableYes, Impact: priority.ImpactTotal, Asset: priority.AssetHigh},
			inputs: "unknown/yes/total/high",
			rule:   "none/yes/total/high",
			want:   priority.OutcomeAttend,
		},
		{
			name:   "unknown impact reads as partial",
			in:     priority.Inputs{Exploitation: priority.ExploitationPoC, Automatable: priority.AutomatableNo, Asset: priority.AssetHigh},
			inputs: "poc/no/unknown/high",
			rule:   "poc/no/partial/high",
			want:   priority.OutcomeTrack,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := priority.Decide(tc.in)
			if got := d.Inputs.String(); got != tc.inputs {
				t.Errorf("inputs = %s, want %s", got, tc.inputs)
			}
			if got := d.Rule.String(); got != tc.rule {
				t.Errorf("rule = %s, want %s", got, tc.rule)
			}
			if d.Outcome != tc.want {
				t.Errorf("outcome = %s, want %s", d.Outcome, tc.want)
			}
		})
	}
}

// TestDecideIsReproducible decides every tuple, Unknown included, twice and
// again from the decision's own inputs: all three must agree.
func TestDecideIsReproducible(t *testing.T) {
	n := 0
	for _, e := range withUnknown(exploitations) {
		for _, a := range withUnknown(automatables) {
			for _, i := range withUnknown(impacts) {
				for _, s := range withUnknown(assetValues) {
					in := priority.Inputs{Exploitation: e, Automatable: a, Impact: i, Asset: s}
					d := priority.Decide(in)
					if again := priority.Decide(in); again != d {
						t.Fatalf("%s decided %+v then %+v", in, d, again)
					}
					if replay := priority.Decide(d.Inputs); replay != d {
						t.Fatalf("%s: replaying the decision's inputs gave %+v, want %+v", in, replay, d)
					}
					n++
				}
			}
		}
	}
	if n != 225 {
		t.Fatalf("decided %d tuples, want 225", n)
	}
}

func TestExplain(t *testing.T) {
	tests := []struct {
		in   priority.Inputs
		want string
	}{
		{
			in:   tuple(t, "active/yes/total/high"),
			want: "act (policy default@3): exploitation active, automatable yes, impact total, asset high",
		},
		{
			in:   priority.Inputs{Exploitation: priority.ExploitationPoC, Impact: priority.ImpactTotal},
			want: "track (policy default@3): exploitation poc, automatable unknown (read as no), impact total, asset unknown (read as normal)",
		},
	}
	for _, tc := range tests {
		if got := priority.Decide(tc.in).Explain(); got != tc.want {
			t.Errorf("Explain(%s)\n got %s\nwant %s", tc.in, got, tc.want)
		}
	}
}

func TestOutcomeRank(t *testing.T) {
	tests := []struct {
		o    priority.Outcome
		want int
	}{
		{priority.OutcomeTrack, 1},
		{priority.OutcomeAttend, 2},
		{priority.OutcomeAct, 3},
		{"", 0},
		{"ACT", 0},
		{priority.Unknown, 0},
	}
	for _, tc := range tests {
		if got := tc.o.Rank(); got != tc.want {
			t.Errorf("Outcome(%q).Rank() = %d, want %d", tc.o, got, tc.want)
		}
	}
}

// TestDecisionJSON pins the wire shape that storage and the API carry.
func TestDecisionJSON(t *testing.T) {
	d := priority.Decide(priority.Inputs{Exploitation: priority.ExploitationPoC, Asset: priority.AssetHigh})
	got, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"outcome":"track",` +
		`"inputs":{"exploitation":"poc","automatable":"unknown","impact":"unknown","asset":"high"},` +
		`"rule":{"exploitation":"poc","automatable":"no","impact":"partial","asset":"high"},` +
		`"policy":"default@3"}`
	if string(got) != want {
		t.Errorf("JSON\n got %s\nwant %s", got, want)
	}
}
