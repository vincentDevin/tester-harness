package priority_test

import (
	"errors"
	"os"
	"slices"
	"testing"

	"tester-harness/internal/priority"
	"tester-harness/internal/proof"
)

// FuzzDecide checks that any input tuple yields a defined outcome from a row of
// known values, keeps every known input as given, and replays to itself.
func FuzzDecide(f *testing.F) {
	f.Add("", "", "", "")
	f.Add("active", "yes", "total", "high")
	f.Add("poc", "no", "unknown", "normal")
	f.Add("proven", "yes", "total", "")
	f.Add("PoC", "YES", " total", "crown_jewel")
	f.Fuzz(func(t *testing.T, e, a, i, s string) {
		in := priority.Inputs{
			Exploitation: priority.Exploitation(e),
			Automatable:  priority.Automatable(a),
			Impact:       priority.Impact(i),
			Asset:        priority.Asset(s),
		}
		d := priority.Decide(in)
		if d.Outcome.Rank() == 0 {
			t.Fatalf("%s: undefined outcome %q", in, d.Outcome)
		}
		checkDim(t, "exploitation", in.Exploitation, d.Inputs.Exploitation, d.Rule.Exploitation, exploitations)
		checkDim(t, "automatable", in.Automatable, d.Inputs.Automatable, d.Rule.Automatable, automatables)
		checkDim(t, "impact", in.Impact, d.Inputs.Impact, d.Rule.Impact, impacts)
		checkDim(t, "asset", in.Asset, d.Inputs.Asset, d.Rule.Asset, assetValues)
		if replay := priority.Decide(d.Inputs); replay != d {
			t.Fatalf("%s: replay gave %+v, want %+v", in, replay, d)
		}
	})
}

// checkDim: a known input is kept and is its own rule; anything else reads as
// Unknown and its rule is some known value.
func checkDim[T ~string](t *testing.T, dim string, given, kept, rule T, known []T) {
	t.Helper()
	if slices.Contains(known, given) {
		if kept != given || rule != given {
			t.Fatalf("%s %q: kept %q, rule %q", dim, given, kept, rule)
		}
		return
	}
	if kept != priority.Unknown {
		t.Fatalf("%s %q: kept as %q, want unknown", dim, given, kept)
	}
	if !slices.Contains(known, rule) {
		t.Fatalf("%s %q: rule value %q is not a known value", dim, given, rule)
	}
}

// FuzzParsePolicy checks that any document is either refused with
// ErrInvalidPolicy or yields a policy that decides every tuple.
func FuzzParsePolicy(f *testing.F) {
	doc, err := os.ReadFile("default.yaml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(doc)
	f.Add([]byte(""))
	f.Add([]byte("name: x\nversion: 1\nunknown: {exploitation: none}\nrows: [[none, no, partial, low, track]]\n"))
	f.Fuzz(func(t *testing.T, doc []byte) {
		p, err := priority.ParsePolicy(doc)
		if err != nil {
			if !errors.Is(err, priority.ErrInvalidPolicy) {
				t.Fatalf("error %v does not wrap ErrInvalidPolicy", err)
			}
			return
		}
		for _, e := range withUnknown(exploitations) {
			for _, a := range withUnknown(automatables) {
				for _, i := range withUnknown(impacts) {
					for _, s := range withUnknown(assetValues) {
						in := priority.Inputs{Exploitation: e, Automatable: a, Impact: i, Asset: s}
						if d := p.Decide(in); d.Outcome.Rank() == 0 {
							t.Fatalf("%s decided %s to an undefined outcome", p.ID(), in)
						}
					}
				}
			}
		}
	})
}

// FuzzAssess checks that any signals yield inputs that are each a known value
// or Unknown, with a basis for every input and a defined score status.
func FuzzAssess(f *testing.F) {
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true, int64(1), "session_opened", "exploit/a")
	f.Add("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N/AU:Y", 5.0, true, int64(2), "", "")
	f.Add("", 0.0, false, int64(0), "output_contains", "")
	f.Add("CVSS:3.1/AV:N", 11.0, true, int64(-3), "hunch", " ")
	f.Fuzz(func(t *testing.T, vector string, score float64, hasScore bool, attemptID int64, predicate, module string) {
		s := priority.Signals{CVSSVector: vector, PoCModules: []string{module}}
		if hasScore {
			s.CVSSScore = &score
		}
		if attemptID != 0 {
			s.Proofs = []priority.Proof{{AttemptID: attemptID, Predicate: proof.Kind(predicate)}}
		}
		a := priority.Assess(s)
		checkKnownOrUnknown(t, "exploitation", a.Inputs.Exploitation, exploitations)
		checkKnownOrUnknown(t, "automatable", a.Inputs.Automatable, automatables)
		checkKnownOrUnknown(t, "impact", a.Inputs.Impact, impacts)
		checkKnownOrUnknown(t, "asset", a.Inputs.Asset, assetValues)
		if a.Basis.Exploitation == "" || a.Basis.Automatable == "" || a.Basis.Impact == "" || a.Basis.Asset == "" {
			t.Fatalf("an input has no basis: %+v", a.Basis)
		}
		switch a.Score.Status {
		case priority.ScoreNotGiven, priority.ScoreConsistent, priority.ScoreInconsistent, priority.ScoreUnverified:
		default:
			t.Fatalf("undefined score status %q", a.Score.Status)
		}
		if a.Score.Reason == "" {
			t.Fatal("score check has no reason")
		}
		if d := priority.Decide(a.Inputs); d.Inputs != a.Inputs {
			t.Fatalf("deciding changed the assessed inputs: %s -> %s", a.Inputs, d.Inputs)
		}
	})
}

func checkKnownOrUnknown[T ~string](t *testing.T, dim string, v T, known []T) {
	t.Helper()
	if v != priority.Unknown && !slices.Contains(known, v) {
		t.Fatalf("%s = %q is neither known nor unknown", dim, v)
	}
}
