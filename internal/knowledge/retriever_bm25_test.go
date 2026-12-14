package knowledge

import "testing"

// TestBM25Score characterizes the hand-rolled BM25 half of the hybrid
// scorer.
// bm25Score reads no Retriever fields, so a zero-value receiver works.
//
// The in-code comment once claimed longer terms get "slightly lower
// weight" while the code multiplies len>2 terms by 1+log(1+len/10) — a
// BOOST. The comment was corrected; the relation test below
// pins the boosting behavior, which is unchanged.
func TestBM25Score(t *testing.T) {
	r := &Retriever{}

	t.Run("empty inputs score zero", func(t *testing.T) {
		if got := r.bm25Score("", "some text"); got != 0 {
			t.Errorf("empty query = %v, want 0", got)
		}
		if got := r.bm25Score("nmap", ""); got != 0 {
			t.Errorf("empty text = %v, want 0", got)
		}
		if got := r.bm25Score("   ", "text"); got != 0 {
			t.Errorf("whitespace query = %v, want 0", got)
		}
	})

	t.Run("no overlap scores zero", func(t *testing.T) {
		if got := r.bm25Score("nmap", "completely unrelated words"); got != 0 {
			t.Errorf("no-match = %v, want 0", got)
		}
	})

	t.Run("match scores positive and is case-insensitive", func(t *testing.T) {
		lower := r.bm25Score("nmap", "nmap scan results")
		upper := r.bm25Score("NMAP", "Nmap Scan Results")
		if lower <= 0 {
			t.Fatalf("match = %v, want > 0", lower)
		}
		if lower != upper {
			t.Errorf("case sensitivity: %v vs %v, want equal", lower, upper)
		}
	})

	t.Run("term frequency is monotonic", func(t *testing.T) {
		more := r.bm25Score("nmap", "nmap nmap nmap pad")
		less := r.bm25Score("nmap", "nmap pad pad pad")
		if more <= less {
			t.Errorf("tf=3 score %v <= tf=1 score %v, want higher", more, less)
		}
	})

	t.Run("longer terms get the idf boost", func(t *testing.T) {
		short := r.bm25Score("ab", "ab")
		long := r.bm25Score("abc", "abc")
		if long <= short {
			t.Errorf("len>2 term score %v <= len<=2 score %v, want boosted", long, short)
		}
	})

	t.Run("score is capped at 1.0", func(t *testing.T) {
		text := ""
		for range 50 {
			text += "supercalifragilistic "
		}
		if got := r.bm25Score("supercalifragilistic", text); got != 1.0 {
			t.Errorf("saturated score = %v, want capped at exactly 1.0", got)
		}
	})

	t.Run("multi-term queries average over all terms", func(t *testing.T) {
		both := r.bm25Score("nmap scan", "nmap scan output")
		half := r.bm25Score("nmap missing", "nmap scan output")
		if both <= half {
			t.Errorf("all-terms-match %v <= half-match %v, want higher", both, half)
		}
	})
}
