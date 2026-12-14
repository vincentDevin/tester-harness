package catalogue

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func modules(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Module
	}
	return out
}

// TestRankPrefersDirectCVEMatch is the core selection claim: a module that
// names the finding's CVE beats one that merely shares a port or technique.
func TestRankPrefersDirectCVEMatch(t *testing.T) {
	entries := loadSample(t)

	got := Rank(entries, Criteria{CVEs: []string{"CVE-2017-0144"}, Ports: []int{445}})
	if len(got) == 0 {
		t.Fatal("no candidates for a CVE we hold an exploit for")
	}
	if got[0].Module != "exploit/windows/smb/ms17_010_eternalblue" {
		t.Errorf("top candidate = %q, want the module naming CVE-2017-0144", got[0].Module)
	}

	// Every candidate must explain itself; an unexplained recommendation is one
	// nobody can audit.
	for _, c := range got {
		if len(c.Reasons) == 0 {
			t.Errorf("%s was recommended with no stated reason", c.Module)
		}
	}
	if !strings.Contains(strings.Join(got[0].Reasons, "; "), "CVE-2017-0144") {
		t.Errorf("top candidate does not cite the CVE it matched: %v", got[0].Reasons)
	}
	// Rank is always stated, so an operator sees that EternalBlue is "Average"
	// — i.e. it can crash the target — before firing it.
	if !strings.Contains(strings.Join(got[0].Reasons, "; "), "Average") {
		t.Errorf("reliability rank is not surfaced: %v", got[0].Reasons)
	}
}

// A shared CVE puts two modules in play; the tie breaks on Metasploit's own
// reliability ranking rather than on anything we invented.
func TestRankBreaksTiesOnReliability(t *testing.T) {
	entries := loadSample(t)
	got := Rank(entries, Criteria{CVEs: []string{"CVE-2017-0143"}})

	want := []string{
		"exploit/windows/smb/ms17_010_psexec",      // rank 600 Excellent
		"exploit/windows/smb/ms17_010_eternalblue", // rank 200 Average
	}
	if len(got) < 2 {
		t.Fatalf("candidates = %v, want at least 2", modules(got))
	}
	for i, w := range want {
		if got[i].Module != w {
			t.Errorf("candidate[%d] = %q, want %q (order: %v)", i, got[i].Module, w, modules(got))
		}
	}
}

// A post-auth module is not hidden when no credentials are held — an operator
// who can go and get them should still see it — but it must rank below
// anything actually usable.
func TestRankSinksPostAuthWithoutCredentials(t *testing.T) {
	entries := loadSample(t)

	without := Rank(entries, Criteria{Ports: []int{445}, HaveCredentials: false})
	if len(without) == 0 {
		t.Fatal("no candidates for port 445")
	}
	if without[len(without)-1].Module != "exploit/windows/smb/psexec" {
		t.Errorf("post-auth module is not last without credentials: %v", modules(without))
	}
	var sawWarning bool
	for _, c := range without {
		if c.Module == "exploit/windows/smb/psexec" {
			sawWarning = strings.Contains(strings.Join(c.Reasons, " "), "NEEDS CREDENTIALS")
		}
	}
	if !sawWarning {
		t.Error("the post-auth module does not warn that credentials are missing")
	}

	// Holding credentials removes the penalty and the warning. Position is NOT
	// the assertion: psexec still sorts last here because it has no
	// non-exploitative check, which is correct — the point is that it is no
	// longer being punished for a prerequisite the engagement now meets.
	with := Rank(entries, Criteria{Ports: []int{445}, HaveCredentials: true})
	var before, after Candidate
	for _, c := range without {
		if c.Module == "exploit/windows/smb/psexec" {
			before = c
		}
	}
	for _, c := range with {
		if c.Module == "exploit/windows/smb/psexec" {
			after = c
		}
	}
	if after.Score <= before.Score {
		t.Errorf("credentials did not raise the post-auth module's score: %d -> %d", before.Score, after.Score)
	}
	if strings.Contains(strings.Join(after.Reasons, " "), "NEEDS CREDENTIALS") {
		t.Errorf("still warning about credentials we hold: %v", after.Reasons)
	}
}

// ATT&CK is corroborating evidence, never a selector on its own: matching only
// on "same technique" would put an exploit in front of an operator on the
// strength of a category, and it must not fire at all when a CVE already
// matched.
func TestRankATTCKIsCorroboratingOnly(t *testing.T) {
	entries := loadSample(t)

	got := Rank(entries, Criteria{ATTCKTechniqueIDs: []string{"T1210"}})
	if len(got) != 2 {
		t.Fatalf("ATT&CK T1210 selected %v, want the two MS17-010 exploits", modules(got))
	}
	for _, c := range got {
		if !strings.Contains(strings.Join(c.Reasons, " "), "same ATT&CK technique") {
			t.Errorf("%s does not cite the technique it matched: %v", c.Module, c.Reasons)
		}
	}

	// A technique nothing carries selects nothing.
	if got := Rank(entries, Criteria{ATTCKTechniqueIDs: []string{"T9999"}}); len(got) != 0 {
		t.Errorf("an unmatched technique selected %v", modules(got))
	}

	// With a CVE match present, the technique adds no score — the two MS17-010
	// modules both match CVE-2017-0143 and neither should be inflated by also
	// sharing T1210.
	withBoth := Rank(entries, Criteria{CVEs: []string{"CVE-2017-0143"}, ATTCKTechniqueIDs: []string{"T1210"}})
	cveOnly := Rank(entries, Criteria{CVEs: []string{"CVE-2017-0143"}})
	if len(withBoth) != len(cveOnly) {
		t.Fatalf("adding a technique changed the candidate set: %v vs %v", modules(withBoth), modules(cveOnly))
	}
	for i := range withBoth {
		if withBoth[i].Score != cveOnly[i].Score {
			t.Errorf("%s scored %d with a technique and %d without — ATT&CK double-counted alongside a CVE",
				withBoth[i].Module, withBoth[i].Score, cveOnly[i].Score)
		}
	}
}

// Platform is a filter, never a reason on its own: "it runs on Windows" is not
// grounds to fire an exploit at something.
func TestRankPlatformFiltersButDoesNotSelect(t *testing.T) {
	entries := loadSample(t)

	if got := Rank(entries, Criteria{Platform: "Windows"}); got != nil {
		t.Errorf("platform alone selected %v", modules(got))
	}
	got := Rank(entries, Criteria{CVEs: []string{"CVE-2011-2523"}, Platform: "Unix"})
	if len(got) != 1 || got[0].Module != "exploit/unix/ftp/vsftpd_234_backdoor" {
		t.Errorf("platform filter = %v, want only the Unix module", modules(got))
	}
}

// Product matching requires every token, so a version the module path does not
// carry simply fails to match. A missed candidate is a recommendation not made;
// a false one is an exploit pointed at the wrong service.
func TestRankProductMatching(t *testing.T) {
	entries := loadSample(t)

	if got := Rank(entries, Criteria{Product: "vsftpd 2.3.4"}); len(got) != 1 ||
		got[0].Module != "exploit/unix/ftp/vsftpd_234_backdoor" {
		t.Errorf("product match = %v", modules(got))
	}
	if got := Rank(entries, Criteria{Product: "vsftpd 9.9.9"}); len(got) != 0 {
		t.Errorf("a version we have no module for matched anyway: %v", modules(got))
	}
}

// Empty criteria select nothing. "Give me any exploit" has no defensible
// answer, and returning an arbitrary module pointed at a target for no stated
// reason is exactly the behaviour this package exists to prevent.
func TestRankRefusesEmptyCriteria(t *testing.T) {
	if got := Rank(loadSample(t), Criteria{}); got != nil {
		t.Errorf("empty criteria returned %v", modules(got))
	}
	if got := Rank(nil, Criteria{CVEs: []string{"CVE-2017-0144"}}); got != nil {
		t.Errorf("empty catalogue returned %v", modules(got))
	}
}

// TestRankIsDeterministic is the reproducibility claim for selection: the same
// catalogue and criteria must produce the same order every time, including
// under a shuffled input, because Go map iteration and database row order are
// both unstable.
func TestRankIsDeterministic(t *testing.T) {
	entries := loadSample(t)
	crit := Criteria{CVEs: []string{"CVE-2017-0143", "CVE-2011-2523"}, Ports: []int{445, 21}}

	want := modules(Rank(entries, crit))
	if len(want) < 3 {
		t.Fatalf("expected several candidates, got %v", want)
	}

	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 25 {
		shuffled := append([]Entry(nil), entries...)
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		got := modules(Rank(shuffled, crit))
		if len(got) != len(want) {
			t.Fatalf("iteration %d: %d candidates, want %d", i, len(got), len(want))
		}
		for j := range want {
			if got[j] != want[j] {
				t.Fatalf("iteration %d: order changed with input order\n got: %v\nwant: %v", i, got, want)
			}
		}
	}
}

func TestRankLimit(t *testing.T) {
	entries := loadSample(t)
	crit := Criteria{CVEs: []string{"CVE-2017-0143"}, Ports: []int{445, 21, 80}, Limit: 2}
	if got := Rank(entries, crit); len(got) != 2 {
		t.Errorf("limit not applied: %v", modules(got))
	}
}
