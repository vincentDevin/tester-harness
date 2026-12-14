package auditchain

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func sample() Row {
	return Row{ID: 42, EventID: "ev-42", EventType: "tool_call", Source: "agent", ConnID: "c-1", EngagementID: 7,
		TargetID: "6f1c2c4e-1b2a-4d3e-9f00-112233445566", ToolName: "nmap", Status: "completed", Title: "Scan: 10.0.0.0/24",
		Severity: "info", DurationMS: 1234, Payload: `{"args": {"target": "10.0.0.1"}, "n": 1}`,
		CreatedAt: time.Date(2026, 3, 4, 5, 6, 7, 890123000, time.FixedZone("x", -5*3600))}
}

const somePrev = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// The formats are pinned: a change to either breaks every chain already
// sealed with it. The version 1 values are the ones the sealer produced before
// this package existed.
func TestFormatsArePinned(t *testing.T) {
	sparse := Row{ID: 1, EventType: "login", Source: "operator", Payload: "{}", CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct{ got, want string }{
		"v1 genesis": {HashV1(sample(), ""), "5b914e542d81945b8f79b3aff2a84c9001e133c3c856a3326a3cd94d1dbcaf47"},
		"v1 chained": {HashV1(sample(), somePrev), "b7bcf7637a4b327e7a8972d93bf9cbb73fb08dc666fdb23155b784e5fd0e3159"},
		"v1 sparse":  {HashV1(sparse, ""), "89e030a77f43c9002443fcbb62e607a2e9bddc7eca6b328ec5d156c47078aa6b"},
		"v2 leaf":    {Leaf(sample()), "874399699bb89854b9fb5a97f11d0bc733e296bf3ee0c22bef9eac2608fa2776"},
		"v2 link":    {Link(somePrev, Leaf(sample())), "82430ca77db963d4fcaca21048c4c13b37ddbe4f4f52b4589f80b32ca60d1b9f"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %s, want %s", name, tc.got, tc.want)
		}
	}
}

// chain seals rows 1..n: the first v1 ones as version 1, the rest as
// version 2, as a log sealed across the cutover is.
func chain(n, v1 int) []Entry {
	out := make([]Entry, 0, n)
	prev := ""
	for i := 1; i <= n; i++ {
		r := sample()
		r.ID, r.EventID = int64(i), "ev-"+string(rune('a'+i))
		e := Entry{RowID: r.ID, Row: &r, PrevHash: prev}
		if i <= v1 {
			e.Version, e.Hash = V1, HashV1(r, prev)
		} else {
			e.Version, e.Leaf = V2, Leaf(r)
			e.Hash = Link(prev, e.Leaf)
		}
		out = append(out, e)
		prev = e.Hash
	}
	return out
}

func stub(e Entry) Entry { e.Row = nil; return e }

func TestVerifyAcrossTheCutover(t *testing.T) {
	c := chain(6, 3)
	res := Verify(slices.Values(c))
	if !res.Intact || res.Checked != 6 || res.FirstID != 1 || res.LastID != 6 || res.Head != c[5].Hash || res.PrefixTruncated {
		t.Fatalf("result = %+v", res)
	}
	if res := Verify(slices.Values(c[2:])); !res.Intact || !res.PrefixTruncated || res.FirstID != 3 {
		t.Errorf("mid-chain walk = %+v", res)
	}
	if res := Verify(slices.Values([]Entry(nil))); !res.Intact || res.Checked != 0 || res.Head != "" {
		t.Errorf("empty chain = %+v", res)
	}
}

func TestVerifyStubs(t *testing.T) {
	c := chain(6, 2)
	// Version 2 stubs link by their leaves; a version 1 stub cannot be checked.
	c[0], c[3], c[4] = stub(c[0]), stub(c[3]), stub(c[4])
	if res := Verify(slices.Values(c)); !res.Intact || res.Unverifiable != 1 || res.Checked != 6 {
		t.Fatalf("with stubs = %+v", res)
	}

	// A forger rewrites row 3 and re-hashes it, then points stub 4 at the new
	// hash. Stub 4's hash no longer links its leaf, and that is caught.
	forged := chain(6, 2)
	r := *forged[2].Row
	r.Title = "nothing to see"
	forged[2].Row, forged[2].Leaf = &r, Leaf(r)
	forged[2].Hash = Link(forged[2].PrevHash, forged[2].Leaf)
	forged[3] = stub(forged[3])
	forged[3].PrevHash = forged[2].Hash
	res := Verify(slices.Values(forged))
	if res.Intact || res.Break == nil || res.Break.RowID != 4 || !strings.Contains(res.Break.Reason, "link") {
		t.Fatalf("forged row beside a stub = %+v", res)
	}
}

func TestVerifyNamesTheFirstBadRow(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(c []Entry) []Entry
		row  int64
		why  string
	}{
		"v1 field changed":       {func(c []Entry) []Entry { r := *c[1].Row; r.Title = "x"; c[1].Row = &r; return c }, 2, "recorded hash"},
		"v2 field changed":       {func(c []Entry) []Entry { r := *c[4].Row; r.Payload = "{}"; c[4].Row = &r; return c }, 5, "recorded leaf"},
		"v2 leaf replaced":       {func(c []Entry) []Entry { c[4].Leaf = ""; r := *c[4].Row; r.Severity = "high"; c[4].Row = &r; return c }, 5, "link"},
		"lines reordered":        {func(c []Entry) []Entry { c[3], c[4] = c[4], c[3]; return c }, 5, "prev_hash"},
		"row removed":            {func(c []Entry) []Entry { return slices.Delete(c, 2, 3) }, 4, "prev_hash"},
		"content of another row": {func(c []Entry) []Entry { c[3].Row = c[2].Row; return c }, 4, "row 3's"},
		"unknown version":        {func(c []Entry) []Entry { c[5].Version = 9; return c }, 6, "version 9"},
	} {
		res := Verify(slices.Values(tc.edit(chain(6, 3))))
		if res.Intact || res.Break == nil || res.Break.RowID != tc.row || !strings.Contains(res.Break.Reason, tc.why) {
			t.Errorf("%s = %+v, want a break at row %d naming %q", name, res.Break, tc.row, tc.why)
		}
	}
}

// A verifier must be able to run this package without the harness: it
// depends on the standard library alone.
func TestStandardLibraryOnly(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	deps := strings.Fields(string(out))
	if len(deps) != 1 || !strings.HasSuffix(deps[0], "internal/auditchain") {
		t.Errorf("non-standard dependencies: %v", deps)
	}
}
