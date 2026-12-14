package auditbundle

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/auditchain"
)

// chainOf seals rows into a format 2 chain after prev, then renders the ones
// in keep in full and the rest as stubs.
func chainOf(t *testing.T, prev string, keep map[int64]bool, ids ...int64) (string, []auditchain.Entry) {
	t.Helper()
	var b strings.Builder
	var sealed []auditchain.Entry
	for _, id := range ids {
		row := auditchain.Row{ID: id, EventType: "tool_call", Source: "agent", Payload: `{"n":1}`, CreatedAt: time.Unix(id, 0).UTC()}
		leaf := auditchain.Leaf(row)
		e := auditchain.Entry{Version: auditchain.V2, RowID: id, Row: &row, Leaf: leaf, PrevHash: prev, Hash: auditchain.Link(prev, leaf)}
		sealed, prev = append(sealed, e), e.Hash
		var line any = StubLine{RowID: id, Version: auditchain.V2, Stub: true, Leaf: leaf}
		if keep[id] {
			l, err := auditchain.LineOf(e)
			if err != nil {
				t.Fatal(err)
			}
			line = l
		}
		raw, _ := json.Marshal(line)
		b.Write(append(raw, '\n'))
	}
	return b.String(), sealed
}

// Stubs carry the chain across rows the bundle does not disclose; a stub
// whose leaf was altered breaks the chain at the next row given in full.
func TestChainEntriesWalkStubs(t *testing.T) {
	t.Parallel()
	data, sealed := chainOf(t, "p0", map[int64]bool{2: true, 4: true}, 1, 2, 3, 4)
	entries, err := ChainEntries([]byte(data), "p0")
	if err != nil {
		t.Fatal(err)
	}
	res := auditchain.Verify(slices.Values(entries))
	if !res.Intact || res.Head != sealed[3].Hash || entries[0].Row != nil || entries[1].Row == nil {
		t.Fatalf("walk = %+v", res)
	}

	forged := strings.Replace(data, sealed[2].Leaf, strings.Repeat("0", 64), 1)
	entries, err = ChainEntries([]byte(forged), "p0")
	if err != nil {
		t.Fatal(err)
	}
	if res := auditchain.Verify(slices.Values(entries)); res.Intact || res.Break.RowID != 4 {
		t.Errorf("a forged stub = %+v, want a break at row 4", res)
	}
}

// A format 1 stub carries its hash, which the next row links to; its own
// link cannot be checked.
func TestChainEntriesFormat1Stub(t *testing.T) {
	t.Parallel()
	raw, _ := json.Marshal(StubLine{RowID: 1, Version: auditchain.V1, Stub: true, Hash: "h1"})
	entries, err := ChainEntries(append(raw, '\n'), "")
	if err != nil {
		t.Fatal(err)
	}
	if res := auditchain.Verify(slices.Values(entries)); !res.Intact || res.Unverifiable != 1 || res.Head != "h1" {
		t.Errorf("a format 1 stub = %+v", res)
	}
}

func TestChainEntriesRefusals(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"not JSON":                    `{`,
		"a stub with a foreign field": `{"row_id":1,"chain_version":2,"stub":true,"leaf_hash":"l","title":"x"}`,
		"a row with a foreign field":  `{"row_id":1,"chain_version":2,"extra":true}`,
		"a row with no time":          `{"row_id":1,"chain_version":2,"created_at":"never"}`,
	} {
		if _, err := ChainEntries([]byte(line+"\n"), ""); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	if _, err := ChainEntries([]byte(strings.Repeat("x", 65<<20)), ""); err == nil {
		t.Error("a line past the limit was read")
	}
}
