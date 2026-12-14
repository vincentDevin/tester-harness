package auditchain

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// readLines reads an export back into entries, as a verifier does.
func readLines(t *testing.T, in string) []Entry {
	t.Helper()
	var out []Entry
	dec := json.NewDecoder(strings.NewReader(in))
	dec.DisallowUnknownFields()
	for dec.More() {
		var l Line
		if err := dec.Decode(&l); err != nil {
			t.Fatal(err)
		}
		e, err := l.Entry()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func export(t *testing.T, c []Entry) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range c {
		l, err := LineOf(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := enc.Encode(l); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

func TestExportRoundTrips(t *testing.T) {
	c := chain(5, 2)
	res := Verify(slices.Values(readLines(t, export(t, c))))
	if !res.Intact || res.Checked != 5 || res.Head != c[4].Hash {
		t.Fatalf("round trip = %+v", res)
	}

	// A line edited in the file is named.
	edited := strings.Replace(export(t, c), `"title":"Scan: 10.0.0.0/24"`, `"title":"Scan: nothing"`, 1)
	if res := Verify(slices.Values(readLines(t, edited))); res.Intact || res.Break == nil || res.Break.RowID != 1 {
		t.Errorf("edited export = %+v", res)
	}
}

func TestLineRefusesBadInput(t *testing.T) {
	if _, err := (Line{RowID: 3, CreatedAt: "yesterday"}).Entry(); err == nil {
		t.Error("a line with a bad time read")
	}
	if _, err := LineOf(stub(chain(1, 0)[0])); err == nil {
		t.Error("a stub rendered as a line")
	}
}
