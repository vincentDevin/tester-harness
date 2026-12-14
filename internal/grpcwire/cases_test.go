package grpcwire

import (
	"bytes"
	"strings"
	"testing"
)

func TestWireCases(t *testing.T) {
	seed := AppendBytes(AppendVarint(nil, 1, 7), 2, []byte("seed"))
	cases, err := WireCases(seed)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"field 1: varint 0", "field 1: varint 2^63", "field 1: varint max uint64",
		"field 1: varint longer than 10 bytes", "field 1: dropped", "field 1: repeated",
		"field 2: empty", "field 2: 64 KiB", "field 2: invalid UTF-8", "field 2: length past the message",
		"field 2: dropped", "field 2: repeated", "empty message", "an unknown field", "wire type 3 (a group)",
	}
	got := make([]string, 0, len(cases))
	malformed := map[string]bool{}
	for _, c := range cases {
		got = append(got, c.Name)
		malformed[c.Name] = c.Malformed
	}
	for _, name := range want {
		if !contains(got, name) {
			t.Errorf("missing case %q in %q", name, got)
		}
	}
	if !malformed["field 1: varint longer than 10 bytes"] || !malformed["field 2: length past the message"] || !malformed["wire type 3 (a group)"] {
		t.Errorf("malformed cases not marked: %v", malformed)
	}
	if malformed["field 2: invalid UTF-8"] {
		t.Error("schema-less invalid UTF-8 is not necessarily malformed protobuf")
	}
	large := findCase(t, cases, "field 2: 64 KiB")
	fields, err := spans(large.Message)
	if err != nil || len(fields) != 2 || len(fields[1].raw) != LargeLen+4 {
		t.Errorf("64 KiB case has fields=%d bytes=%d err=%v", len(fields), len(fields[1].raw), err)
	}
}

func TestWireCasesRejectsBadOrLargeSeed(t *testing.T) {
	for name, seed := range map[string][]byte{
		"cut varint": {0x08, 0x80},
		"too large":  bytes.Repeat([]byte{0}, MaxSeedBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := WireCases(seed); err == nil {
				t.Fatal("WireCases accepted the seed")
			}
		})
	}
}

func TestWireCasesAreBounded(t *testing.T) {
	var seed []byte
	for n := int32(1); n <= 120; n++ {
		seed = AppendVarint(seed, n, uint64(n))
	}
	cases, err := WireCases(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != MaxCases {
		t.Fatalf("got %d cases, want cap %d", len(cases), MaxCases)
	}
	for _, name := range []string{"empty message", "an unknown field", "wire type 3 (a group)"} {
		if !contains(caseNames(cases), name) {
			t.Errorf("bounded set lost reserved case %q", name)
		}
	}
}

func TestFrameCases(t *testing.T) {
	msg := []byte{0x08, 0x01}
	cases := FrameCases(msg)
	if len(cases) != 5 {
		t.Fatalf("got %d frame cases", len(cases))
	}
	for _, name := range []string{
		"frame: no frame", "frame: length past the body", "frame: a header cut short",
		"frame: compressed, with no encoding named", "frame: two messages",
	} {
		if !contains(frameNames(cases), name) {
			t.Errorf("missing frame case %q", name)
		}
	}
	if !findFrameCase(t, cases, "frame: length past the body").Malformed ||
		!findFrameCase(t, cases, "frame: a header cut short").Malformed ||
		!findFrameCase(t, cases, "frame: compressed, with no encoding named").Malformed {
		t.Error("malformed frame cases are not marked")
	}
}

func findCase(t *testing.T, cases []Case, name string) Case {
	t.Helper()
	for _, c := range cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no case %q", name)
	return Case{}
}

func findFrameCase(t *testing.T, cases []FrameCase, name string) FrameCase {
	t.Helper()
	for _, c := range cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no frame case %q", name)
	return FrameCase{}
}

func caseNames(cases []Case) []string {
	names := make([]string, len(cases))
	for i, c := range cases {
		names[i] = c.Name
	}
	return names
}

func frameNames(cases []FrameCase) []string {
	names := make([]string, len(cases))
	for i, c := range cases {
		names[i] = c.Name
	}
	return names
}

func contains(names []string, want string) bool {
	for _, name := range names {
		if strings.EqualFold(name, want) {
			return true
		}
	}
	return false
}
