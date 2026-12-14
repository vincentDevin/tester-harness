package detrules

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestFirstHelpers(t *testing.T) {
	if firstNonEmpty("", "", "") != "" {
		t.Error("firstNonEmpty of all-empty should be empty")
	}
	if firstNonEmpty("", "b", "c") != "b" {
		t.Error("firstNonEmpty should return the first non-empty")
	}
	if firstLine("one line, no newline") != "one line, no newline" {
		t.Error("firstLine without a newline")
	}
	if firstLine("") != "" {
		t.Error("firstLine of empty")
	}
}

func TestParseRuleUnknownFormat(t *testing.T) {
	_, sk := parseRule("bogus", []byte("x"), "p")
	if len(sk) != 1 || !strings.Contains(sk[0].Reason, "unknown format") {
		t.Errorf("unknown format skip = %+v", sk)
	}
}

func TestParseSigmaFallbacksAndEvaluability(t *testing.T) {
	// No id and no logsource: uid falls back to the title, logsource is nil.
	const noID = "title: NoID rule\ndetection:\n  sel: {A: b}\n  condition: sel\n"
	rs, sk := parseSigma([]byte(noID), "x.yml")
	if len(sk) != 0 || len(rs) != 1 {
		t.Fatalf("rs=%d sk=%+v", len(rs), sk)
	}
	if rs[0].RuleUID != "NoID rule" || rs[0].LogSource != nil {
		t.Errorf("fallback rule = %+v", rs[0])
	}
	// A keyword-list selection is outside the evaluable subset.
	const unsup = "title: kw\ndetection:\n  sel: [foo, bar]\n  condition: sel\n"
	rs2, _ := parseSigma([]byte(unsup), "y.yml")
	if len(rs2) != 1 || rs2[0].Evaluable || rs2[0].ParseNote == "" {
		t.Errorf("unsupported rule = %+v", rs2)
	}
}

func TestParseYARAEdgeCases(t *testing.T) {
	// No rule block at all.
	_, sk := parseYARA([]byte("// just a comment, no rule here\n"), "x.yar")
	if len(sk) != 1 || !strings.Contains(sk[0].Reason, "no rule") {
		t.Errorf("no-rule skip = %+v", sk)
	}
	// Technique from the tag list, title falls back to the rule name (no meta description).
	const tagged = "rule Tagged : t1046 persistence {\n  condition:\n    true\n}\n"
	rs, _ := parseYARA([]byte(tagged), "y.yar")
	if len(rs) != 1 || !slices.Equal(rs[0].Techniques, []string{"T1046"}) || rs[0].Title != "Tagged" {
		t.Errorf("tagged rule = %+v", rs)
	}
	// A rule header with no body brace.
	_, sk2 := parseYARA([]byte("rule NoBody\n"), "z.yar")
	if len(sk2) != 1 || !strings.Contains(sk2[0].Reason, "no body") {
		t.Errorf("no-body skip = %+v", sk2)
	}
}

func TestParseSuricataNoRules(t *testing.T) {
	_, sk := parseSuricata([]byte("# only comments\n\n"), "x.rules")
	if len(sk) != 1 || !strings.Contains(sk[0].Reason, "no rule") {
		t.Errorf("no-rule skip = %+v", sk)
	}
}

func TestReadArchiveErrors(t *testing.T) {
	// gzip magic but garbage after it.
	if _, _, _, err := Import([]byte{0x1f, 0x8b, 0x00, 0x01, 0x02, 0x03}, PackMeta{}, Limits{}); err == nil {
		t.Error("want a gzip error")
	}
	// zip magic but a corrupt archive.
	if _, _, _, err := Import([]byte("PK\x03\x04 not really a zip"), PackMeta{}, Limits{}); err == nil {
		t.Error("want a zip error")
	}
}

func TestImportSkipsDirectoryEntries(t *testing.T) {
	// A zip whose directory entries must be skipped, leaving one rule.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	if _, err := zw.Create("rules/"); err != nil { // directory entry
		t.Fatal(err)
	}
	w, err := zw.Create("rules/r.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(sigmaRule))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, rules, _, err := Import(zbuf.Bytes(), PackMeta{}, Limits{}); err != nil || len(rules) != 1 {
		t.Fatalf("zip dir skip: rules=%d err=%v", len(rules), err)
	}

	// A tar carrying a directory header, which readTar must skip.
	var tbuf bytes.Buffer
	tw := tar.NewWriter(&tbuf)
	if err := tw.WriteHeader(&tar.Header{Name: "d/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "d/r.yml", Mode: 0o644, Size: int64(len(sigmaRule)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(sigmaRule))
	_ = tw.Close()
	if _, rules, _, err := Import(tbuf.Bytes(), PackMeta{}, Limits{}); err != nil || len(rules) != 1 {
		t.Fatalf("tar dir skip: rules=%d err=%v", len(rules), err)
	}
}
