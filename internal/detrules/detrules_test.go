package detrules

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/attck"
)

const sigmaRule = `
title: Suspicious cmd
id: 11111111-1111-1111-1111-111111111111
status: experimental
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.t9999
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\cmd.exe'
  condition: selection
`

const suricataRules = `# a comment line
alert http any any -> any any (msg:"ET bad thing"; sid:2001; rev:3; classtype:trojan-activity; metadata:mitre_technique_id T1059, author foo;)
alert tcp any any -> any any (msg:"no sid"; rev:1;)
`

const yaraRules = `
rule GoodRule : malware
{
    meta:
        description = "detects a thing"
        attack = "T1055"
    strings:
        $a = "x"
    condition:
        $a
}
rule Unbalanced {
    meta:
        description = "missing brace"
    condition:
        true
`

const kqlRule = "// Detects brute force against T1110\nSecurityEvent | where EventID == 4625\n"
const zeekRule = "# Scan detection T1046 heuristic\nevent connection_established(c: connection) { }\n"

func sampleFiles() map[string]string {
	return map[string]string{
		"rules/proc.yml":      sigmaRule,
		"net/et.rules":        suricataRules,
		"yara/mal.yar":        yaraRules,
		"hunt/bruteforce.kql": kqlRule,
		"zeek/scan.zeek":      zeekRule,
		"README.md":           "# not a rule\n",
	}
}

func buildZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func ruleByFormat(rules []Rule, format string) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.Format == format {
			out = append(out, r)
		}
	}
	return out
}

func assertCorpus(t *testing.T, pack Pack, rules []Rule, skipped []Skipped) {
	t.Helper()
	if pack.RuleCount != 5 || len(rules) != 5 {
		t.Fatalf("rule count = %d / %d, want 5", pack.RuleCount, len(rules))
	}
	if pack.SkippedCount != 2 || len(skipped) != 2 {
		t.Fatalf("skipped = %d / %d, want 2 (a sid-less Suricata rule, an unbalanced YARA rule)", pack.SkippedCount, len(skipped))
	}
	if pack.ATTCKVersion != attck.DatasetVersion {
		t.Errorf("attck_version = %q, want %q", pack.ATTCKVersion, attck.DatasetVersion)
	}
	if pack.ArchiveSHA256 == "" {
		t.Error("no archive digest")
	}

	sig := ruleByFormat(rules, FormatSigma)
	if len(sig) != 1 || !slices.Equal(sig[0].Techniques, []string{"T1059.001"}) ||
		!slices.Equal(sig[0].UnknownTechniques, []string{"T9999"}) || !sig[0].Evaluable {
		t.Errorf("sigma rule = %+v (want T1059.001 known, T9999 unknown, evaluable)", sig)
	}
	if sig[0].LogSource["category"] != "process_creation" || sig[0].LogSource["product"] != "windows" {
		t.Errorf("sigma logsource = %v", sig[0].LogSource)
	}

	sur := ruleByFormat(rules, FormatSuricata)
	if len(sur) != 1 || sur[0].RuleUID != "2001" || sur[0].Title != "ET bad thing" ||
		!slices.Equal(sur[0].Techniques, []string{"T1059"}) {
		t.Errorf("suricata rule = %+v (want sid 2001, msg, T1059)", sur)
	}

	ya := ruleByFormat(rules, FormatYARA)
	if len(ya) != 1 || ya[0].RuleUID != "GoodRule" || ya[0].Title != "detects a thing" ||
		!slices.Equal(ya[0].Techniques, []string{"T1055"}) {
		t.Errorf("yara rule = %+v (want GoodRule, T1055)", ya)
	}

	if kq := ruleByFormat(rules, FormatKQL); len(kq) != 1 || !slices.Equal(kq[0].Techniques, []string{"T1110"}) {
		t.Errorf("kql rule = %+v (want T1110)", kq)
	}
	if ze := ruleByFormat(rules, FormatZeek); len(ze) != 1 || !slices.Equal(ze[0].Techniques, []string{"T1046"}) {
		t.Errorf("zeek rule = %+v (want T1046)", ze)
	}
}

func TestImportZip(t *testing.T) {
	pack, rules, skipped, err := Import(buildZip(t, sampleFiles()), PackMeta{Name: "p", Version: "1"}, Limits{})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	assertCorpus(t, pack, rules, skipped)
}

func TestImportTarGz(t *testing.T) {
	pack, rules, skipped, err := Import(buildTarGz(t, sampleFiles()), PackMeta{Name: "p", Version: "1"}, Limits{})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	assertCorpus(t, pack, rules, skipped)
}

func TestImportPlainTar(t *testing.T) {
	// A plain (ungzipped) tar is detected by its ustar magic.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	body := sigmaRule
	_ = tw.WriteHeader(&tar.Header{Name: "r.yml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_, rules, _, err := Import(buf.Bytes(), PackMeta{}, Limits{})
	if err != nil || len(rules) != 1 {
		t.Fatalf("plain tar: rules=%d err=%v", len(rules), err)
	}
}

func TestImportRejectsUnknownArchive(t *testing.T) {
	if _, _, _, err := Import([]byte("not an archive at all, just text"), PackMeta{}, Limits{}); !errors.Is(err, ErrArchiveFormat) {
		t.Errorf("err = %v, want ErrArchiveFormat", err)
	}
}

func TestImportLimits(t *testing.T) {
	big := buildZip(t, sampleFiles())
	// Archive larger than MaxBytes.
	if _, _, _, err := Import(big, PackMeta{}, Limits{MaxBytes: 10}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("archive-too-big err = %v", err)
	}
	// Too many members.
	if _, _, _, err := Import(big, PackMeta{}, Limits{MaxMembers: 1}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too-many-members err = %v", err)
	}
	// One member over the per-member cap.
	if _, _, _, err := Import(big, PackMeta{}, Limits{MaxMemberBytes: 5}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("member-too-big err = %v", err)
	}
	// A highly compressible tar.gz: the archive is tiny but the uncompressed
	// total is large, so the total-bytes cap fires rather than the archive-size
	// or per-member caps.
	comp := buildTarGz(t, map[string]string{
		"a.yml": strings.Repeat("x", 5000),
		"b.yml": strings.Repeat("y", 5000),
	})
	if _, _, _, err := Import(comp, PackMeta{}, Limits{MaxBytes: 4000, MaxMemberBytes: 100000}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("total-uncompressed err = %v", err)
	}
}

func TestImportMalformedSigmaIsSkipped(t *testing.T) {
	z := buildZip(t, map[string]string{"bad.yml": "title: [unterminated", "ok.yml": sigmaRule})
	pack, _, skipped, err := Import(z, PackMeta{}, Limits{})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if pack.RuleCount != 1 || len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "sigma") {
		t.Errorf("rules=%d skipped=%+v, want 1 rule and 1 sigma skip", pack.RuleCount, skipped)
	}
}

func TestSplitTechniques(t *testing.T) {
	known, unknown := splitTechniques([]string{"t1059.001", "T1059.001", "T9999", "", "T1110"})
	if !slices.Equal(known, []string{"T1059.001", "T1110"}) {
		t.Errorf("known = %v", known)
	}
	if !slices.Equal(unknown, []string{"T9999"}) {
		t.Errorf("unknown = %v", unknown)
	}
}
