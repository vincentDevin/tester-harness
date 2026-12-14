package proof

import (
	"strings"
	"testing"
)

// signatureSamples has, for every signature, output it must recognise.
var signatureSamples = map[string]string{
	"msf-unreachable":    "[-] 192.0.2.10:80 - Exploit failed [unreachable]: Rex::ConnectionRefused The connection was refused by the remote host",
	"msf-timeout":        "[-] Exploit aborted due to failure: timeout-expired: no answer",
	"msf-not-vulnerable": "[-] Exploit aborted due to failure: not-vulnerable: The target is not exploitable.",
	"msf-no-target":      "[-] Exploit failed [no-target]: Unable to automatically select a target",
	"msf-no-access":      "[-] Exploit failed [no-access]: login rejected",
	"msf-bad-config":     "[-] Exploit failed [bad-config]: RHOSTS is not set",
	"rex-unreachable":    "Rex::HostUnreachable The host (192.0.2.10:443) was unreachable.",
	"waf":                "HTTP/1.1 403 Forbidden\nThe request was blocked by the web application firewall",
	"reset":              "read tcp 10.0.0.5:51234->192.0.2.10:443: read: connection reset by peer",
	"refused":            "curl: (7) Failed to connect to 192.0.2.10 port 80: Connection refused",
	"no-route":           "dial tcp 192.0.2.10:22: connect: no route to host",
	"dns":                "curl: (6) Could not resolve host: app.example.com",
	"timeout":            "dial tcp 192.0.2.10:8080: i/o timeout",
	"missing-binary":     "sh: 1: msfconsole: command not found",
	"crash":              "Traceback (most recent call last):\n  File \"exploit.py\", line 3",
}

func TestAttributeEverySignature(t *testing.T) {
	t.Parallel()
	for _, s := range signatures {
		sample, ok := signatureSamples[s.id]
		if !ok {
			t.Errorf("signature %s has no sample output: add one", s.id)
			continue
		}
		if cause, id := Attribute(sample); id != s.id || cause != s.cause {
			t.Errorf("%s: Attribute = %s, %q", s.id, cause, id)
		}
	}
	if len(signatureSamples) != len(signatures) {
		t.Errorf("%d samples for %d signatures", len(signatureSamples), len(signatures))
	}
}

// The first matching signature decides: Metasploit's own reason wins over
// the generic connection text it also prints.
func TestAttributeOrderAndDefault(t *testing.T) {
	t.Parallel()
	if cause, id := Attribute(signatureSamples["msf-unreachable"]); id != "msf-unreachable" || cause != CauseTargetUnreachable {
		t.Errorf("Metasploit's reason = %s %q", cause, id)
	}
	if cause, id := Attribute("[*] Exploit completed, but no session was created."); cause != CauseUnexplained || id != "" {
		t.Errorf("unrecognised output = %s %q", cause, id)
	}
	if cause, _ := Attribute(""); cause != CauseUnexplained {
		t.Errorf("no output = %s", cause)
	}
	// Only the end of a very long output is read.
	long := "Connection refused\n" + strings.Repeat("x", maxAttributed)
	if cause, _ := Attribute(long); cause != CauseUnexplained {
		t.Errorf("a signature before the last %d bytes = %s", maxAttributed, cause)
	}
	if cause, _ := Attribute(strings.Repeat("x", maxAttributed) + "\nConnection refused"); cause != CauseTargetUnreachable {
		t.Errorf("a signature at the end = %s", cause)
	}
}

func TestParseSignaturesRefusals(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"not yaml":             "version: [",
		"no version":           "signatures: []",
		"a repeated id":        "version: '1'\nsignatures:\n- {id: a, cause: defended, pattern: x}\n- {id: a, cause: defended, pattern: y}",
		"no id":                "version: '1'\nsignatures:\n- {cause: defended, pattern: x}",
		"an unknown cause":     "version: '1'\nsignatures:\n- {id: a, cause: bad_luck, pattern: x}",
		"the default cause":    "version: '1'\nsignatures:\n- {id: a, cause: unexplained, pattern: x}",
		"a pattern that fails": "version: '1'\nsignatures:\n- {id: a, cause: defended, pattern: '('}",
	} {
		if _, _, err := parseSignatures([]byte(raw)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("a broken embedded file must stop the build's binary at once")
		}
	}()
	mustSignatures([]byte("version: ["))
}

func TestCauses(t *testing.T) {
	t.Parallel()
	if SignatureSet() == "" {
		t.Error("the signature set has no version")
	}
	blocked := 0
	for _, c := range Causes() {
		if c.BlockedByControls() {
			blocked++
		}
	}
	if blocked != 5 || CauseUnexplained.BlockedByControls() || !CauseDefended.BlockedByControls() {
		t.Errorf("%d causes are controls blocking", blocked)
	}
	if c, ok := CauseForRule("out_of_scope"); !ok || c != CausePolicy {
		t.Errorf("out_of_scope = %s, %v", c, ok)
	}
	if _, ok := CauseForRule("intercept_ask"); ok {
		t.Error("a rule that holds has no cause of its own: its approval decides")
	}
}

func FuzzAttribute(f *testing.F) {
	for _, s := range signatureSamples {
		f.Add(s)
	}
	f.Add("")
	f.Fuzz(func(t *testing.T, output string) {
		cause, id := Attribute(output)
		known := false
		for _, c := range Causes() {
			known = known || c == cause
		}
		if !known || (cause == CauseUnexplained) != (id == "") {
			t.Fatalf("Attribute(%q) = %s, %q", output, cause, id)
		}
	})
}
