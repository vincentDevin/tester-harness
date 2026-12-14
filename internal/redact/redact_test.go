package redact

import (
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func testRedactor() *Redactor {
	return New([]config.ToolConfig{
		{
			Name: "hydra",
			Parameters: []config.ParameterConfig{
				{Name: "username", Flag: "-l"},                  // not sensitive
				{Name: "password", Flag: "-p", Sensitive: true}, // sensitive flag value
				{Name: "target", Position: intptr(0)},           // not sensitive
			},
		},
		{
			Name: "zap",
			Parameters: []config.ParameterConfig{
				{Name: "api_key", Flag: "--api-key", Format: "combined", Sensitive: true},
			},
		},
		{
			Name: "rpcclient",
			Parameters: []config.ParameterConfig{
				// Positional secret (no flag) — covered by MaskArgs, not MaskArgv.
				{Name: "password", Position: intptr(2), Sensitive: true},
			},
		},
		{
			Name: "nmap", // no sensitive params; -p here is a port list
			Parameters: []config.ParameterConfig{
				{Name: "ports", Flag: "-p"},
			},
		},
	})
}

func intptr(i int) *int { return &i }

func TestMaskArgs(t *testing.T) {
	r := testRedactor()
	in := map[string]any{"username": "admin", "password": "hunter2", "target": "10.0.0.1"}
	got := r.MaskArgs("hydra", in)

	if got["password"] != Mask {
		t.Errorf("password not masked: %v", got["password"])
	}
	if got["username"] != "admin" || got["target"] != "10.0.0.1" {
		t.Errorf("non-sensitive values altered: %v", got)
	}
	// Input must not be mutated.
	if in["password"] != "hunter2" {
		t.Errorf("input map was mutated: %v", in)
	}
	// Positional secret in the map is masked by name.
	rp := r.MaskArgs("rpcclient", map[string]any{"password": "s3cr3t", "host": "dc01"})
	if rp["password"] != Mask || rp["host"] != "dc01" {
		t.Errorf("rpcclient positional secret not masked by name: %v", rp)
	}
	// Tool with no sensitive params: returned unchanged (same map reference).
	clean := map[string]any{"ports": "1-65535"}
	if out := r.MaskArgs("nmap", clean); !reflect.DeepEqual(out, clean) {
		t.Errorf("nmap args should be unchanged: %v", out)
	}
	// nil-safe.
	var nilR *Redactor
	if out := nilR.MaskArgs("hydra", in); !reflect.DeepEqual(out, in) {
		t.Errorf("nil redactor should return input unchanged")
	}
}

func TestMaskArgv(t *testing.T) {
	r := testRedactor()
	tests := []struct {
		name string
		tool string
		in   []string
		want []string
	}{
		{
			name: "flag form per-tool marker",
			tool: "hydra",
			in:   []string{"-l", "admin", "-p", "hunter2", "10.0.0.1"},
			want: []string{"-l", "admin", "-p", Mask, "10.0.0.1"},
		},
		{
			name: "combined form per-tool marker",
			tool: "zap",
			in:   []string{"--api-key=supersecret", "-t", "http://x"},
			want: []string{"--api-key=" + Mask, "-t", "http://x"},
		},
		{
			name: "fallback flag on untagged tool",
			tool: "unknown-tool",
			in:   []string{"--password", "p4ss", "--url", "http://x"},
			want: []string{"--password", Mask, "--url", "http://x"},
		},
		{
			name: "nmap -p port list over-masked via fallback (accepted)",
			tool: "nmap",
			in:   []string{"-p", "1-65535", "10.0.0.1"},
			want: []string{"-p", Mask, "10.0.0.1"},
		},
		{
			name: "non-sensitive untouched",
			tool: "hydra",
			in:   []string{"-l", "admin", "10.0.0.1"},
			want: []string{"-l", "admin", "10.0.0.1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := append([]string(nil), tt.in...)
			got := r.MaskArgv(tt.tool, tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("MaskArgv = %v, want %v", got, tt.want)
			}
			// Input slice must not be mutated.
			if !reflect.DeepEqual(tt.in, orig) {
				t.Errorf("input argv was mutated: %v != %v", tt.in, orig)
			}
		})
	}
}

func TestMaskText(t *testing.T) {
	r := testRedactor()
	tests := []struct {
		name        string
		in          string
		wantContain string
		wantAbsent  string
	}{
		{"bearer", "Authorization: Bearer abc.def.ghi123", Mask, "abc.def.ghi123"},
		{"jwt", "token eyJhbGc.eyJzdWI.sIgVaLuE_x", "[REDACTED_JWT]", "eyJhbGc.eyJzdWI"},
		{"kv password", "login failed for password=hunter2 user=admin", Mask, "hunter2"},
		{"kv api_key colon", "api_key: sk-12345abcde", Mask, "sk-12345abcde"},
		{"aws key", "found AKIAIOSFODNN7EXAMPLE in config", "[REDACTED_AWS_KEY]", "AKIAIOSFODNN7EXAMPLE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := r.MaskText(tt.in)
			if !contains(got, tt.wantContain) {
				t.Errorf("MaskText(%q) = %q, want to contain %q", tt.in, got, tt.wantContain)
			}
			if tt.wantAbsent != "" && contains(got, tt.wantAbsent) {
				t.Errorf("MaskText(%q) = %q, should not contain %q", tt.in, got, tt.wantAbsent)
			}
		})
	}
	// Clean text (hex/base64 dump) is preserved — no entropy heuristic.
	clean := "MD5: d41d8cd98f00b204e9800998ecf8427e and base64 SGVsbG8gd29ybGQ="
	if got := r.MaskText(clean); got != clean {
		t.Errorf("clean hex/base64 should be preserved: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestMaskCredentialKeys covers the gap MaskArgs cannot: values whose keys are
// defined by an external tool rather than by our catalog, so no `sensitive:`
// marker can ever reach them. Exploit module options are the case that forced
// it.
func TestMaskCredentialKeys(t *testing.T) {
	r := New(nil)

	got := r.MaskCredentialKeys(map[string]any{
		"RHOSTS":       "10.0.0.5",
		"RPORT":        445,
		"SMBPass":      "hunter2",
		"HttpPassword": "s3cret",
		"API_KEY":      "abc",
		"PASSIVE":      true,
		"SMBUser":      "svc-backup",
	})

	for _, k := range []string{"SMBPass", "HttpPassword", "API_KEY"} {
		if got[k] != Mask {
			t.Errorf("%s = %v, want it masked", k, got[k])
		}
	}
	// Over-masking would gut the audit record, which is the same reason
	// MaskText refuses to touch generic hex and base64. PASSIVE contains
	// "pass" and must survive.
	if got["PASSIVE"] != true {
		t.Errorf("PASSIVE was masked; \"pass\" must match only as a whole key or suffix")
	}
	if got["RHOSTS"] != "10.0.0.5" || got["RPORT"] != 445 || got["SMBUser"] != "svc-backup" {
		t.Errorf("non-secret options were altered: %+v", got)
	}
}

// The input map is the live copy a tool executes with; masking must never
// mutate it or the exploit would run with [REDACTED] as its password.
func TestMaskCredentialKeysDoesNotMutateInput(t *testing.T) {
	in := map[string]any{"SMBPass": "hunter2"}
	out := New(nil).MaskCredentialKeys(in)
	if in["SMBPass"] != "hunter2" {
		t.Fatal("masking mutated the live options map")
	}
	if out["SMBPass"] != Mask {
		t.Fatal("the returned copy is not masked")
	}
}

func TestIsCredentialKey(t *testing.T) {
	for _, k := range []string{"password", "SMBPass", "ftp_pass", "API_KEY", "secret", "TOKEN", "private_key"} {
		if !IsCredentialKey(k) {
			t.Errorf("%q should be treated as a credential key", k)
		}
	}
	for _, k := range []string{"PASSIVE", "RHOSTS", "RPORT", "", "passthrough"} {
		if IsCredentialKey(k) {
			t.Errorf("%q should NOT be treated as a credential key", k)
		}
	}
}

// TestNestedJSONCredentialsLeak demonstrates the gap this change closes.
// run_exploit dispatches to the metasploit tool with the Metasploit options
// flattened into a JSON *string*, so the credential lands one level below
// anything the two existing maskers can see:
//
//   - MaskArgs is marker-driven, and tools/metasploit.yaml declares no
//     `sensitive: true` parameter, so it returns the map untouched.
//   - MaskCredentialKeys inspects top-level key NAMES, and the key here is
//     "options" — not a credential name. Its JSON-string value is opaque to it.
//
// The result is a real password in harness.tool_runs.args in clear text,
// contradicting the contract asserted in tool_runs.go.
func TestNestedJSONCredentialsLeak(t *testing.T) {
	r := New(nil)
	args := map[string]any{
		"module":  "exploit/windows/smb/psexec",
		"options": `{"RHOSTS":"10.0.0.5","SMBUser":"admin","SMBPass":"hunter2"}`,
	}

	// Both existing maskers are no-ops for this shape — that IS the bug.
	if got := r.MaskArgs("metasploit", args); got["options"] != args["options"] {
		t.Fatal("precondition changed: MaskArgs now masks metasploit options")
	}
	if got := r.MaskCredentialKeys(args); got["options"] != args["options"] {
		t.Fatal("precondition changed: MaskCredentialKeys now reaches into the JSON string")
	}

	// The fix.
	got := r.MaskCredentialsDeep(args)
	opts, ok := got["options"].(string)
	if !ok {
		t.Fatalf("options should stay a JSON string, got %T", got["options"])
	}
	if strings.Contains(opts, "hunter2") {
		t.Errorf("password survived masking: %s", opts)
	}
	if !strings.Contains(opts, Mask) {
		t.Errorf("no mask applied: %s", opts)
	}
	// Non-credential fields must survive — the evidence value of the row is
	// knowing WHICH host and WHICH module, and blanket-masking destroys it.
	for _, want := range []string{"10.0.0.5", "admin", "RHOSTS"} {
		if !strings.Contains(opts, want) {
			t.Errorf("masking destroyed non-credential field %q: %s", want, opts)
		}
	}
	if got["module"] != args["module"] {
		t.Errorf("module changed: %v", got["module"])
	}
}

func TestMaskCredentialsDeepShapes(t *testing.T) {
	r := New(nil)

	// Top-level credential key, no JSON involved.
	got := r.MaskCredentialsDeep(map[string]any{"password": "s3cret", "host": "h"})
	if got["password"] != Mask || got["host"] != "h" {
		t.Errorf("top-level masking wrong: %v", got)
	}

	// Nested map (not a string).
	got = r.MaskCredentialsDeep(map[string]any{"creds": map[string]any{"api_key": "k"}})
	inner, _ := got["creds"].(map[string]any)
	if inner == nil || inner["api_key"] != Mask {
		t.Errorf("nested map not masked: %v", got)
	}

	// A string that is not JSON must pass through untouched, not be mangled.
	got = r.MaskCredentialsDeep(map[string]any{"note": "not json {oops"})
	if got["note"] != "not json {oops" {
		t.Errorf("non-JSON string was altered: %v", got["note"])
	}

	// A JSON array string with no credentials stays byte-identical.
	const arr = `["a","b"]`
	got = r.MaskCredentialsDeep(map[string]any{"list": arr})
	if got["list"] != arr {
		t.Errorf("clean JSON array altered: %v", got["list"])
	}

	// Nil/empty are safe.
	if got := r.MaskCredentialsDeep(nil); got != nil {
		t.Errorf("nil input should return nil, got %v", got)
	}
	var nilR *Redactor
	if got := nilR.MaskCredentialsDeep(map[string]any{"password": "p"}); got["password"] != Mask {
		t.Error("a nil Redactor must still mask — masking is not optional")
	}
}

func TestMaskDeepNestedContainers(t *testing.T) {
	r := New(nil)
	in := map[string]any{
		"targets": []any{
			map[string]any{"host": "198.51.100.7", "password": "pw-one"},
			"plain",
			[]any{map[string]any{"token": "tok-two"}},
			42,
			nil,
		},
		"outer": map[string]any{
			"inner": map[string]any{"secret": "s-three", "port": 22},
		},
		"count": 3,
		"flag":  true,
	}
	got := r.MaskCredentialsDeep(in)

	list := got["targets"].([]any)
	if m := list[0].(map[string]any); m["password"] != Mask || m["host"] != "198.51.100.7" {
		t.Errorf("map inside slice: %v", m)
	}
	if list[1] != "plain" || list[3] != 42 || list[4] != nil {
		t.Errorf("scalars in slice altered: %v", list)
	}
	if m := list[2].([]any)[0].(map[string]any); m["token"] != Mask {
		t.Errorf("slice inside slice: %v", m)
	}
	inner := got["outer"].(map[string]any)["inner"].(map[string]any)
	if inner["secret"] != Mask || inner["port"] != 22 {
		t.Errorf("deep map: %v", inner)
	}
	if got["count"] != 3 || got["flag"] != true {
		t.Errorf("top-level scalars altered: %v", got)
	}
	// Input must be left intact.
	if in["targets"].([]any)[0].(map[string]any)["password"] != "pw-one" {
		t.Error("input was mutated")
	}
}

func TestMaskDeepJSONStrings(t *testing.T) {
	r := New(nil)
	cases := []struct {
		name, in string
		changed  bool
		absent   string
		keep     []string
	}{
		{"nested object", `{"cfg":{"db_password":"hunter2","host":"db.example.com"}}`, true, "hunter2", []string{"db.example.com"}},
		{"json inside json", `{"payload":"{\"api_key\":\"k-123\",\"n\":1}"}`, true, "k-123", []string{`\"n\":1`}},
		{"leading whitespace", "  \n" + `{"password":"pw-x"}`, true, "pw-x", nil},
		{"clean object untouched", `{ "host" : "example.com" }`, false, "", nil},
		{"clean nested string untouched", `{"a":"{\"b\":1}"}`, false, "", nil},
		{"broken json untouched", `{"password":"pw-y"`, false, "", nil},
		{"non-object json untouched", `["password"]`, false, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := r.MaskCredentialsDeep(map[string]any{"data": tc.in})["data"].(string)
			if (out != tc.in) != tc.changed {
				t.Fatalf("changed = %v, want %v: %q", out != tc.in, tc.changed, out)
			}
			if tc.absent != "" && strings.Contains(out, tc.absent) {
				t.Errorf("secret %q survived: %s", tc.absent, out)
			}
			if tc.changed && !strings.Contains(out, Mask) {
				t.Errorf("no mask in %s", out)
			}
			for _, k := range tc.keep {
				if !strings.Contains(out, k) {
					t.Errorf("lost %q in %s", k, out)
				}
			}
		})
	}
}

func TestMaskTextSecretShapes(t *testing.T) {
	r := New(nil)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEFAKEFAKE\nline2\n-----END RSA PRIVATE KEY-----"
	cases := []struct{ name, in, absent, want string }{
		{"pem block", "key:\n" + pem + "\ndone", "MIIFAKEFAKEFAKE", "[REDACTED_PRIVATE_KEY]"},
		{"pem pkcs8", "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----", "QUJD", "[REDACTED_PRIVATE_KEY]"},
		{"lowercase bearer", "authorization: bearer abc123XYZ==", "abc123XYZ", "bearer " + Mask},
		{"url-ish password", "connect password=p4ss:word&x", "p4ss", "password=" + Mask},
		{"secret key spaced", "SECRET_KEY = abcdef", "abcdef", Mask},
		{"access-key colon", "access-key:AKfake123", "AKfake123", Mask},
		{"two secrets", "token=aaa111 and passwd:bbb222", "aaa111", Mask},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.MaskText(tc.in)
			if strings.Contains(got, tc.absent) {
				t.Errorf("secret survived: %q", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("%q lacks %q", got, tc.want)
			}
		})
	}
	if got := r.MaskText("passwd:bbb222 token=aaa111"); strings.Contains(got, "bbb222") || strings.Contains(got, "aaa111") {
		t.Errorf("both secrets must be masked: %q", got)
	}
	for _, clean := range []string{"", "passphrase hint is unrelated", "see https://example.com/docs?page=2", "tokenizer ok"} {
		if got := r.MaskText(clean); got != clean {
			t.Errorf("clean text changed: %q -> %q", clean, got)
		}
	}
	var nilR *Redactor
	if got := nilR.MaskText("password=x"); strings.Contains(got, "=x") {
		t.Errorf("nil redactor must still mask: %q", got)
	}
}

func TestMaskArgvEdgeCases(t *testing.T) {
	r := testRedactor()
	if got := r.MaskArgv("hydra", nil); got != nil {
		t.Errorf("nil argv = %v", got)
	}
	empty := []string{}
	if got := r.MaskArgv("hydra", empty); len(got) != 0 {
		t.Errorf("empty argv = %v", got)
	}

	// Trailing flag with no value, and combined form, must not panic or overrun.
	got := r.MaskArgv("hydra", []string{"-l", "admin", "-p"})
	if !reflect.DeepEqual(got, []string{"-l", "admin", "-p"}) {
		t.Errorf("trailing flag: %v", got)
	}
	got = r.MaskArgv("zap", []string{"--api-key=abc", "--other=keep"})
	if !reflect.DeepEqual(got, []string{"--api-key=" + Mask, "--other=keep"}) {
		t.Errorf("combined: %v", got)
	}

	// A nil Redactor still masks the fallback flags and leaves input intact.
	var nilR *Redactor
	in := []string{"--token", "t0k", "--password=pw", "--host", "example.com"}
	got = nilR.MaskArgv("anything", in)
	want := []string{"--token", Mask, "--password=" + Mask, "--host", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("nil redactor: %v, want %v", got, want)
	}
	if in[1] != "t0k" {
		t.Error("input argv mutated")
	}
}

func TestMaskCredentialKeysEmptyAndClean(t *testing.T) {
	r := New(nil)
	if got := r.MaskCredentialKeys(nil); got != nil {
		t.Errorf("nil = %v", got)
	}
	clean := map[string]any{"host": "example.com"}
	got := r.MaskCredentialKeys(clean)
	if !reflect.DeepEqual(got, clean) {
		t.Errorf("clean map changed: %v", got)
	}
	if got := r.MaskCredentialsDeep(map[string]any{}); len(got) != 0 {
		t.Errorf("empty deep = %v", got)
	}
}
