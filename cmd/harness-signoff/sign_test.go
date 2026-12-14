package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/attest"
)

func preparedStatement(t *testing.T, keyID string) []byte {
	t.Helper()
	subject, _ := json.Marshal(map[string]any{"roe_id": 12, "version": 2, "content_hash": strings.Repeat("c", 64), "authorization_sha256": ""})
	canon, err := attest.Statement{
		Type: attest.StatementType, Kind: "roe", Operator: "alice", KeyID: keyID, EngagementID: 7,
		Subject: subject, Attestation: "reviewed with the client", ChainHead: strings.Repeat("d", 64), ChainRowID: 99,
		IssuedAt: "2026-03-15T12:00:00Z",
	}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canon
}

func TestSignAndVerify(t *testing.T) {
	keyPath, pub := newKey(t)
	r := runCLI("", "enrol-proof", "-key", keyPath, "-operator", "alice")
	if r.code != exitOK {
		t.Fatalf("enrol-proof = %d: %s", r.code, r.stderr)
	}
	if r := runCLI(r.stdout, "verify", "-pub", pub.PublicKey); r.code != exitOK || !strings.Contains(r.stdout, `"kind": "enrol"`) {
		t.Errorf("verify the enrol body = %d %q %q", r.code, r.stdout, r.stderr)
	}

	// sign accepts the canonical bytes, their base64, or the prepare response,
	// and signs exactly the prepared bytes.
	canon := preparedStatement(t, pub.KeyID)
	b64 := base64.StdEncoding.EncodeToString(canon)
	prepared, _ := json.Marshal(map[string]string{"statement": b64, "statement_sha256": "x", "summary": "y"})
	inFile := filepath.Join(t.TempDir(), "prepared.json")
	if err := os.WriteFile(inFile, prepared, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"canonical": {"sign", "-key", keyPath},
		"base64":    {"sign", "-key", keyPath},
		"prepared":  {"sign", "-key", keyPath, "-in", inFile},
	} {
		stdin := map[string]string{"canonical": string(canon) + "\n", "base64": b64 + "\n", "prepared": ""}[name]
		r := runCLI(stdin, args...)
		if r.code != exitOK {
			t.Fatalf("%s: sign = %d: %s", name, r.code, r.stderr)
		}
		for _, want := range []string{"kind              roe", "content_hash", "reviewed with the client", "after audit row   99", "statement sha256"} {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("%s: summary lacks %q:\n%s", name, want, r.stderr)
			}
		}
		var env attest.Envelope
		if err := json.Unmarshal([]byte(r.stdout), &env); err != nil {
			t.Fatalf("%s: envelope %q: %v", name, r.stdout, err)
		}
		if payload, _ := base64.StdEncoding.DecodeString(env.Payload); !bytes.Equal(payload, canon) {
			t.Errorf("%s: signed payload differs from the prepared bytes", name)
		}
		if _, err := attest.Verify(env, resolver(pub)); err != nil {
			t.Errorf("%s: envelope does not verify: %v", name, err)
		}

		if v := runCLI(r.stdout, "verify", "-pub", pub.PublicKey); v.code != exitOK || !strings.Contains(v.stdout, `"engagement_id": 7`) {
			t.Errorf("%s: verify = %d %q %q", name, v.code, v.stdout, v.stderr)
		}
		wrapped, _ := json.Marshal(map[string]any{"envelope": env})
		if v := runCLI(string(wrapped), "verify", "-pub", pub.PublicKey); v.code != exitOK {
			t.Errorf("%s: verify a sign request body = %d %s", name, v.code, v.stderr)
		}
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	keyPath, pub := newKey(t)
	r := runCLI(string(preparedStatement(t, pub.KeyID)), "sign", "-key", keyPath)
	if r.code != exitOK {
		t.Fatalf("sign = %d: %s", r.code, r.stderr)
	}
	var env attest.Envelope
	if err := json.Unmarshal([]byte(r.stdout), &env); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	_, other := newKey(t)

	tampered := map[string]func(attest.Envelope) attest.Envelope{
		"payload": func(e attest.Envelope) attest.Envelope {
			e.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(payload, []byte(`"engagement_id":7`), []byte(`"engagement_id":8`), 1))
			return e
		},
		"signature": func(e attest.Envelope) attest.Envelope {
			sig, _ := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
			sig[0] ^= 1
			e.Signatures = []attest.Signature{{KeyID: e.Signatures[0].KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}}
			return e
		},
		"payload type": func(e attest.Envelope) attest.Envelope { e.PayloadType = "text/plain"; return e },
	}
	for name, mut := range tampered {
		raw, _ := json.Marshal(mut(env))
		if v := runCLI(string(raw), "verify", "-pub", pub.PublicKey); v.code != exitFailed || v.stdout != "" {
			t.Errorf("%s tampered: verify = %d %q", name, v.code, v.stdout)
		}
	}
	if v := runCLI(r.stdout, "verify", "-pub", other.PublicKey); v.code != exitFailed {
		t.Errorf("verify under another key = %d, want 1", v.code)
	}
}

func TestSignRefusals(t *testing.T) {
	keyPath, pub := newKey(t)
	_, other := newKey(t)
	cases := map[string]string{
		"another key's statement":   string(preparedStatement(t, other.KeyID)),
		"empty input":               "",
		"pretty-printed JSON":       strings.Replace(string(preparedStatement(t, pub.KeyID)), ",", ", ", 1),
		"not base64":                "%%%",
		"base64 of junk":            base64.StdEncoding.EncodeToString([]byte("junk")),
		"prepare without statement": `{"summary":"x"}`,
	}
	for name, stdin := range cases {
		if r := runCLI(stdin, "sign", "-key", keyPath); r.code != exitUsage || r.stdout != "" {
			t.Errorf("%s: sign = %d %q", name, r.code, r.stdout)
		}
	}
	if r := runCLI("", "sign", "-key", keyPath, "-in", filepath.Join(t.TempDir(), "missing")); r.code != exitUsage {
		t.Errorf("missing -in file = %d", r.code)
	}
	big := strings.Repeat("A", maxInput+1)
	if r := runCLI(big, "sign", "-key", keyPath); r.code != exitUsage || !strings.Contains(r.stderr, "larger than") {
		t.Errorf("oversized input = %d %s", r.code, r.stderr)
	}
}

func TestSignVerifyUsage(t *testing.T) {
	keyPath, _ := newKey(t)
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"sign no key":     {[]string{"sign"}, exitUsage},
		"verify no pub":   {[]string{"verify"}, exitUsage},
		"verify bad pub":  {[]string{"verify", "-pub", "abc"}, exitUsage},
		"verify not JSON": {[]string{"verify", "-pub", base64.StdEncoding.EncodeToString(make([]byte, 32))}, exitUsage},
		"sign bad key":    {[]string{"sign", "-key", "/nonexistent"}, exitUsage},
		"sign not JSON":   {[]string{"sign", "-key", keyPath}, exitUsage},
		"sign stray arg":  {[]string{"sign", "-key", keyPath, "extra"}, exitUsage},
	} {
		if r := runCLI("not json", tc.args...); r.code != tc.code {
			t.Errorf("%s: exit %d, want %d (%s)", name, r.code, tc.code, r.stderr)
		}
	}
	if r := runCLI(`{"payloadType":""}`, "verify", "-pub", base64.StdEncoding.EncodeToString(make([]byte, 32))); r.code != exitUsage || !strings.Contains(r.stderr, "no envelope") {
		t.Errorf("verify without an envelope = %d %s", r.code, r.stderr)
	}
}
