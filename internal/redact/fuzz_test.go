package redact

import (
	"encoding/json"
	"testing"
)

func FuzzMaskText(f *testing.F) {
	f.Add("Authorization: Bearer abc.def.ghi")
	f.Add("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----")
	f.Add(`{"password":"hunter2","nested":{"api_key":"xyz"}}`)
	f.Add("key=value token=abc")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		r := &Redactor{}
		out := r.MaskText(s)
		if len(s) == 0 && out != s {
			t.Fatalf("empty input changed to %q", out)
		}
	})
}

func FuzzIsCredentialKey(f *testing.F) {
	f.Add("password")
	f.Add("api_key")
	f.Add("ordinary_field")
	f.Fuzz(func(t *testing.T, key string) {
		_ = IsCredentialKey(key)
	})
}

func FuzzMaskCredentialsDeep(f *testing.F) {
	f.Add(`{"password":"hunter2","nested":{"api_key":"xyz"},"list":[{"token":"t"}]}`)
	f.Add(`{"note":{"password":"x"}}`)
	f.Add(`not json`)
	f.Fuzz(func(t *testing.T, raw string) {
		var args map[string]any
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			return
		}
		r := &Redactor{}
		out := r.MaskCredentialsDeep(args)
		if out == nil {
			t.Fatal("MaskCredentialsDeep returned nil for a decoded object")
		}
	})
}
