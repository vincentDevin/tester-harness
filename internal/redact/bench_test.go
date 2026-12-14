package redact

import "testing"

func BenchmarkMaskText(b *testing.B) {
	r := &Redactor{}
	text := "Authorization: Bearer abcdefghijklmnop.qrstuvwx.yz0123456789 password=hunter2 " +
		`{"token":"abc","note":"ok"} ` + "-----BEGIN PRIVATE KEY-----\nMIIFake\n-----END PRIVATE KEY-----"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = r.MaskText(text)
	}
}

func BenchmarkMaskCredentialsDeep(b *testing.B) {
	r := &Redactor{}
	args := map[string]any{
		"password": "hunter2",
		"nested":   map[string]any{"api_key": "abc", "note": `{"token":"t","x":"y"}`},
		"list":     []any{map[string]any{"secret": "s"}, "plain"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = r.MaskCredentialsDeep(args)
	}
}
