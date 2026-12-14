package sandbox

import (
	"testing"
	"time"
)

func FuzzParseTargetScope(f *testing.F) {
	for _, s := range []string{
		`{"cidrs":["192.0.2.0/24"]}`,
		`{"hostnames":["app.example.com"],"url_globs":["https://app.example.com/*"]}`,
		`{"hostnames":["app.example.com"],"deny":{"hostnames":["admin.example.com"]}}`,
		`{"tenants":["tenant-a"],"cidrs":["10.0.0.0/8"]}`,
		`{"unknown":true}`,
		`{}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		ts, err := ParseTargetScope(raw)
		if err != nil {
			return
		}
		sc := ts.Scope()
		for _, argv := range [][]string{
			{"192.0.2.10"},
			{"https://app.example.com/login"},
			{"10.1.2.3"},
			{},
		} {
			_ = sc.Evaluate(Request{Tool: "nmap", Argv: argv, At: time.Unix(0, 0)})
		}
		_ = sc.ValidateBoundaries()
	})
}
