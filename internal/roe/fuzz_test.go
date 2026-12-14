package roe

import "testing"

func FuzzParseDocument(f *testing.F) {
	for _, s := range []string{
		`{"schema_version":3,"scope":{"cidrs":["192.0.2.0/24"]}}`,
		`{"schema_version":2,"tools":[{"match_type":"tool","pattern":"hydra","action":"deny","reason":"no"}]}`,
		`{"schema_version":3,"opsec":"stealth","overtness":{"mode":"stealth","covert":{"client_authorizer":"alice"}}}`,
		`{"schema_version":3,"permitted_dangerous_classes":["resource_exhaustion"],"deviation":{"tools":"ask"}}`,
		`{"schema_version":99}`,
		`{"unknown":true}`,
		`not json`,
		``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := Parse(raw)
		if err != nil {
			return
		}
		_, _ = d.ParsedScope()
		_, _ = d.EffectiveOvertness()
		_ = d.Validate()
	})
}
