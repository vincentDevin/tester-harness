package sigma

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(fullRule))
	f.Add([]byte("detection:\n  sel: {A: b}\n  condition: sel\n"))
	f.Add([]byte("detection:\n  a: {X: 1}\n  b: {Y: 2}\n  condition: 1 of them\n"))
	f.Add([]byte("not yaml at all"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		// Whatever parses must classify and tag without panicking.
		_ = Supported(r)
		_ = ParseTags(r.Tags)
	})
}

func FuzzParseCondition(f *testing.F) {
	for _, s := range []string{"a and b", "1 of them", "(a or b) and not c", "all of sel*", ""} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		// Must not panic or recurse without bound; errors are fine.
		_, _ = parseCondition(s)
	})
}

func FuzzMatch(f *testing.F) {
	f.Add([]byte(fullRule), "CommandLine", "powershell -enc x")
	f.Add([]byte("detection:\n  sel: {A: b}\n  condition: sel\n"), "A", "b")
	f.Fuzz(func(t *testing.T, data []byte, field, value string) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		cr, err := Compile(r)
		if err != nil {
			return
		}
		ev := Event{Fields: map[string]string{field: value}}
		_, _ = cr.Match(ev)
		ev.LogSource = r.LogSource
		_, _ = cr.Match(ev)
	})
}
