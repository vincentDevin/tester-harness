package canonjson

import "testing"

func TestCanonicalSortsKeysAndKeepsNumbers(t *testing.T) {
	t.Parallel()
	got, err := Canonical([]byte(` {"b":[1,2.50,{"z":true,"a":null}],"a":"<x> & é"} `))
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	// Keys sorted at every level, numbers kept as written (2.50 not 2.5), no
	// HTML escaping, no insignificant whitespace.
	want := `{"a":"<x> & é","b":[1,2.50,{"a":null,"z":true}]}`
	if string(got) != want {
		t.Errorf("Canonical = %s, want %s", got, want)
	}
}

func TestCanonicalRejectsBadJSON(t *testing.T) {
	t.Parallel()
	if _, err := Canonical([]byte("{")); err == nil {
		t.Error("Canonical of malformed JSON = nil error, want an error")
	}
}

func TestMarshalRejectsWhatJSONCannotHold(t *testing.T) {
	t.Parallel()
	if got, err := Marshal(map[string]any{"f": func() {}}); err == nil {
		t.Errorf("Marshal of a func = %q, want an error", got)
	}
}

func TestMarshalIsCanonicalAndUnterminated(t *testing.T) {
	t.Parallel()
	got, err := Marshal(map[string]any{"b": 1, "a": 2})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(got) != `{"a":2,"b":1}` {
		t.Errorf("Marshal = %q, want sorted keys and no trailing newline", got)
	}
}
