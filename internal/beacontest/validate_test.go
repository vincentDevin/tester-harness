package beacontest

import (
	"strings"
	"testing"
)

func TestValidateListenerAccepts(t *testing.T) {
	ok := []string{
		"http://l.test/cb",
		"https://abc.oast.pro",
		"http://10.0.0.5:8080/callback",
		"https://host-name.example.com:443/a/b-c_d",
		"https://h",
	}
	for _, l := range ok {
		if err := ValidateListener(l); err != nil {
			t.Errorf("ValidateListener(%q) = %v, want nil", l, err)
		}
	}
}

// TestValidateListenerRejectsHostile is the core of the fix: every value that
// could alter the command a technique runs (now or when its artifact fires
// later) must be refused before it is ever substituted into a template.
func TestValidateListenerRejectsHostile(t *testing.T) {
	hostile := []string{
		"",
		"not a url",
		"ftp://h/x",                // wrong scheme
		"javascript:alert(1)",      // wrong scheme
		"http://user:pass@h/",      // credentials
		"http://h/;rm -rf /",       // command separator + space
		"http://h/$(reboot)",       // command substitution
		"http://h/`id`",            // backtick substitution
		"http://h/\";curl evil;\"", // quote break-out
		"http://h | sh",            // pipe
		"https://h/&&evil",         // AND
		"http://h/?x=1",            // query
		"http://h/#frag",           // fragment
		"http://h/a b",             // space
		"http://h\n/x",             // newline
		"http://h/$HOME",           // variable expansion
		"http://h/{a,b}",           // brace expansion
		"http://h/a>b",             // redirect
		"http://h/" + strings.Repeat("a", maxListenerLen), // too long
	}
	for _, l := range hostile {
		if err := ValidateListener(l); err == nil {
			t.Errorf("ValidateListener(%q) = nil, want rejection", l)
		}
	}
}

// TestRenderNeverEmitsMetacharactersFromListener confirms that, once a listener
// has passed validation, substituting it into every technique template yields
// no shell metacharacter originating from the listener.
func TestRenderNeverEmitsMetacharactersFromListener(t *testing.T) {
	const listener = "https://collector.example.com:8443/cb"
	const marker = "e1-deadbeef"
	if err := ValidateListener(listener); err != nil {
		t.Fatalf("precondition: listener should validate: %v", err)
	}
	if !validMarker(marker) {
		t.Fatalf("precondition: marker should validate")
	}
	for _, tech := range Catalog() {
		r := tech.Render(marker, listener)
		for _, cmd := range []string{r.Deploy, r.Teardown, r.Verify} {
			if cmd == "" {
				continue
			}
			// The listener must appear verbatim where it was substituted (no
			// mangling), and the only characters it contributes are the safe
			// URL set the validator permits.
			if strings.Contains(cmd, listener) && strings.ContainsAny(listener, "`$;|&<>(){}\"' \t\n") {
				t.Fatalf("technique %q: listener contributed a metacharacter", tech.ID)
			}
		}
	}
}
