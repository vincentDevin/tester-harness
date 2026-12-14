package osint

import (
	"encoding/json"
	"reflect"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

func TestSweeperModes(t *testing.T) {
	s := NewSweeper(nil, nil, nil, nil, nil, nil, nil)
	if got := s.Modes(); !reflect.DeepEqual(got, []string{ModePassiveOnly, ModePassiveLight}) {
		t.Errorf("Modes = %v", got)
	}
	if len(s.modes[ModePassiveOnly]) == 0 || len(s.modes[ModePassiveLight]) <= len(s.modes[ModePassiveOnly]) {
		t.Errorf("light mode should be a superset of passive-only: %v vs %v", s.modes[ModePassiveLight], s.modes[ModePassiveOnly])
	}
}

func TestSweeperArgsFor(t *testing.T) {
	s := NewSweeper(nil, nil, nil, nil, nil, nil, nil)
	if got := s.argsFor("whois", "example.com"); got["target"] != "example.com" {
		t.Errorf("whois args = %v, want target", got)
	}
	for _, tool := range []string{"subfinder", "crt_sh", "waybackurls", "gau", "dns_lookup"} {
		if got := s.argsFor(tool, "example.com"); got["domain"] != "example.com" {
			t.Errorf("%s args = %v, want domain", tool, got)
		}
	}
}

func TestSweeperDomainsFor(t *testing.T) {
	s := NewSweeper(nil, nil, nil, nil, nil, nil, nil)

	scope, _ := json.Marshal(map[string]any{
		"hostnames": []string{"example.com", "EXAMPLE.com", "sub.example.com"},
		"cidrs":     []string{"10.0.0.0/24"},
	})
	eng := pgdb.Engagement{Target: "api.example.com", Scope: scope}
	got := s.domainsFor(eng)
	want := []string{"example.com", "sub.example.com", "api.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("domainsFor = %v, want %v (deduped, target appended)", got, want)
	}

	// A bare IP target with no scoped hostnames yields no domains.
	ipEng := pgdb.Engagement{Target: "8.8.8.8", Scope: json.RawMessage(`{}`)}
	if got := s.domainsFor(ipEng); len(got) != 0 {
		t.Errorf("domainsFor(ip target) = %v, want empty", got)
	}
}
