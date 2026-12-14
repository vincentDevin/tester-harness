package capture

import "testing"

func TestScopeAllowsWhatTheGatewayAllows(t *testing.T) {
	t.Parallel()
	s, err := ParseScope(" 192.0.2.0/24, 198.51.100.7/32 ,", "Example.COM., ,test.example")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"192.0.2.9":          true,
		"::ffff:192.0.2.9":   true,
		"198.51.100.7":       true,
		"198.51.100.8":       false,
		"203.0.113.1":        false,
		"2001:db8::1":        false,
		"example.com":        true,
		"WWW.example.com.":   true,
		"a.b.test.example":   true,
		"badexample.com":     false,
		"example.com.evil":   false,
		"test.example.other": false,
	} {
		if got := s.Allows(host); got != want {
			t.Errorf("Allows(%q) = %v, want %v", host, got, want)
		}
	}
	if (Scope{}).Allows("example.com") {
		t.Error("an empty scope allowed a name")
	}
}

func TestParseScopeRefusesWhatIsNotIPv4(t *testing.T) {
	t.Parallel()
	for _, cidrs := range []string{"192.0.2.0", "2001:db8::/32", "not-a-network"} {
		if _, err := ParseScope(cidrs, ""); err == nil {
			t.Errorf("ParseScope(%q) took it", cidrs)
		}
	}
	if s, err := ParseScope("192.0.2.77/24", ""); err != nil || s.Nets[0].String() != "192.0.2.0/24" {
		t.Errorf("a network is kept masked: %v, %v", s.Nets, err)
	}
}
