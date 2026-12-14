package sandbox

import (
	"strings"
	"testing"
)

func TestWithin(t *testing.T) {
	outer := TargetScope{
		CIDRs:     []string{"10.0.0.0/16", "192.0.2.7"},
		Hostnames: []string{".example.com", "api.partner.test"},
		URLGlobs:  []string{"https://files.partner.test/share/*"},
		Deny:      &Targets{CIDRs: []string{"10.0.9.0/24"}, Hostnames: []string{"admin.example.com", ".prod.example.com"}, URLGlobs: []string{"https://app.example.com/billing/*"}},
	}
	for name, tc := range map[string]struct {
		inner Scope
		want  string // "" = within
	}{
		"subnet of an allowed range":    {Scope{CIDRs: []string{"10.0.1.0/24"}}, ""},
		"bare IP in an allowed range":   {Scope{CIDRs: []string{"10.0.3.4"}}, ""},
		"the exact allowed IP":          {Scope{Hostnames: []string{"192.0.2.7"}}, ""},
		"host under an allowed suffix":  {Scope{Hostnames: []string{"web.example.com:8443"}}, ""},
		"narrower suffix":               {Scope{Hostnames: []string{".app.example.com"}}, ""},
		"exact allowed host":            {Scope{Hostnames: []string{"API.partner.test"}}, ""},
		"glob pinned to a covered host": {Scope{URLGlobs: []string{"https://app.example.com/api/*"}}, ""},
		"glob under an allowed glob":    {Scope{URLGlobs: []string{"https://files.partner.test/share/q1/*.pdf"}}, ""},
		"carve-out carried":             {Scope{CIDRs: []string{"10.0.0.0/16"}, Deny: &Targets{CIDRs: []string{"10.0.8.0/22"}}}, ""},
		"suffix carve-outs carried": {Scope{Hostnames: []string{".example.com"}, Deny: &Targets{
			Hostnames: []string{"admin.example.com", ".prod.example.com"}, URLGlobs: []string{"https://app.example.com/billing/*"}}}, ""},
		"billing carried by a host deny": {Scope{Hostnames: []string{"app.example.com"}, Deny: &Targets{Hostnames: []string{"app.example.com"}}}, ""},
		"bounded hop inside":             {Scope{CIDRs: []string{"10.0.1.0/24"}, BoundedHop: &Targets{CIDRs: []string{"10.0.2.0/24"}}}, ""},

		"empty scope":                    {Scope{}, "names no targets"},
		"wider range":                    {Scope{CIDRs: []string{"10.0.0.0/8"}}, "10.0.0.0/8 is outside"},
		"other range":                    {Scope{CIDRs: []string{"198.51.100.0/24"}}, "outside"},
		"bad CIDR":                       {Scope{CIDRs: []string{"10.0.0.0/33"}}, "invalid CIDR"},
		"apex is not under a suffix":     {Scope{Hostnames: []string{"example.com"}}, "example.com is outside"},
		"wider suffix":                   {Scope{Hostnames: []string{".com"}}, "outside"},
		"suffix vs exact host":           {Scope{Hostnames: []string{".partner.test"}}, "outside"},
		"glob whose host is open":        {Scope{URLGlobs: []string{"https://*.example.com/*"}}, "outside"},
		"glob prefix trap":               {Scope{URLGlobs: []string{"https://app.example.com*"}}, "outside"},
		"glob outside allowed glob":      {Scope{URLGlobs: []string{"https://files.partner.test/private/*"}}, "outside"},
		"denied range not carried":       {Scope{CIDRs: []string{"10.0.0.0/16"}}, "carve-out 10.0.9.0/24"},
		"denied host not carried":        {Scope{Hostnames: []string{".example.com"}}, "carve-out admin.example.com"},
		"denied suffix not carried":      {Scope{Hostnames: []string{"db.prod.example.com"}}, "carve-out .prod.example.com"},
		"denied glob not carried":        {Scope{Hostnames: []string{"app.example.com"}}, "carve-out https://app.example.com/billing/*"},
		"carve-out carried too narrowly": {Scope{CIDRs: []string{"10.0.0.0/16"}, Deny: &Targets{CIDRs: []string{"10.0.9.0/25"}}}, "carve-out"},
		"bounded hop outside":            {Scope{CIDRs: []string{"10.0.1.0/24"}, BoundedHop: &Targets{Hostnames: []string{"jump.other.test"}}}, "jump.other.test is outside"},
	} {
		err := tc.inner.Within(outer)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	if err := (Scope{Hostnames: []string{"x.example.com"}}).Within(TargetScope{CIDRs: []string{"nope"}}); err == nil {
		t.Error("a malformed authorization scope was accepted")
	}
	if err := (Scope{Hostnames: []string{"x.example.com"}}).Within(TargetScope{Hostnames: []string{".example.com"}, Deny: &Targets{CIDRs: []string{"bad"}}}); err == nil {
		t.Error("a malformed authorization deny was accepted")
	}
	if err := (Scope{Hostnames: []string{"x.example.com"}, Deny: &Targets{CIDRs: []string{"bad"}}}).Within(outer); err == nil {
		t.Error("a malformed deny was accepted")
	}
	if err := (Scope{Hostnames: []string{"a.example.com"}}).Within(TargetScope{
		Hostnames: []string{"a.example.com"}, URLGlobs: []string{"https://a.example.com*"},
	}); err == nil || !strings.Contains(err.Error(), "authorization scope") {
		t.Errorf("a misconfigured authorization boundary was accepted: %v", err)
	}
}

func TestValidateDNSPins(t *testing.T) {
	for name, tc := range map[string]struct {
		scope Scope
		want  string
	}{
		"exact host in wildcard scope": {
			scope: Scope{Hostnames: []string{".example.test"}, DNSPins: []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.7"}}}},
		},
		"host outside scope": {
			scope: Scope{Hostnames: []string{".example.test"}, DNSPins: []DNSPin{{Hostname: "api.other.test", IPs: []string{"203.0.113.7"}}}},
			want:  "outside the scope",
		},
		"excluded host": {
			scope: Scope{Hostnames: []string{".example.test"}, Deny: &Targets{Hostnames: []string{"admin.example.test"}},
				DNSPins: []DNSPin{{Hostname: "admin.example.test", IPs: []string{"203.0.113.7"}}}},
			want: "outside the scope or is denied",
		},
		"noncanonical IP": {
			scope: Scope{Hostnames: []string{"api.example.test"}, DNSPins: []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.007"}}}},
			want:  "canonical IPv4",
		},
		"duplicate IP": {
			scope: Scope{Hostnames: []string{"api.example.test"}, DNSPins: []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.7", "203.0.113.7"}}}},
			want:  "duplicate address",
		},
		"explicitly denied IP": {
			scope: Scope{Hostnames: []string{"api.example.test"}, Deny: &Targets{CIDRs: []string{"203.0.113.7/32"}},
				DNSPins: []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.7"}}}},
			want: "explicitly denied",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.scope.ValidateDNSPins()
			if tc.want == "" && err != nil {
				t.Fatalf("ValidateDNSPins = %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("ValidateDNSPins = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWithinChecksDNSPinsAgainstAuthorizationCarveouts(t *testing.T) {
	inner := Scope{Hostnames: []string{".example.test"}, DNSPins: []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.7"}}}}
	if err := inner.Within(TargetScope{Hostnames: []string{".example.test"}, Deny: &Targets{CIDRs: []string{"203.0.113.7/32"}}}); err == nil || !strings.Contains(err.Error(), "explicitly denied") {
		t.Fatalf("pin to an authorization-denied IP = %v", err)
	}
}

func TestParseTargetScope(t *testing.T) {
	good, err := ParseTargetScope([]byte(`{"cidrs":["10.0.0.0/16"],"deny":{"hostnames":["admin.example.com"]}}`))
	if err != nil || len(good.CIDRs) != 1 || good.Deny == nil {
		t.Fatalf("ParseTargetScope = %+v, %v", good, err)
	}
	if !good.Scope().failClosed {
		t.Error("an authorization scope must fail closed")
	}
	for raw, want := range map[string]string{
		`{"cidrs":["10.0.0.0/16"],"windows":[]}`: "unknown field",
		`{}`:                                     "allows nothing",
		`{"cidrs":["10.0.0.0/16"]} {}`:           "trailing",
		`{"cidrs":["nope"]}`:                     "invalid CIDR",
		`{"hostnames":["x"],"deny":{"cidrs":["nope"]}}`: "invalid CIDR",
		`[`: "authorization scope",
	} {
		if _, err := ParseTargetScope([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", raw, err, want)
		}
	}
}

var (
	fuzzCIDRs = []string{"10.0.0.0/16", "10.0.1.0/24", "10.0.0.5", "192.0.2.0/24"}
	fuzzHosts = []string{"a.example.com", ".example.com", ".a.example.com", "example.com", "10.0.0.5", "b.example.com"}
	fuzzGlobs = []string{"https://a.example.com/*", "https://a.example.com/admin/*", "https://*.example.com/*", "https://a.example.com*"}
	fuzzToks  = []string{"a.example.com", "x.a.example.com", "b.example.com", "example.com", "10.0.0.5", "10.0.1.9",
		"10.0.2.9", "192.0.2.1", "https://a.example.com/x", "https://a.example.com/admin/y", "https://b.example.com/",
		"http://10.0.0.5/z", "https://a.example.com.evil.test/", "https://c.example.com/q"}
)

func pick(bits byte, from []string) []string {
	var out []string
	for i, v := range from {
		if bits&(1<<i) != 0 {
			out = append(out, v)
		}
	}
	return out
}

// FuzzWithin checks Within is sound: when it says inner is within outer,
// every target inner allows is allowed by outer.
func FuzzWithin(f *testing.F) {
	f.Add([]byte{1, 2, 1, 0, 0, 0, 1, 2, 1, 0, 0, 0})
	f.Add([]byte{3, 7, 15, 2, 4, 0, 1, 2, 1, 1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 12 {
			return
		}
		deny := func(c, h, g byte) *Targets {
			d := &Targets{CIDRs: pick(c, fuzzCIDRs), Hostnames: pick(h, fuzzHosts), URLGlobs: pick(g, fuzzGlobs)}
			if d.IsEmpty() {
				return nil
			}
			return d
		}
		inner := Scope{CIDRs: pick(b[0], fuzzCIDRs), Hostnames: pick(b[1], fuzzHosts), URLGlobs: pick(b[2], fuzzGlobs), Deny: deny(b[3], b[4], b[5])}
		outer := TargetScope{CIDRs: pick(b[6], fuzzCIDRs), Hostnames: pick(b[7], fuzzHosts), URLGlobs: pick(b[8], fuzzGlobs), Deny: deny(b[9], b[10], b[11])}
		if inner.Within(outer) != nil {
			return
		}
		o := outer.Scope()
		for _, tok := range fuzzToks {
			req := Request{Argv: []string{tok}}
			if inner.evaluateSelf(req).Allowed && !o.evaluateSelf(req).Allowed {
				t.Fatalf("Within passed but %q is allowed by inner %+v and refused by outer %+v", tok, inner, outer)
			}
		}
	})
}
