package sandbox

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateTenants(t *testing.T) {
	if err := ValidateTenants([]string{"acme", "acme.prod-1", "org_2"}); err != nil {
		t.Errorf("valid tenants: %v", err)
	}
	var tooMany []string
	for i := 0; i < maxTenants+1; i++ {
		tooMany = append(tooMany, fmt.Sprintf("t%d", i))
	}
	for name, in := range map[string][]string{
		"too many":  tooMany,
		"uppercase": {"Acme"},
		"space":     {" acme"},
		"slash":     {"acme/prod"},
		"empty":     {""},
		"duplicate": {"acme", "acme"},
		"leader":    {"-acme"},
	} {
		if err := ValidateTenants(in); err == nil {
			t.Errorf("%s: accepted %v", name, in)
		}
	}
}

func TestTargetScopeTenantSelector(t *testing.T) {
	raw := []byte(`{"hostnames":["api.example.com"],"tenants":["acme","beta"]}`)
	ts, err := ParseTargetScope(raw)
	if err != nil || len(ts.Tenants) != 2 || ts.Tenants[0] != "acme" || len(ts.Scope().Tenants) != 2 {
		t.Fatalf("ParseTargetScope = %+v, %v", ts, err)
	}
	if _, err := ParseTargetScope([]byte(`{"hostnames":["api.example.com"],"tenants":["Bad Tenant"]}`)); err == nil {
		t.Error("invalid tenant was accepted")
	}
	if _, err := ParseTargetScope([]byte(`{"hostnames":["api.example.com"],"tenant":["acme"]}`)); err == nil {
		t.Error("unknown field was accepted")
	}
	outer := ts
	base := []string{"api.example.com"}
	for name, tc := range map[string]struct {
		tenants []string
		wantErr string
	}{
		"subset":           {[]string{"acme"}, ""},
		"same":             {[]string{"acme", "beta"}, ""},
		"missing selector": {nil, "names no tenants"},
		"outside":          {[]string{"gamma"}, "outside the authorization's tenants"},
		"mixed outside":    {[]string{"acme", "gamma"}, "outside the authorization's tenants"},
	} {
		got := Scope{Hostnames: base, Tenants: tc.tenants}
		err := got.Within(outer)
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: error = %v, want %q", name, err, tc.wantErr)
		}
	}
	// An authorization with no tenant selector places no tenant restriction.
	if err := (Scope{Hostnames: base, Tenants: []string{"anything"}}).Within(TargetScope{Hostnames: base}); err != nil {
		t.Errorf("no outer tenants: %v", err)
	}
	// Invalid inner/outer selectors are rejected before subset checks.
	if err := (Scope{Hostnames: base, Tenants: []string{"Bad"}}).Within(outer); err == nil {
		t.Error("invalid inner tenant accepted")
	}
	if err := (Scope{Hostnames: base, Tenants: []string{"acme"}}).Within(TargetScope{Hostnames: base, Tenants: []string{"Bad"}}); err == nil {
		t.Error("invalid outer tenant accepted")
	}
}

func TestVantageForConfigAndContext(t *testing.T) {
	cases := []struct {
		cfg  Config
		want string
	}{
		{Config{Zone: "kl"}, "kl"},
		{Config{ContainerName: "box-1"}, "sandbox:box-1"},
		{Config{SSHHost: "jump.example.com"}, "ssh:jump.example.com"},
		{Config{Zone: " la ", ContainerName: "box"}, "la"},
		{Config{}, "default"},
	}
	for _, tc := range cases {
		if got := VantageForConfig(tc.cfg); got != tc.want {
			t.Errorf("VantageForConfig(%+v) = %q, want %q", tc.cfg, got, tc.want)
		}
	}
	if got := VantageFromContext(t.Context()); got != "default" {
		t.Errorf("bare context vantage = %q, want default", got)
	}
	if got := VantageFromContext(WithConfig(t.Context(), Config{ContainerName: "box"})); got != "sandbox:box" {
		t.Errorf("bound context vantage = %q", got)
	}
}
