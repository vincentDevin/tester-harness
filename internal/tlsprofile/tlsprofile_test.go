package tlsprofile

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestTLSProfiles(t *testing.T) {
	names := Names()
	if len(names) != 3 {
		t.Fatalf("TLS profiles = %v", names)
	}
	seen := map[string]bool{}
	for _, name := range names {
		p, ok := For(name)
		if !ok || p.MinVersion == 0 || len(p.CipherSuites) == 0 || len(p.Curves) == 0 {
			t.Fatalf("profile %q = %+v, %v", name, p, ok)
		}
		key := strings.Join([]string{p.Name, string(rune(p.CipherSuites[0])), string(rune(p.Curves[0]))}, "|")
		if seen[key] {
			t.Errorf("profiles not distinct: %s", key)
		}
		seen[key] = true
		cfg := &tls.Config{}
		if !Apply(cfg, name) || cfg.MinVersion != p.MinVersion || cfg.CipherSuites[0] != p.CipherSuites[0] || cfg.CurvePreferences[0] != p.Curves[0] {
			t.Errorf("Apply(%q) = %+v", name, cfg)
		}
		cfg.CipherSuites[0] = 0
		again, _ := For(name)
		if again.CipherSuites[0] == 0 {
			t.Error("profile table shares its slice with callers")
		}
	}
	if _, ok := For("unknown"); ok {
		t.Error("unknown TLS profile accepted")
	}
	if _, ok := For(" "); ok {
		t.Error("blank TLS profile accepted")
	}
	if Apply(nil, "tls-a") || Apply(&tls.Config{}, "unknown") {
		t.Error("nil config or unknown profile applied")
	}
	t.Setenv(EnvName, "tls-b")
	if cfg := (&tls.Config{}); !ApplyEnv(cfg) || cfg.CipherSuites[0] == 0 {
		t.Error("ApplyEnv did not apply")
	}
	t.Setenv(EnvName, "unknown")
	if ApplyEnv(&tls.Config{}) {
		t.Error("unknown env profile applied")
	}
	t.Setenv(EnvName, "")
	if ApplyEnv(&tls.Config{}) {
		t.Error("empty env profile applied")
	}
}
