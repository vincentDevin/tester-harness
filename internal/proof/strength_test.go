package proof

import "testing"

func TestKindStrength(t *testing.T) {
	tests := []struct {
		kind Kind
		want Strength
	}{
		{KindNone, StrengthNone},
		{KindSessionOpened, StrengthStrong},
		{KindOutputMatches, StrengthStrong},
		{KindOutputContains, StrengthModerate},
		{Kind("bogus"), StrengthNone},
	}
	for _, tt := range tests {
		if got := tt.kind.Strength(); got != tt.want {
			t.Errorf("Kind(%q).Strength() = %q, want %q", tt.kind, got, tt.want)
		}
	}
}

func TestStrengthLabel(t *testing.T) {
	tests := []struct {
		s    Strength
		want string
	}{
		{StrengthNone, "no proof"},
		{StrengthModerate, "moderate"},
		{StrengthStrong, "strong"},
		{Strength("bogus"), "no proof"},
	}
	for _, tt := range tests {
		if got := tt.s.Label(); got != tt.want {
			t.Errorf("Strength(%q).Label() = %q, want %q", tt.s, got, tt.want)
		}
	}
}
