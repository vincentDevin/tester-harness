package osint

import (
	"context"
	"errors"
	"testing"
)

func TestSecretsShodanKey(t *testing.T) {
	s := NewSecrets()
	t.Setenv("SHODAN_API_KEY", "")
	if _, err := s.ShodanKey(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("unset key err = %v, want ErrNoKey", err)
	}
	t.Setenv("SHODAN_API_KEY", "   ")
	if _, err := s.ShodanKey(context.Background()); !errors.Is(err, ErrNoKey) {
		t.Errorf("blank key err = %v, want ErrNoKey", err)
	}
	t.Setenv("SHODAN_API_KEY", "  test-key \n")
	if k, err := s.ShodanKey(context.Background()); err != nil || k != "test-key" {
		t.Errorf("key = %q err %v", k, err)
	}
}
