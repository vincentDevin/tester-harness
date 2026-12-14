package osint

import (
	"context"
	"errors"
	"os"
	"strings"
)

const ProviderShodan = "shodan"

var ErrNoKey = errors.New("osint: no API key configured")

type Secrets struct{}

func NewSecrets() *Secrets { return &Secrets{} }

func (s *Secrets) ShodanKey(_ context.Context) (string, error) {
	if k := strings.TrimSpace(os.Getenv("SHODAN_API_KEY")); k != "" {
		return k, nil
	}
	return "", ErrNoKey
}
