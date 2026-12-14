package detection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoWazuhCredential reports a missing Wazuh environment variable.
var ErrNoWazuhCredential = errors.New("detection: no wazuh credential configured")

// WazuhCreds is the resolved Wazuh manager and indexer configuration.
type WazuhCreds struct {
	ManagerURL      string
	ManagerUser     string
	ManagerPassword string

	IndexerURL      string
	IndexerUser     string
	IndexerPassword string

	CACert      string
	TLSInsecure bool
}

// Secrets resolves Wazuh credentials from the environment.
type Secrets struct{}

// NewSecrets returns the environment-backed secret resolver.
func NewSecrets() *Secrets { return &Secrets{} }

// Resolve reads and validates the Wazuh environment settings.
func (s *Secrets) Resolve(_ context.Context) (WazuhCreds, error) {
	creds := WazuhCreds{
		ManagerURL:      strings.TrimSpace(os.Getenv("WAZUH_MANAGER_URL")),
		ManagerUser:     strings.TrimSpace(os.Getenv("WAZUH_MANAGER_USER")),
		ManagerPassword: os.Getenv("WAZUH_MANAGER_PASSWORD"),
		IndexerURL:      strings.TrimSpace(os.Getenv("WAZUH_INDEXER_URL")),
		IndexerUser:     strings.TrimSpace(os.Getenv("WAZUH_INDEXER_USER")),
		IndexerPassword: os.Getenv("WAZUH_INDEXER_PASSWORD"),
		CACert:          os.Getenv("WAZUH_CA_CERT"),
		TLSInsecure:     strings.EqualFold(strings.TrimSpace(os.Getenv("WAZUH_TLS_INSECURE")), "true"),
	}

	for field, val := range map[string]string{
		"WAZUH_MANAGER_URL":      creds.ManagerURL,
		"WAZUH_MANAGER_USER":     creds.ManagerUser,
		"WAZUH_MANAGER_PASSWORD": strings.TrimSpace(creds.ManagerPassword),
		"WAZUH_INDEXER_URL":      creds.IndexerURL,
		"WAZUH_INDEXER_USER":     creds.IndexerUser,
		"WAZUH_INDEXER_PASSWORD": strings.TrimSpace(creds.IndexerPassword),
	} {
		if val == "" {
			return WazuhCreds{}, fmt.Errorf("%w: %s unset", ErrNoWazuhCredential, field)
		}
	}
	return creds, nil
}
