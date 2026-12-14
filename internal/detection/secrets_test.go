package detection

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func setWazuhEnv(t *testing.T) {
	t.Helper()
	t.Setenv("WAZUH_MANAGER_URL", " https://manager.example.com:55000 ")
	t.Setenv("WAZUH_MANAGER_USER", " api-user ")
	t.Setenv("WAZUH_MANAGER_PASSWORD", "manager-pass")
	t.Setenv("WAZUH_INDEXER_URL", "https://indexer.example.com:9200")
	t.Setenv("WAZUH_INDEXER_USER", "idx-user")
	t.Setenv("WAZUH_INDEXER_PASSWORD", "indexer-pass")
	t.Setenv("WAZUH_CA_CERT", "")
	t.Setenv("WAZUH_TLS_INSECURE", "")
}

func TestSecretsResolveFromEnv(t *testing.T) {
	setWazuhEnv(t)
	t.Setenv("WAZUH_CA_CERT", "pem-data")
	t.Setenv("WAZUH_TLS_INSECURE", " TRUE ")

	got, err := NewSecrets().Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	want := WazuhCreds{
		ManagerURL: "https://manager.example.com:55000", ManagerUser: "api-user", ManagerPassword: "manager-pass",
		IndexerURL: "https://indexer.example.com:9200", IndexerUser: "idx-user", IndexerPassword: "indexer-pass",
		CACert: "pem-data", TLSInsecure: true,
	}
	if got != want {
		t.Errorf("creds = %+v, want %+v", got, want)
	}
}

func TestSecretsResolveInsecureOnlyOnExactTrue(t *testing.T) {
	setWazuhEnv(t)
	t.Setenv("WAZUH_TLS_INSECURE", "yes")
	got, err := NewSecrets().Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got.TLSInsecure {
		t.Error("TLSInsecure must only be enabled by the value true")
	}
}

func TestSecretsResolveMissingField(t *testing.T) {
	for _, name := range []string{
		"WAZUH_MANAGER_URL", "WAZUH_MANAGER_USER", "WAZUH_MANAGER_PASSWORD",
		"WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD",
	} {
		for _, val := range []string{"", "   "} {
			setWazuhEnv(t)
			t.Setenv(name, val)
			_, err := NewSecrets().Resolve(context.Background())
			if !errors.Is(err, ErrNoWazuhCredential) {
				t.Fatalf("%s=%q: err = %v, want ErrNoWazuhCredential", name, val, err)
			}
			if got := err.Error(); !strings.Contains(got, name+" unset") {
				t.Errorf("%s=%q: error %q does not name the missing field", name, val, got)
			}
		}
	}
}
