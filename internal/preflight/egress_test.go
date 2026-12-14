package preflight

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func TestCheckEgress(t *testing.T) {
	t.Parallel()
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	var cfg config.Config
	cfg.Knowledge.Enabled = true
	checks := checkEgress(&cfg, env(map[string]string{
		"HARNESS_EGRESS_FEED_HOSTS": "cve.example.org, ",
		"WAZUH_MANAGER_URL":         "https://user:pw@siem.example.com:55000/x",
		"HTTPS_PROXY":               "http://proxy.example.com:3128",
		"WAZUH_TLS_INSECURE":        "true",
	}))
	if len(checks) != 3 || checks[0].Status != StatusOK || checks[1].Name != "egress-proxy" || checks[2].Name != "siem-tls" {
		t.Fatalf("checks = %+v", checks)
	}
	d := checks[0].Detail
	for _, want := range []string{"api.shodan.io", "cve.example.org", "embeddings https://api.openai.com", "siem https://siem.example.com:55000", "alert targets"} {
		if !strings.Contains(d, want) {
			t.Errorf("detail %q is missing %q", d, want)
		}
	}
	if strings.Contains(d, "pw") || strings.Contains(d, "/x") {
		t.Errorf("an endpoint's credentials or path leaked: %q", d)
	}

	cfg.Knowledge.Embedding.BaseURL = "::bad"
	quiet := checkEgress(&cfg, env(nil))
	if len(quiet) != 1 || !strings.Contains(quiet[0].Detail, "(unparseable URL)") {
		t.Errorf("quiet checks = %+v", quiet)
	}
}
