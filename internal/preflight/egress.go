package preflight

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"tester-harness/internal/config"
	"tester-harness/internal/egress"
)

// checkEgress reports what the harness process reaches on its own, all of it
// through the egress governor: the public services on the feed allow-list
// and the configured endpoints. Proxy variables it ignores, and a SIEM whose
// certificate is not verified, are warnings.
func checkEgress(cfg *config.Config, getenv func(string) string) []Check {
	var feedExtra []string
	for h := range strings.SplitSeq(getenv("HARNESS_EGRESS_FEED_HOSTS"), ",") {
		feedExtra = append(feedExtra, h)
	}
	feed := egress.New(egress.Config{FeedHosts: feedExtra}).FeedHosts()
	slices.Sort(feed)

	var endpoints []string
	if cfg.Knowledge.Enabled {
		base := strings.TrimSpace(cfg.Knowledge.Embedding.BaseURL)
		if base == "" {
			base = "https://api.openai.com/v1"
		}
		endpoints = append(endpoints, "embeddings "+endpointHost(base))
	}
	for _, k := range []string{"WAZUH_MANAGER_URL", "WAZUH_INDEXER_URL"} {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			endpoints = append(endpoints, "siem "+endpointHost(v))
		}
	}
	endpoints = append(endpoints, "alert targets", "trigger URLs")
	checks := []Check{{
		Name:   "egress",
		Status: StatusOK,
		Detail: fmt.Sprintf("feed: %s; infra: %s", strings.Join(feed, ", "), strings.Join(endpoints, ", ")),
	}}

	var proxies []string
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if getenv(k) != "" {
			proxies = append(proxies, k)
		}
	}
	if len(proxies) > 0 {
		checks = append(checks, Check{
			Name:   "egress-proxy",
			Status: StatusWarn,
			Detail: strings.Join(proxies, ", ") + " set, but the harness's own outbound connections ignore proxy variables",
			Remedy: "let the infra endpoints and feed hosts through directly; sandboxed tools leave through the egress gateway",
		})
	}
	if envTrue(getenv("WAZUH_TLS_INSECURE")) {
		checks = append(checks, Check{
			Name:   "siem-tls",
			Status: StatusWarn,
			Detail: "WAZUH_TLS_INSECURE=true: the SIEM's certificate is not verified",
			Remedy: "set WAZUH_CA_CERT to the manager's CA and unset WAZUH_TLS_INSECURE",
		})
	}
	return checks
}

// endpointHost shows an endpoint as scheme and host only, never its path or
// credentials.
func endpointHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable URL)"
	}
	return u.Scheme + "://" + u.Host
}
