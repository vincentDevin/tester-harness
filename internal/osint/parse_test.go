package osint

import (
	"reflect"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"  Sub.Example.COM ": "sub.example.com",
		"*.example.com":      "example.com",
		"example.com.":       "example.com",
		"8.8.8.8":            "", // bare IP is not a subdomain
		"not a host":         "",
		"localhost":          "", // no TLD
		"a.b.co":             "a.b.co",
		"":                   "",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithinDomain(t *testing.T) {
	yes := [][2]string{{"example.com", "example.com"}, {"a.example.com", "example.com"}, {"a.b.example.com", "example.com"}}
	no := [][2]string{{"notexample.com", "example.com"}, {"example.com.evil.com", "example.com"}, {"example.org", "example.com"}}
	for _, c := range yes {
		if !withinDomain(c[0], c[1]) {
			t.Errorf("withinDomain(%q,%q) = false, want true", c[0], c[1])
		}
	}
	for _, c := range no {
		if withinDomain(c[0], c[1]) {
			t.Errorf("withinDomain(%q,%q) = true, want false", c[0], c[1])
		}
	}
}

func TestParseSubdomainLines(t *testing.T) {
	raw := "www.example.com\nAPI.example.com\nwww.example.com\n\n  mail.example.com  \n8.8.8.8\ngarbage line\n"
	got := parseSubdomainLines(raw)
	want := []string{"www.example.com", "api.example.com", "mail.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseSubdomainLines = %v, want %v", got, want)
	}
}

func TestParseCrtShSubdomains_JSON(t *testing.T) {
	raw := `{"status":"success","domain":"example.com","unique_subdomains":2,"subdomains":["www.example.com","*.example.com","api.example.com","www.example.com"]}`
	got := parseCrtShSubdomains(raw)
	want := []string{"www.example.com", "example.com", "api.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseCrtShSubdomains(JSON) = %v, want %v", got, want)
	}
}

func TestParseCrtShSubdomains_ErrorStatusFallsBack(t *testing.T) {
	// An error-status body should fall back to scraping, not return the bogus
	// list; here the only hostname-shaped token is the one we can scrape.
	raw := `{"status":"error","message":"upstream 502 while fetching lab.example.com"}`
	got := parseCrtShSubdomains(raw)
	want := []string{"lab.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseCrtShSubdomains(error) = %v, want %v", got, want)
	}
}

func TestParseURLLines(t *testing.T) {
	raw := "https://example.com/a\nhttp://example.com/b\nhttps://example.com/a\nftp://example.com/c\n# comment\nexample.com/d\n"
	got := parseURLLines(raw)
	want := []string{"https://example.com/a", "http://example.com/b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseURLLines = %v, want %v", got, want)
	}
}

func TestHostFromURL(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com/path?x=1":  "www.example.com",
		"http://user:pw@example.com:8080/x": "example.com",
		"https://EXAMPLE.com":               "example.com",
		"not-a-url":                         "",
		"":                                  "",
	}
	for in, want := range cases {
		if got := hostFromURL(in); got != want {
			t.Errorf("hostFromURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDigAnswers(t *testing.T) {
	raw := "example.com.\t\t300\tIN\tA\t93.184.216.34\n" +
		"example.com.\t\t300\tIN\tAAAA\t2606:2800:220:1:248:1893:25c8:1946\n" +
		"www.example.com.\t300\tIN\tCNAME\texample.com.\n" +
		"; a comment line\n"
	recs := parseDigAnswers(raw)
	if len(recs) != 3 {
		t.Fatalf("parseDigAnswers got %d records, want 3: %+v", len(recs), recs)
	}
	if recs[0].Name != "example.com" || recs[0].Type != "A" || recs[0].Value != "93.184.216.34" {
		t.Errorf("record[0] = %+v", recs[0])
	}
	ips := resolvedIPs(recs)
	want := []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	if !reflect.DeepEqual(ips, want) {
		t.Errorf("resolvedIPs = %v, want %v", ips, want)
	}
}

func TestParseWhois(t *testing.T) {
	raw := `Domain Name: EXAMPLE.COM
Registrar: RESERVED-Internet Assigned Numbers Authority
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2026-08-13T04:00:00Z
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
`
	got := parseWhois(raw)
	if got.Registrar != "RESERVED-Internet Assigned Numbers Authority" {
		t.Errorf("registrar = %q", got.Registrar)
	}
	if got.Created != "1995-08-14T04:00:00Z" {
		t.Errorf("created = %q", got.Created)
	}
	if got.Expires != "2026-08-13T04:00:00Z" {
		t.Errorf("expires = %q", got.Expires)
	}
	want := []string{"a.iana-servers.net", "b.iana-servers.net"}
	if !reflect.DeepEqual(got.NameServers, want) {
		t.Errorf("nameservers = %v, want %v", got.NameServers, want)
	}
}
