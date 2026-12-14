package roe

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/intercept"
)

const validDoc = `{"schema_version":1,"scope":{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]},
	"tools":[{"match_type":"argv","pattern":"[\"sqlmap\"]","action":"allow","reason":"in the signed plan"}],"opsec":"stealth"}`

func TestParse(t *testing.T) {
	d, err := Parse([]byte(validDoc))
	if err != nil {
		t.Fatalf("Parse(valid) = %v", err)
	}
	if d.SchemaVersion != 1 || len(d.Tools) != 1 || d.Opsec != "stealth" {
		t.Errorf("parsed = %+v", d)
	}
	for _, empty := range []string{"", "  "} {
		if d, err := Parse([]byte(empty)); err != nil || d.SchemaVersion != SchemaVersion {
			t.Errorf("Parse(%q) = %+v, %v; want an empty current-schema document", empty, d, err)
		}
	}
	if d, err := Parse([]byte(`{"scope":null}`)); err != nil || d.SchemaVersion != SchemaVersion {
		t.Errorf("a missing schema_version defaults to the current one: %+v, %v", d, err)
	}

	bad := map[string]string{
		"unknown field":         `{"scopes":{}}`,
		"unknown scope field":   `{"scope":{"cidr":["198.51.100.0/24"]}}`,
		"scope not an object":   `{"scope":"everything"}`,
		"future schema":         `{"schema_version":4}`,
		"trailing data":         `{} {}`,
		"not JSON":              `{`,
		"invalid tool pattern":  `{"tools":[{"match_type":"argv","pattern":"[\"sqlmap\",\"--os-shell\"]","action":"allow"}]}`,
		"invalid tool action":   `{"tools":[{"match_type":"tool","pattern":"nmap","action":"block"}]}`,
		"unknown tool field":    `{"tools":[{"match_type":"tool","pattern":"nmap","action":"deny","priority":1}]}`,
		"unknown opsec posture": `{"opsec":"invisible"}`,
		"too large":             `{"narrative":"` + strings.Repeat("x", maxDocument) + `"}`,
		"DNS pin outside scope": `{"scope":{"hostnames":["app.example.com"],"dns_pins":[{"hostname":"else.example.com","ips":["203.0.113.7"]}]}}`,
		"invalid DNS pin IP":    `{"scope":{"hostnames":["app.example.com"],"dns_pins":[{"hostname":"app.example.com","ips":["2001:db8::1"]}]}}`,
		"invalid tenant":        `{"scope":{"hostnames":["api.example.com"],"tenants":["Bad Tenant"]}}`,
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse = %v, want ErrInvalid", name, err)
		}
	}
	if d, err := Parse([]byte(`{"scope":{"hostnames":[".example.com"],"dns_pins":[{"hostname":"api.example.com","ips":["203.0.113.7"]}]}}`)); err != nil {
		t.Fatalf("Parse(valid DNS pin) = %v", err)
	} else if scope, err := d.ParsedScope(); err != nil || len(scope.DNSPins) != 1 {
		t.Fatalf("ParsedScope(valid DNS pin) = %+v, %v", scope, err)
	}
	if d, err := Parse([]byte(`{"scope":{"hostnames":["api.example.com"],"tenants":["acme"]}}`)); err != nil {
		t.Fatalf("Parse(valid tenant) = %v", err)
	} else if scope, err := d.ParsedScope(); err != nil || len(scope.Tenants) != 1 || scope.Tenants[0] != "acme" {
		t.Fatalf("ParsedScope(valid tenant) = %+v, %v", scope, err)
	}

	many := Document{SchemaVersion: 1}
	for range maxTools + 1 {
		many.Tools = append(many.Tools, ToolRule{MatchType: intercept.MatchTool, Pattern: "nmap", Action: intercept.Allow})
	}
	if err := many.Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many tool rules: %v", err)
	}
}

func TestReadyToSign(t *testing.T) {
	d, _ := Parse([]byte(validDoc))
	if err := d.ReadyToSign(); err != nil {
		t.Errorf("ReadyToSign(valid) = %v", err)
	}
	for _, raw := range []string{`{}`, `{"scope":{}}`, `{"scope":{"rate_limits":{"per_minute":10}}}`} {
		d, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse(%s) = %v", raw, err)
		}
		if err := d.ReadyToSign(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "names no targets") {
			t.Errorf("ReadyToSign(%s) = %v, want a refusal naming the missing targets", raw, err)
		}
	}
}

func TestRules(t *testing.T) {
	d, _ := Parse([]byte(validDoc))
	d.Tools = append(d.Tools, ToolRule{MatchType: intercept.MatchRegex, Pattern: strings.Repeat("a", 300), Action: intercept.Deny})
	rules := d.Rules(7, 42, 3)
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	r := rules[0]
	if r.Priority != RulePriority || !r.Enabled || r.EngagementID == nil || *r.EngagementID != 7 ||
		r.CreatedBy != "roe:42" || r.Action != intercept.Allow || r.Reason != "in the signed plan" ||
		r.Name != `RoE v3 rule 1: allow ["sqlmap"]` {
		t.Errorf("rule = %+v", r)
	}
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			t.Errorf("installed rule %q is invalid: %v", r.Name, err)
		}
	}
	if *rules[0].EngagementID != 7 || rules[0].EngagementID == rules[1].EngagementID {
		t.Error("rules must not share an engagement id pointer")
	}
}

func TestCanonical(t *testing.T) {
	got, err := Canonical([]byte(" {\"b\": [1, 2.50, {\"z\":true,\"a\":null}], \"a\": \"<x> & é\"} "))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":"<x> & é","b":[1,2.50,{"a":null,"z":true}]}`; string(got) != want {
		t.Errorf("Canonical = %s, want %s", got, want)
	}
	if _, err := Canonical([]byte(`{`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("Canonical(bad) = %v, want ErrInvalid", err)
	}
}

// TestContentHashIsReproducible pins the hash to a vector computed outside Go:
//
//	python3 -c 'import json,hashlib; d=json.loads(DOC); print(hashlib.sha256(json.dumps(
//	  {"document":d,"engagement_id":7,"narrative":NARRATIVE,"version":2},
//	  sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest())'
func TestContentHashIsReproducible(t *testing.T) {
	const doc = `{"tools":[{"pattern":"[\"nmap\"]","match_type":"argv","action":"allow"}],"schema_version":1,"scope":{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]},"opsec":"quiet"}`
	const narrative = "Test <only> & verify — é"
	got, err := ContentHash(7, 2, []byte(doc), narrative)
	if err != nil {
		t.Fatal(err)
	}
	if want := "74dc3042d69684680927a6abe1a53bbafa0f9ee201f450ef3219a833cd38c8ff"; got != want {
		t.Fatalf("ContentHash = %s, want %s", got, want)
	}

	// Key order and whitespace do not matter; every signed field does.
	var v map[string]any
	_ = json.Unmarshal([]byte(doc), &v)
	reordered, _ := json.MarshalIndent(v, "", "  ")
	if h, _ := ContentHash(7, 2, reordered, narrative); h != got {
		t.Error("reformatting the document changed the hash")
	}
	for name, h := range map[string]func() (string, error){
		"engagement": func() (string, error) { return ContentHash(8, 2, []byte(doc), narrative) },
		"version":    func() (string, error) { return ContentHash(7, 3, []byte(doc), narrative) },
		"narrative":  func() (string, error) { return ContentHash(7, 2, []byte(doc), narrative+".") },
		"document": func() (string, error) {
			return ContentHash(7, 2, []byte(strings.Replace(doc, "quiet", "loud", 1)), narrative)
		},
	} {
		if other, err := h(); err != nil || other == got {
			t.Errorf("changing the %s did not change the hash (%v)", name, err)
		}
	}
	if _, err := ContentHash(7, 2, []byte(`{`), ""); err == nil {
		t.Error("ContentHash accepted invalid JSON")
	}
}

func TestAssetsClause(t *testing.T) {
	t.Parallel()
	const scope = `"scope":{"hostnames":[".example.com"],"cidrs":["198.51.100.0/24"],"url_globs":["https://files.example.org/share/*"]}`
	ok := `{"schema_version":2,` + scope + `,"assets":[
		{"match":{"hostnames":["db.example.com"],"cidrs":["198.51.100.7"]},"criticality":"crown_jewel","data_classes":["pci"]},
		{"match":{"url_globs":["https://files.example.org/share/hr/*"]},"criticality":"high","data_classes":["pii"],"availability_sensitive":true}]}`
	d, err := Parse([]byte(ok))
	if err != nil || len(d.Assets) != 2 || d.Assets[0].Criticality != "crown_jewel" || !d.Assets[1].AvailabilitySensitive {
		t.Fatalf("Parse with assets = %+v, %v", d, err)
	}
	if d, err := Parse([]byte(`{"assets":[{"match":{"hostnames":["db.example.com"]},"criticality":"high"}]}`)); err != nil || d.SchemaVersion != SchemaVersion {
		t.Errorf("a draft with assets but no scope yet = %+v, %v", d, err)
	}
	if d, err := Parse([]byte(validDoc)); err != nil || d.SchemaVersion != 1 {
		t.Errorf("a version-1 document still parses as version 1: %+v, %v", d, err)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"assets in version 1":  {`{"schema_version":1,"assets":[{"match":{"hostnames":["a.example.com"]},"criticality":"high"}]}`, "need schema_version 2"},
		"invalid class":        {`{"assets":[{"match":{"hostnames":["a.example.com"]},"criticality":"vital"}]}`, "assets[0]"},
		"host outside scope":   {`{` + scope + `,"assets":[{"match":{"hostnames":["db.other.test"]},"criticality":"high"}]}`, "db.other.test is outside the RoE scope"},
		"cidr outside scope":   {`{` + scope + `,"assets":[{"match":{"cidrs":["198.51.0.0/16"]},"criticality":"low"}]}`, "198.51.0.0/16 is outside"},
		"glob outside scope":   {`{` + scope + `,"assets":[{"match":{"url_globs":["https://files.example.org/*"]},"criticality":"low"}]}`, "https://files.example.org/* is outside"},
		"second class outside": {`{` + scope + `,"assets":[{"match":{"hostnames":["a.example.com"]},"criticality":"low"},{"match":{"hostnames":[".test"]},"criticality":"low"}]}`, "assets[1]"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
	many := make([]string, maxAssets+1)
	for i := range many {
		many[i] = `{"match":{"hostnames":["a.example.com"]},"criticality":"low"}`
	}
	if _, err := Parse([]byte(`{"assets":[` + strings.Join(many, ",") + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many asset classes = %v", err)
	}
}

func TestCampaignClause(t *testing.T) {
	t.Parallel()
	d, err := Parse([]byte(`{"campaign":[{"technique":"t1190","rationale":" public web app "},{"technique":"T1110.001"},{"technique":"T1190"}]}`))
	if err != nil || len(d.Campaign) != 3 {
		t.Fatalf("Parse with a campaign = %+v, %v", d, err)
	}
	if got := d.PlannedCampaign(); len(got) != 2 || got[0] != (CampaignEntry{Technique: "T1190", Rationale: "public web app"}) || got[1].Technique != "T1110.001" {
		t.Errorf("PlannedCampaign = %+v", got)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"campaign in version 1": {`{"schema_version":1,"campaign":[{"technique":"T1190"}]}`, "need schema_version 2"},
		"unknown technique":     {`{"campaign":[{"technique":"T9999"}]}`, "campaign[0]"},
		"malformed technique":   {`{"campaign":[{"technique":"T1190"},{"technique":"phishing"}]}`, "campaign[1]"},
		"no technique":          {`{"campaign":[{"rationale":"x"}]}`, "campaign[0]"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
	many := make([]string, maxCampaign+1)
	for i := range many {
		many[i] = `{"technique":"T1190"}`
	}
	if _, err := Parse([]byte(`{"campaign":[` + strings.Join(many, ",") + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many campaign techniques = %v", err)
	}
}

func TestExploitsClause(t *testing.T) {
	t.Parallel()
	d, err := Parse([]byte(`{"exploits":[{"technique":" exploit/multi/http/example ","max_attempts":3,"rationale":"one try per host"},{"technique":"exploit/unix/other"}]}`))
	if err != nil || len(d.Exploits) != 2 {
		t.Fatalf("Parse with exploits = %+v, %v", d, err)
	}
	if p, ok := d.PlannedExploit("exploit/multi/http/example"); !ok || *p.MaxAttempts != 3 {
		t.Errorf("PlannedExploit = %+v, %v", p, ok)
	}
	if p, ok := d.PlannedExploit("exploit/unix/other"); !ok || p.MaxAttempts != nil {
		t.Errorf("an uncapped exploit = %+v, %v", p, ok)
	}
	if _, ok := d.PlannedExploit("exploit/not/planned"); ok {
		t.Error("an unplanned exploit was found")
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"exploits in version 1": {`{"schema_version":1,"exploits":[{"technique":"exploit/a"}]}`, "need schema_version 2"},
		"no technique":          {`{"exploits":[{"max_attempts":1}]}`, "exploits[0]: no technique"},
		"planned twice":         {`{"exploits":[{"technique":"exploit/a"},{"technique":" exploit/a"}]}`, "exploits[1]: exploit/a is planned twice"},
		"zero attempts":         {`{"exploits":[{"technique":"exploit/a","max_attempts":0}]}`, "max_attempts must be 1 or more"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
	many := make([]string, maxExploits+1)
	for i := range many {
		many[i] = `{"technique":"exploit/` + strconv.Itoa(i) + `"}`
	}
	if _, err := Parse([]byte(`{"exploits":[` + strings.Join(many, ",") + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many planned exploits = %v", err)
	}
}

func TestDeviationClause(t *testing.T) {
	t.Parallel()
	if p := (Document{}).DeviationPolicy(); p.Mode(DeviationTool) != DeviationAsk || p.Mode(DeviationExploit) != DeviationAsk || p.MaxApproved != 0 {
		t.Errorf("default policy = %+v", p)
	}
	d, err := Parse([]byte(`{"deviation":{"tools":"deny","max_approved":5}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p := d.DeviationPolicy(); p.Mode(DeviationTool) != DeviationDeny || p.Mode(DeviationExploit) != DeviationAsk || p.MaxApproved != 5 {
		t.Errorf("policy = %+v", p)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"deviation in version 1": {`{"schema_version":1,"deviation":{"tools":"ask"}}`, "need schema_version 2"},
		"unknown tools mode":     {`{"deviation":{"tools":"maybe"}}`, "deviation.tools must be ask or deny"},
		"unknown exploits mode":  {`{"deviation":{"exploits":"allow"}}`, "deviation.exploits must be ask or deny"},
		"negative cap":           {`{"deviation":{"max_approved":-1}}`, "max_approved must be 0"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
}

func TestApprovalsClause(t *testing.T) {
	t.Parallel()
	var none ApprovalPolicy
	if none.Required() != 1 || none.Strict() || !none.Covers("metasploit") || none.Covers("nmap") {
		t.Errorf("default policy: required %d strict %v", none.Required(), none.Strict())
	}
	all := ApprovalPolicy{AppliesTo: ApprovalsAll, Quorum: 2}
	if all.Required() != 2 || !all.Strict() || !all.Covers("nmap") {
		t.Errorf("all, quorum 2: %+v", all)
	}
	if !(ApprovalPolicy{SeparationOfDuties: true}).Strict() {
		t.Error("separation of duties is not strict")
	}
	if d, err := Parse([]byte(`{"approvals":{"separation_of_duties":true,"quorum":2,"applies_to":"high_risk"}}`)); err != nil || d.Approvals.Required() != 2 {
		t.Errorf("Parse = %+v, %v", d.Approvals, err)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"approvals in version 1": {`{"schema_version":1,"approvals":{"quorum":2}}`, "need schema_version 2"},
		"quorum too high":        {`{"approvals":{"quorum":4}}`, "quorum must be 1 to 3"},
		"negative quorum":        {`{"approvals":{"quorum":-1}}`, "quorum must be 1 to 3"},
		"unknown applies_to":     {`{"approvals":{"applies_to":"some"}}`, "applies_to must be high_risk or all"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
}

// Whether to record traffic or screens is a signed clause: absent records
// neither, and the choice is part of what the operator signs.
func TestEvidenceClause(t *testing.T) {
	t.Parallel()
	d, err := Parse([]byte(`{"evidence":{"http_capture":true}}`))
	if err != nil || d.Evidence == nil || !d.Evidence.HTTPCapture || d.Evidence.Screenshots {
		t.Fatalf("Parse = %+v, %v", d.Evidence, err)
	}
	if d, err := Parse([]byte(`{}`)); err != nil || d.Evidence != nil {
		t.Errorf("an RoE without the clause = %+v, %v; want it absent, recording neither", d.Evidence, err)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"evidence in version 1":    {`{"schema_version":1,"evidence":{"screenshots":true}}`, "need schema_version 2"},
		"an unknown evidence kind": {`{"evidence":{"video":true}}`, "unknown field"},
	} {
		if _, err := Parse([]byte(tc.doc)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want ErrInvalid mentioning %q", name, err, tc.want)
		}
	}
	off, _ := ContentHash(1, 1, []byte(`{"scope":{"hostnames":["a.example.com"]}}`), "")
	on, _ := ContentHash(1, 1, []byte(`{"scope":{"hostnames":["a.example.com"]},"evidence":{"http_capture":true}}`), "")
	if off == "" || off == on {
		t.Error("the content hash does not cover the evidence clause")
	}
}

func TestPermittedDangerousClasses(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schema_version":2,"permitted_dangerous_classes":["resource_exhaustion"]}`)
	doc, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := Parse(encoded)
	if err != nil || !slices.Equal(roundTrip.PermittedDangerousClasses, []string{ClassResourceExhaustion}) {
		t.Fatalf("round trip = %v, %v; want resource_exhaustion", roundTrip.PermittedDangerousClasses, err)
	}
	both := []byte(`{"schema_version":2,"permitted_dangerous_classes":["resource_exhaustion","request_smuggling"]}`)
	if d, err := Parse(both); err != nil || !slices.Equal(d.PermittedDangerousClasses, []string{ClassResourceExhaustion, ClassRequestSmuggling}) {
		t.Fatalf("both classes = %v, %v", d.PermittedDangerousClasses, err)
	}
	for _, raw := range []string{
		`{"schema_version":1}`,
		`{"schema_version":2}`,
		`{"schema_version":2,"permitted_dangerous_classes":[]}`,
	} {
		if d, err := Parse([]byte(raw)); err != nil || len(d.PermittedDangerousClasses) != 0 {
			t.Errorf("Parse(%s) = %v, %v; want no permitted classes", raw, d.PermittedDangerousClasses, err)
		}
	}
	for raw, want := range map[string]string{
		`{"schema_version":1,"permitted_dangerous_classes":["resource_exhaustion"]}`:    "needs schema_version 2",
		`{"permitted_dangerous_classes":["resource_exhaustion","resource_exhaustion"]}`: "duplicate class",
		`{"permitted_dangerous_classes":["typo"]}`:                                      "unknown class",
		`{"permitted_dangerous_classes":[""]}`:                                          "unknown class",
		`{"permitted_dangerous_classes":"resource_exhaustion"}`:                         "not an RoE document",
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%s) = %v, want ErrInvalid mentioning %q", raw, err, want)
		}
	}
}

func TestOvertnessClause(t *testing.T) {
	t.Parallel()
	// Absent clause resolves to the safe deconflicted default.
	d, err := Parse([]byte(`{"scope":{"hostnames":["app.example.com"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	ov, err := d.EffectiveOvertness()
	if err != nil || ov.Mode != "deconflicted" || ov.BelowBaseline || !ov.Toggles.DeconflictionMarkers {
		t.Errorf("default overtness = %+v, %v", ov, err)
	}
	// A below-baseline stealth document needs the covert clause naming the
	// client-side authorizer; without it Parse refuses the document.
	for name, raw := range map[string]string{
		"stealth without covert": `{"schema_version":3,"overtness":{"mode":"stealth"}}`,
		"custom below baseline":  `{"schema_version":3,"overtness":{"mode":"deconflicted","toggles":{"deconfliction_markers":false}}}`,
		"unknown mode":           `{"schema_version":3,"overtness":{"mode":"invisible"}}`,
		"bad toggle":             `{"schema_version":3,"overtness":{"toggles":{"fingerprint":"noise"}}}`,
		"overtness in version 2": `{"schema_version":2,"overtness":{"mode":"deconflicted"}}`,
		"unknown covert field":   `{"schema_version":3,"overtness":{"mode":"stealth","covert":{"client_authorizer":"CISO","ticket":"x"}}}`,
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse = %v, want ErrInvalid", name, err)
		}
	}
	good := `{"schema_version":3,"scope":{"hostnames":["app.example.com"]},"overtness":{"mode":"stealth","covert":{"client_authorizer":"Example CISO","reference":"MSA-7"}}}`
	d, err = Parse([]byte(good))
	if err != nil {
		t.Fatalf("Parse(stealth with covert) = %v", err)
	}
	ov, err = d.EffectiveOvertness()
	if err != nil || ov.Mode != "stealth" || !ov.BelowBaseline || ov.Covert == nil || ov.Covert.ClientAuthorizer != "Example CISO" {
		t.Errorf("resolved stealth = %+v, %v", ov, err)
	}
	loud, err := Parse([]byte(`{"schema_version":3,"overtness":{"mode":"loud"}}`))
	if err != nil {
		t.Fatalf("Parse(loud) = %v", err)
	}
	ov, err = loud.EffectiveOvertness()
	if err != nil || ov.Mode != "loud" || ov.BelowBaseline || !ov.Toggles.TargetVerifiableBeacon || !ov.Toggles.SelfSignatureEmission {
		t.Errorf("resolved loud = %+v, %v", ov, err)
	}
	// The overtness clause is covered by the document's content hash.
	off, _ := ContentHash(1, 1, []byte(`{"scope":{"hostnames":["a.example.com"]}}`), "")
	on, _ := ContentHash(1, 1, []byte(`{"scope":{"hostnames":["a.example.com"]},"overtness":{"mode":"deconflicted"}}`), "")
	if off == on {
		t.Error("the content hash does not cover the overtness clause")
	}
}
