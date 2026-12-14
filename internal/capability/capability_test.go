package capability

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseValidManifests(t *testing.T) {
	t.Parallel()
	manifests := map[string]string{
		"tool":   `{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"HTTP probing with a new description"},"provenance":{"lesson_id":3}}`,
		"skill":  `{"schema_version":1,"kind":"skill","name":"web-recon","content":{"content":"# Web recon\nUse httpx first."},"provenance":{"engagement_id":7}}`,
		"prompt": `{"schema_version":1,"kind":"prompt","name":"triage","content":{"content":"Prefer verified findings."},"provenance":{"lesson_id":2}}`,
	}
	for name, raw := range manifests {
		t.Run(name, func(t *testing.T) {
			m, err := Parse([]byte(raw))
			if err != nil {
				t.Fatalf("Parse = %v", err)
			}
			if m.Kind != name {
				t.Errorf("kind = %q", m.Kind)
			}
			if hash, err := m.ContentHash(); err != nil || len(hash) != 64 {
				t.Errorf("hash = %q, %v", hash, err)
			}
			if m.BehaviorChanging() != (name == KindTool) {
				t.Errorf("BehaviorChanging = %v", m.BehaviorChanging())
			}
		})
	}
}

func TestParseRefusesImmutableSurfacesAndBadManifests(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		raw  string
		want string
	}{
		"immutable kind":        {`{"schema_version":1,"kind":"scope","name":"x","content":{},"provenance":{"lesson_id":1}}`, "not reloadable"},
		"approval kind":         {`{"schema_version":1,"kind":"approval","name":"x","content":{},"provenance":{"lesson_id":1}}`, "not reloadable"},
		"immutable key":         {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x","roe":{"permitted_dangerous_classes":["resource_exhaustion"]}},"provenance":{"lesson_id":1}}`, "immutable surface"},
		"nested key":            {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x","sandbox":{"enabled":false}},"provenance":{"lesson_id":1}}`, "immutable surface"},
		"immutable name":        {`{"schema_version":1,"kind":"skill","name":"approval","content":{"content":"x"},"provenance":{"lesson_id":1}}`, "immutable surface"},
		"unknown field":         {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"lesson_id":1},"extra":true}`, "unknown field"},
		"unknown content field": {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x","script":"rm -rf /"},"provenance":{"lesson_id":1}}`, "unknown field"},
		"bad schema":            {`{"schema_version":2,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"lesson_id":1}}`, "schema_version"},
		"bad name":              {`{"schema_version":1,"kind":"skill","name":"Bad Name","content":{"content":"x"},"provenance":{"lesson_id":1}}`, "name"},
		"empty content":         {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"  "},"provenance":{"lesson_id":1}}`, "empty content"},
		"empty tool":            {`{"schema_version":1,"kind":"tool","name":"httpx","content":{},"provenance":{"lesson_id":1}}`, "needs a description"},
		"negative prov":         {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"lesson_id":-1}}`, "negative"},
		"trailing value":        {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"lesson_id":1}} {}`, "one JSON object"},
		"not json":              {`nope`, "manifest"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %v, want %q", err, tc.want)
			}
		})
	}
	// The immutable list is complete and sorted.
	if got := Immutable(); len(got) < 9 || got[0] != "accountability" {
		t.Errorf("Immutable() = %v", got)
	}
	if !Reloadable(KindTool) || Reloadable("egress") {
		t.Error("Reloadable disagrees with the reload set")
	}
}

func TestContentHashCanonicalAndFingerprint(t *testing.T) {
	t.Parallel()
	a, _ := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"one"},"provenance":{"lesson_id":1}}`))
	b, _ := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"web","content": { "content" : "one" },"provenance":{"engagement_id":9}}`))
	ha, err := a.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	hb, err := b.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Errorf("canonical hash differs: %s vs %s", ha, hb)
	}
	c, _ := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"other","content":{"content":"one"},"provenance":{"lesson_id":1}}`))
	hc, _ := c.ContentHash()
	if ha == hc {
		t.Error("different names share a hash")
	}
	fp, err := a.Fingerprint()
	if err != nil || fp != ha {
		t.Errorf("fingerprint = %q, %v", fp, err)
	}
}

func TestDiff(t *testing.T) {
	t.Parallel()
	oldTool, _ := Parse([]byte(`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"old"},"provenance":{"lesson_id":1}}`))
	newTool, _ := Parse([]byte(`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"new","short_description":"short"},"provenance":{"lesson_id":1}}`))
	d := Diff(&oldTool, newTool)
	if !strings.Contains(d, "- description: old") || !strings.Contains(d, "+ description: new") || !strings.Contains(d, "+ short_description: short") {
		t.Errorf("tool diff = %q", d)
	}
	unchanged, _ := Parse([]byte(`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"old"},"provenance":{"lesson_id":1}}`))
	if got := Diff(&oldTool, unchanged); got != "no visible change\n" {
		t.Errorf("unchanged diff = %q", got)
	}
	if got := Diff(nil, oldTool); !strings.Contains(got, "new tool httpx") || !strings.Contains(got, "+ description: old") {
		t.Errorf("new tool diff = %q", got)
	}
	oldDoc, _ := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"a\nb\nc"},"provenance":{"lesson_id":1}}`))
	newDoc, _ := Parse([]byte(`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"a\nB\nc"},"provenance":{"lesson_id":1}}`))
	got := Diff(&oldDoc, newDoc)
	if got != " a\n-b\n+B\n c\n" {
		t.Errorf("doc diff = %q", got)
	}
	if got := Diff(nil, oldDoc); !strings.Contains(got, "+ a\n+ b\n+ c\n") {
		t.Errorf("new doc diff = %q", got)
	}
}

func TestStrictContentDecoding(t *testing.T) {
	t.Parallel()
	m, _ := Parse([]byte(`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"d","short_description":"s"},"provenance":{"lesson_id":1}}`))
	tc, err := m.ToolMetadata()
	if err != nil || tc.Description != "d" || tc.ShortDescription != "s" {
		t.Fatalf("ToolMetadata = %+v, %v", tc, err)
	}
	doc, _ := Parse([]byte(`{"schema_version":1,"kind":"prompt","name":"triage","content":{"content":"text"},"provenance":{"lesson_id":1}}`))
	text, err := doc.Document()
	if err != nil || text != "text" {
		t.Fatalf("Document = %q, %v", text, err)
	}
	bad := Manifest{Kind: KindTool, Name: "httpx", Content: json.RawMessage(`{"bad":1}`)}
	if _, err := bad.ToolMetadata(); err == nil {
		t.Error("ToolMetadata accepted an unknown field")
	}
}

func TestHashAndDecodeErrorPaths(t *testing.T) {
	t.Parallel()
	if _, err := (Manifest{Content: json.RawMessage("{")}).ContentHash(); err == nil {
		t.Error("ContentHash accepted invalid JSON")
	}
	if _, err := (Manifest{Content: json.RawMessage("{")}).Fingerprint(); err == nil {
		t.Error("Fingerprint accepted invalid JSON")
	}
	if _, err := (Manifest{Content: json.RawMessage(`{"content":"x","extra":1}`)}).Document(); err == nil {
		t.Error("Document accepted an unknown field")
	}
	m := Manifest{Content: json.RawMessage(`{"description":"d"}`)}
	if t0, err := m.ToolMetadata(); err != nil || t0.Description != "d" {
		t.Errorf("ToolMetadata = %+v, %v", t0, err)
	}
	if _, err := (Manifest{Content: json.RawMessage(`{"description":"d"} {}`)}).ToolMetadata(); err == nil {
		t.Error("ToolMetadata accepted trailing data")
	}
	if _, err := (Manifest{Content: json.RawMessage(`[]`)}).Document(); err == nil {
		t.Error("Document accepted an array")
	}
}

func TestParseMoreRefusals(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		raw  string
		want string
	}{
		"null content":    {`{"schema_version":1,"kind":"skill","name":"web","content":null,"provenance":{"lesson_id":1}}`, "no content"},
		"non-object":      {`{"schema_version":1,"kind":"skill","name":"web","content":42,"provenance":{"lesson_id":1}}`, "JSON object"},
		"nested object":   {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x","meta":{"egress":"proxy"}},"provenance":{"lesson_id":1}}`, "immutable surface"},
		"nested array":    {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x","items":[{"approval":"auto"}]},"provenance":{"lesson_id":1}}`, "immutable surface"},
		"tool unknown":    {`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"d","script":"x"},"provenance":{"lesson_id":1}}`, "tool content"},
		"long tool":       {`{"schema_version":1,"kind":"tool","name":"httpx","content":{"description":"` + strings.Repeat("a", maxDocBytes+1) + `"},"provenance":{"lesson_id":1}}`, "too long"},
		"long short tool": {`{"schema_version":1,"kind":"tool","name":"httpx","content":{"short_description":"` + strings.Repeat("a", 1025) + `"},"provenance":{"lesson_id":1}}`, "too long"},
		"long doc":        {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"` + strings.Repeat("a", maxDocBytes+1) + `"},"provenance":{"lesson_id":1}}`, "over"},
		"negative eng":    {`{"schema_version":1,"kind":"skill","name":"web","content":{"content":"x"},"provenance":{"engagement_id":-2}}`, "negative"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse = %v, want %q", err, tc.want)
			}
		})
	}
	shortTool, err := Parse([]byte(`{"schema_version":1,"kind":"tool","name":"httpx","content":{"short_description":"s"},"provenance":{"lesson_id":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Diff(nil, shortTool); !strings.Contains(got, "+ short_description: s") {
		t.Errorf("new short tool diff = %q", got)
	}
}
