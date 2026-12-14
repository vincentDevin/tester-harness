// Package capability models the hot-reloadable capability layer: data-only
// revisions of tool metadata, skill documents and prompt fragments, staged as
// versioned manifests and swapped atomically at runtime. The immutable safety
// surfaces (scope, authorization, RoE, approval, redaction, intercept, egress,
// sandbox, audit chain) are outside the reload set; a manifest that names one
// is refused before anything is stored or applied.
package capability

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"tester-harness/internal/canonjson"
)

// SchemaVersion is the manifest schema this build reads.
const SchemaVersion = 1

// Reloadable kinds. Only these may be replaced at runtime.
const (
	KindTool   = "tool"
	KindSkill  = "skill"
	KindPrompt = "prompt"
)

// Kinds lists every reloadable revision kind.
var Kinds = []string{KindPrompt, KindSkill, KindTool}

// immutableSurfaces are the safety-critical surfaces outside the reload set.
var immutableSurfaces = []string{
	"scope", "authorization", "roe", "approval", "redaction", "intercept",
	"egress", "sandbox", "audit_chain", "signoff", "accountability",
}

var immutableKeys = map[string]bool{
	"scope": true, "scopes": true, "authorization": true, "authorization_id": true,
	"authorizations": true, "roe": true, "roe_id": true, "roes": true,
	"approval": true, "approval_id": true, "approvals": true,
	"redaction": true, "redactor": true, "intercept": true, "intercept_rules": true,
	"egress": true, "egress_chain": true, "sandbox": true, "sandboxes": true,
	"audit_chain": true, "signoff": true, "signoff_id": true, "signoffs": true,
	"accountability": true, "operator_keys": true,
}

// Immutable returns the immutable surfaces, sorted.
func Immutable() []string {
	out := append([]string(nil), immutableSurfaces...)
	sort.Strings(out)
	return out
}

// Reloadable reports whether kind is in the reload set.
func Reloadable(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Provenance names what produced a revision: the confirmed lesson or closed
// engagement, and why. Staging requires at least one recorded source.
type Provenance struct {
	LessonID     int64  `json:"lesson_id,omitempty"`
	EngagementID int64  `json:"engagement_id,omitempty"`
	Rationale    string `json:"rationale,omitempty"`
}

// ToolContent is the data-only overlay for an existing tool's metadata.
type ToolContent struct {
	Description      string `json:"description,omitempty"`
	ShortDescription string `json:"short_description,omitempty"`
}

// DocContent is the content of a skill document or prompt fragment.
type DocContent struct {
	Content string `json:"content"`
}

// Manifest is a staged capability revision: what changes, for which kind and
// name, and the recorded provenance that produced it.
type Manifest struct {
	SchemaVersion int             `json:"schema_version"`
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	Content       json.RawMessage `json:"content"`
	Provenance    Provenance      `json:"provenance,omitempty"`
}

const maxDocBytes = 64 << 10

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,63}$`)

// Parse decodes and validates a manifest, refusing unknown fields, unknown
// kinds and anything that reaches an immutable surface.
func Parse(raw []byte) (Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("capability: manifest: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, fmt.Errorf("capability: manifest must be one JSON object")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate checks every rule of the reload set.
func (m Manifest) Validate() error {
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("capability: schema_version must be %d, got %d", SchemaVersion, m.SchemaVersion)
	}
	if !Reloadable(m.Kind) {
		return fmt.Errorf("capability: kind %q is not reloadable; immutable surfaces are outside the reload set (%s)",
			m.Kind, strings.Join(Immutable(), ", "))
	}
	if !nameRE.MatchString(m.Name) {
		return fmt.Errorf("capability: name %q must match %s", m.Name, nameRE.String())
	}
	if immutableKeys[strings.ToLower(strings.TrimSpace(m.Name))] {
		return fmt.Errorf("capability: name %q is an immutable surface and is outside the reload set", m.Name)
	}
	if len(m.Content) == 0 || bytes.Equal(bytes.TrimSpace(m.Content), []byte("null")) {
		return fmt.Errorf("capability: %s %q has no content", m.Kind, m.Name)
	}
	var forbidden map[string]any
	if err := json.Unmarshal(m.Content, &forbidden); err != nil {
		return fmt.Errorf("capability: content must be a JSON object: %w", err)
	}
	if key := findImmutableKey(forbidden); key != "" {
		return fmt.Errorf("capability: content reaches immutable surface %q, which is outside the reload set", key)
	}
	switch m.Kind {
	case KindTool:
		var t ToolContent
		if err := strictDecode(m.Content, &t); err != nil {
			return fmt.Errorf("capability: tool content: %w", err)
		}
		if strings.TrimSpace(t.Description) == "" && strings.TrimSpace(t.ShortDescription) == "" {
			return fmt.Errorf("capability: tool %q needs a description or short_description", m.Name)
		}
		if len(t.Description) > maxDocBytes || len(t.ShortDescription) > 1024 {
			return fmt.Errorf("capability: tool %q metadata is too long", m.Name)
		}
	case KindSkill, KindPrompt:
		var d DocContent
		if err := strictDecode(m.Content, &d); err != nil {
			return fmt.Errorf("capability: %s content: %w", m.Kind, err)
		}
		if strings.TrimSpace(d.Content) == "" {
			return fmt.Errorf("capability: %s %q has empty content", m.Kind, m.Name)
		}
		if len(d.Content) > maxDocBytes {
			return fmt.Errorf("capability: %s %q content is over %d bytes", m.Kind, m.Name, maxDocBytes)
		}
	}
	if m.Provenance.LessonID < 0 || m.Provenance.EngagementID < 0 {
		return fmt.Errorf("capability: provenance ids must not be negative")
	}
	return nil
}

func strictDecode(raw json.RawMessage, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("must be one JSON object")
	}
	return nil
}

func findImmutableKey(v any) string {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if immutableKeys[strings.ToLower(strings.TrimSpace(k))] {
				return k
			}
			if found := findImmutableKey(child); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range x {
			if found := findImmutableKey(child); found != "" {
				return found
			}
		}
	}
	return ""
}

// ContentHash is the SHA-256 of the canonical kind, name and content.
func (m Manifest) ContentHash() (string, error) {
	content, err := canonjson.Canonical(m.Content)
	if err != nil {
		return "", fmt.Errorf("capability: canonical content: %w", err)
	}
	var body struct {
		Kind    string          `json:"kind"`
		Name    string          `json:"name"`
		Content json.RawMessage `json:"content"`
	}
	body.Kind, body.Name, body.Content = m.Kind, m.Name, content
	raw, err := canonjson.Marshal(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Fingerprint identifies a staged revision by what it changes, so staging the
// same manifest again is idempotent.
func (m Manifest) Fingerprint() (string, error) {
	hash, err := m.ContentHash()
	if err != nil {
		return "", err
	}
	return hash, nil
}

// BehaviorChanging reports whether a revision changes behaviour: tool
// metadata is behaviour-changing; skill documents and prompt fragments are
// documentation.
func (m Manifest) BehaviorChanging() bool { return m.Kind == KindTool }

// ToolMetadata decodes the manifest's tool metadata.
func (m Manifest) ToolMetadata() (ToolContent, error) {
	var t ToolContent
	if err := strictDecode(m.Content, &t); err != nil {
		return ToolContent{}, err
	}
	return t, nil
}

// Document decodes the manifest's skill or prompt content.
func (m Manifest) Document() (string, error) {
	var d DocContent
	if err := strictDecode(m.Content, &d); err != nil {
		return "", err
	}
	return d.Content, nil
}

// Diff renders a readable change from prev (nil for a new capability) to next.
// For tool metadata it names the changed fields; for documents it shows the
// changed lines with a common prefix/suffix trimmed.
func Diff(prev *Manifest, next Manifest) string {
	if prev == nil {
		if next.Kind == KindTool {
			t, _ := next.ToolMetadata()
			var b strings.Builder
			fmt.Fprintf(&b, "new %s %s\n", next.Kind, next.Name)
			if t.Description != "" {
				fmt.Fprintf(&b, "+ description: %s\n", t.Description)
			}
			if t.ShortDescription != "" {
				fmt.Fprintf(&b, "+ short_description: %s\n", t.ShortDescription)
			}
			return b.String()
		}
		doc, _ := next.Document()
		return "+ " + strings.ReplaceAll(strings.TrimRight(doc, "\n"), "\n", "\n+ ") + "\n"
	}
	if prev.Kind == KindTool && next.Kind == KindTool {
		oldT, _ := prev.ToolMetadata()
		newT, _ := next.ToolMetadata()
		var b strings.Builder
		if oldT.Description != newT.Description {
			fmt.Fprintf(&b, "- description: %s\n+ description: %s\n", oldT.Description, newT.Description)
		}
		if oldT.ShortDescription != newT.ShortDescription {
			fmt.Fprintf(&b, "- short_description: %s\n+ short_description: %s\n", oldT.ShortDescription, newT.ShortDescription)
		}
		if b.Len() == 0 {
			return "no visible change\n"
		}
		return b.String()
	}
	oldDoc, _ := prev.Document()
	newDoc, _ := next.Document()
	return lineDiff(oldDoc, newDoc)
}

func lineDiff(a, b string) string {
	al := strings.Split(strings.TrimRight(a, "\n"), "\n")
	bl := strings.Split(strings.TrimRight(b, "\n"), "\n")
	prefix := 0
	for prefix < len(al) && prefix < len(bl) && al[prefix] == bl[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(al)-prefix && suffix < len(bl)-prefix && al[len(al)-1-suffix] == bl[len(bl)-1-suffix] {
		suffix++
	}
	var out strings.Builder
	for _, l := range al[:prefix] {
		fmt.Fprintf(&out, " %s\n", l)
	}
	for _, l := range al[prefix : len(al)-suffix] {
		fmt.Fprintf(&out, "-%s\n", l)
	}
	for _, l := range bl[prefix : len(bl)-suffix] {
		fmt.Fprintf(&out, "+%s\n", l)
	}
	for _, l := range al[len(al)-suffix:] {
		fmt.Fprintf(&out, " %s\n", l)
	}
	return out.String()
}
