// Package vantage holds the model and pure helpers for vantage-scoped captured
// credentials, sessions and capability URLs. Captured material belongs to the
// vantage (network zone / sandbox connection) where it was obtained; using it
// from another vantage is an operator-approved, logged action, never automatic.
package vantage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Artifact kinds.
const (
	KindCredential    = "credential"
	KindSession       = "session"
	KindCapabilityURL = "capability_url"
	KindArtifact      = "artifact"
)

// Kinds lists every artifact kind.
var Kinds = []string{KindCredential, KindSession, KindCapabilityURL, KindArtifact}

// ValidKind reports whether kind is one of the captured-material kinds.
func ValidKind(kind string) bool {
	for _, k := range Kinds {
		if kind == k {
			return true
		}
	}
	return false
}

// Artifact is one captured credential, session or capability URL's metadata.
// Plaintext is never stored or returned: only its SHA-256 digest identifies it
// for reuse checks.
type Artifact struct {
	ID           int64      `json:"id"`
	EngagementID int64      `json:"engagement_id"`
	Kind         string     `json:"kind"`
	Label        string     `json:"label,omitempty"`
	Digest       string     `json:"digest"`
	Vantage      string     `json:"vantage"`
	Source       string     `json:"source,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	UseCount     int64      `json:"use_count"`
}

// Use records an operator-approved cross-vantage use.
type Use struct {
	ArtifactID   int64
	EngagementID int64
	Kind         string
	Label        string
	FromVantage  string
	ToVantage    string
	Tool         string
	ApprovalID   *int64
	Approved     bool
	At           time.Time
}

// RecordInput registers a captured value bound to its vantage. Value is hashed
// and never stored.
type RecordInput struct {
	EngagementID int64
	Kind         string
	Label        string
	Value        string
	Vantage      string
	Source       string
}

// Lookup is the gate's slice of the store: find captured material matching
// candidate digests, and record a cross-vantage use on the chain.
type Lookup interface {
	FindByDigests(ctx context.Context, engagementID int64, digests []string) ([]Artifact, error)
	RecordUse(ctx context.Context, use Use) error
}

// Digest is the SHA-256 hex of a captured value.
func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// CrossVantage returns the matches whose captured vantage differs from current.
func CrossVantage(matches []Artifact, current string) []Artifact {
	var out []Artifact
	for _, m := range matches {
		if m.Vantage != current {
			out = append(out, m)
		}
	}
	return out
}

const maxCandidates = 1500

// DigestsFromArgs returns digests of candidate values in tool arguments and
// argv (whole values, JSON fields, and shell/URL-ish tokens). It lets the gate
// recognise a captured credential, session or capability URL being replayed
// without ever storing its plaintext.
func DigestsFromArgs(args map[string]any, argv []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 16)
	var addString func(string)
	addString = func(s string) {
		if len(out) >= maxCandidates || strings.TrimSpace(s) == "" {
			return
		}
		trimmed := strings.TrimSpace(s)
		// A JSON object/array string (e.g. exploit options) may carry values.
		if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
			(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
			var decoded any
			if json.Unmarshal([]byte(trimmed), &decoded) == nil {
				walkAny(decoded, addString)
			}
		}
		for _, cand := range candidateTokens(s) {
			if len(out) >= maxCandidates {
				return
			}
			if len(cand) < 3 || seen[cand] {
				continue
			}
			seen[cand] = true
			out = append(out, Digest(cand))
		}
	}
	walkAny(args, addString)
	for _, a := range argv {
		addString(a)
	}
	return out
}

func walkAny(v any, add func(string)) {
	switch t := v.(type) {
	case string:
		add(t)
	case map[string]any:
		for _, vv := range t {
			walkAny(vv, add)
		}
	case []any:
		for _, vv := range t {
			walkAny(vv, add)
		}
	case json.Number:
		add(t.String())
	case float64:
		add(fmt.Sprintf("%v", t))
	}
}

func candidateTokens(s string) []string {
	trimmed := strings.TrimSpace(s)
	out := []string{trimmed}
	split := strings.FieldsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(";|&,(){}[]\"'", r)
	})
	for _, tok := range split {
		if tok == "" {
			continue
		}
		out = append(out, tok)
		// key=value / key:value forms: check the value part too.
		if i := strings.LastIndexAny(tok, "=:"); i > 0 && i+1 < len(tok) {
			out = append(out, tok[i+1:])
		}
	}
	return out
}
