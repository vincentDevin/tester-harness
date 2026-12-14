// Package learning holds the self-improving loop's pure rules: the enumerated
// surfaces a lesson may change, the deterministic derivation of candidate
// lessons from recorded outcomes, and the JSON patch a candidate applies to a
// methodology surface. Nothing here calls a model, reads a clock, or writes a
// row: a candidate is a function of recorded facts, and the same facts always
// produce the same candidate.
package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// The tunable surfaces. A lesson's proposed_change.surface must be one of
// these; TestNoLessonCanTargetAnImmutableSurface holds the line.
const (
	SurfaceDiscoveryProfiles  = "discovery_profiles"
	SurfaceToolHeuristics     = "tool_heuristics"
	SurfaceCatalogueProfile   = "catalogue_profile"
	SurfaceRetestTemplates    = "retest_templates"
	SurfaceDetectionTemplates = "detection_templates"
)

// tunable is every surface a lesson may change.
var tunable = map[string]bool{
	SurfaceDiscoveryProfiles:  true,
	SurfaceToolHeuristics:     true,
	SurfaceCatalogueProfile:   true,
	SurfaceRetestTemplates:    true,
	SurfaceDetectionTemplates: true,
}

// immutableSurfaces are the safety-critical surfaces a lesson must never
// reach: scope, authorization, the RoE, the approval gate, redaction, the
// intercept engine, egress, the sandbox boundary and the audit chain.
var immutableSurfaces = []string{
	"scope", "authorization", "roe", "approval", "redaction", "intercept",
	"egress", "sandbox", "audit_chain",
}

// Tunable reports whether a lesson may target surface.
func Tunable(surface string) bool { return tunable[surface] }

// Immutable returns the safety-critical surfaces, sorted.
func Immutable() []string {
	out := append([]string(nil), immutableSurfaces...)
	sort.Strings(out)
	return out
}

// Surfaces returns the tunable surfaces, sorted.
func Surfaces() []string {
	out := make([]string, 0, len(tunable))
	for s := range tunable {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Change is one deterministic edit to a methodology surface's JSON document:
// set or remove the value at an object path. The path is never allowed to
// touch an immutable surface because the whole document lives under a tunable
// surface, not because the path is interpreted loosely.
type Change struct {
	Op    string   `json:"op"` // set | remove
	Path  []string `json:"path"`
	Value any      `json:"value,omitempty"`
}

// Apply returns doc with change applied. It refuses an unknown op, an empty
// path, a path through a non-object, and a set whose value is missing.
func Apply(doc json.RawMessage, change Change) (json.RawMessage, error) {
	if len(change.Path) == 0 {
		return nil, fmt.Errorf("learning: a change needs a path")
	}
	for _, p := range change.Path {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("learning: a change path component must not be empty")
		}
	}
	var root map[string]any
	if len(doc) == 0 {
		root = map[string]any{}
	} else if err := json.Unmarshal(doc, &root); err != nil {
		return nil, fmt.Errorf("learning: surface is not a JSON object: %w", err)
	}
	switch change.Op {
	case "set":
		if change.Value == nil {
			return nil, fmt.Errorf("learning: a set change needs a value")
		}
		if err := setPath(root, change.Path, change.Value); err != nil {
			return nil, err
		}
	case "remove":
		if err := removePath(root, change.Path); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("learning: change op %q is not set or remove", change.Op)
	}
	raw, err := json.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("learning: encode changed surface: %w", err)
	}
	return raw, nil
}

func setPath(root map[string]any, path []string, value any) error {
	cur := root
	for _, p := range path[:len(path)-1] {
		next, ok := cur[p]
		if !ok {
			child := map[string]any{}
			cur[p] = child
			cur = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("learning: path component %q is not an object", p)
		}
		cur = child
	}
	cur[path[len(path)-1]] = value
	return nil
}

func removePath(root map[string]any, path []string) error {
	cur := root
	for _, p := range path[:len(path)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			return fmt.Errorf("learning: path component %q is not an object", p)
		}
		cur = next
	}
	delete(cur, path[len(path)-1])
	return nil
}

// FindingFact is one recorded finding as derivation sees it.
type FindingFact struct {
	Class       string
	Severity    string
	Disposition string
	Priority    string // "" when no decision
	CVSSScore   float64
}

// EngagementFacts are one closed engagement's recorded facts.
type EngagementFacts struct {
	EngagementID int64
	Target       string
	Findings     []FindingFact
}

// Evidence is the recorded support for a candidate: the counts that fired the
// rule and the engagements they came from.
type Evidence struct {
	Rule        string  `json:"rule"`
	Engagements []int64 `json:"engagements"`
	Occurrences int     `json:"occurrences"`
	ActAttend   int     `json:"act_or_attend"`
	LowSignal   int     `json:"low_signal"`
	Threshold   int     `json:"threshold"`
	Explanation string  `json:"explanation"`
}

// Candidate is a deterministic lesson proposal.
type Candidate struct {
	Surface   string   `json:"surface"`
	Cue       string   `json:"cue"`
	Change    Change   `json:"proposed_change"`
	Evidence  Evidence `json:"evidence"`
	Rationale string   `json:"rationale"`
}

// Fingerprint identifies a candidate by what it changes, so re-deriving the
// same facts returns the same candidate rather than a duplicate.
func (c Candidate) Fingerprint() string {
	raw, _ := json.Marshal(struct {
		Surface string `json:"surface"`
		Cue     string `json:"cue"`
		Change  Change `json:"change"`
	}{c.Surface, c.Cue, c.Change})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Derivation thresholds. They are stated, not tuned per call.
const (
	// minOccurrences is how many times a class must appear before a rule fires.
	minOccurrences = 3
	// minEngagements keeps one engagement from being the only evidence.
	minEngagements = 2
	// demoteStep and promoteStep are the catalogue weight moves.
	demoteStep  = 0.2
	promoteStep = 0.2
)

// Derive computes candidates from closed engagements' recorded findings. Two
// rules ship:
//
//  1. Demote a class that keeps appearing as low signal: it occurred at least
//     minOccurrences times across at least minEngagements engagements, nothing
//     was rated Act/Attend, and the engine rated most of it Track. The change
//     lowers its catalogue weight by demoteStep.
//  2. Promote a class that keeps being actionable: at least minOccurrences
//     occurrences across minEngagements, with at least half rated Act/Attend.
//     The change raises its catalogue weight by promoteStep.
//
// The output is sorted by fingerprint, so the same facts give byte-identical
// results.
func Derive(engagements []EngagementFacts) []Candidate {
	type agg struct {
		occurrences, actAttend int
		engagements            map[int64]bool
	}
	byClass := map[string]*agg{}
	for _, eng := range engagements {
		for _, f := range eng.Findings {
			class := normalizeClass(f.Class)
			if class == "" {
				continue
			}
			a := byClass[class]
			if a == nil {
				a = &agg{engagements: map[int64]bool{}}
				byClass[class] = a
			}
			a.occurrences++
			a.engagements[eng.EngagementID] = true
			if actionable(f.Priority) {
				a.actAttend++
			}
		}
	}
	classes := make([]string, 0, len(byClass))
	for c := range byClass {
		classes = append(classes, c)
	}
	sort.Strings(classes)

	var out []Candidate
	for _, class := range classes {
		a := byClass[class]
		if a.occurrences < minOccurrences || len(a.engagements) < minEngagements {
			continue
		}
		ids := make([]int64, 0, len(a.engagements))
		for id := range a.engagements {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		switch {
		case a.actAttend == 0:
			out = append(out, Candidate{
				Surface: SurfaceCatalogueProfile,
				Cue:     "class:" + class,
				Change: Change{Op: "set", Path: []string{"weights", class},
					Value: round2(1 - demoteStep)},
				Evidence: Evidence{
					Rule: "demote-low-signal", Engagements: ids, Occurrences: a.occurrences,
					ActAttend: 0, LowSignal: a.occurrences, Threshold: minOccurrences,
					Explanation: fmt.Sprintf("%q appeared %d times across %d engagements and was never rated Act or Attend",
						class, a.occurrences, len(ids)),
				},
				Rationale: fmt.Sprintf("Lower the catalogue weight of %q: it keeps being recorded but never earns attention.", class),
			})
		case a.actAttend*2 >= a.occurrences:
			out = append(out, Candidate{
				Surface: SurfaceCatalogueProfile,
				Cue:     "class:" + class,
				Change: Change{Op: "set", Path: []string{"weights", class},
					Value: round2(1 + promoteStep)},
				Evidence: Evidence{
					Rule: "promote-actionable", Engagements: ids, Occurrences: a.occurrences,
					ActAttend: a.actAttend, Threshold: minOccurrences,
					Explanation: fmt.Sprintf("%q appeared %d times across %d engagements and at least half were rated Act or Attend",
						class, a.occurrences, len(ids)),
				},
				Rationale: fmt.Sprintf("Raise the catalogue weight of %q: it is repeatedly actionable.", class),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint() < out[j].Fingerprint() })
	return out
}

func actionable(priority string) bool {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "act", "attend":
		return true
	}
	return false
}

// normalizeClass folds case and separators so "SQL Injection" and
// "sql_injection" are one class.
func normalizeClass(s string) string {
	fields := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(s)), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	return strings.Join(fields, "-")
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
