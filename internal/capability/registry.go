package capability

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// Revision lifecycle statuses.
const (
	StatusStaged     = "staged"
	StatusActive     = "active"
	StatusSuperseded = "superseded"
	StatusRejected   = "rejected"
	StatusRolledBack = "rolled_back"
	StatusFailed     = "failed"
)

// Revision is one staged capability revision and its decision history.
type Revision struct {
	ID                 int64          `json:"id"`
	Fingerprint        string         `json:"fingerprint"`
	Kind               string         `json:"kind"`
	Name               string         `json:"name"`
	Manifest           Manifest       `json:"manifest"`
	ContentHash        string         `json:"content_sha256"`
	Provenance         Provenance     `json:"provenance"`
	GateResults        map[string]any `json:"gate_results,omitempty"`
	Diff               string         `json:"diff"`
	BehaviorChanging   bool           `json:"behavior_changing"`
	Status             string         `json:"status"`
	PreviousRevisionID *int64         `json:"previous_revision_id,omitempty"`
	ProposedBy         string         `json:"proposed_by"`
	ProposedAt         time.Time      `json:"proposed_at"`
	DecidedAt          *time.Time     `json:"decided_at,omitempty"`
	DecidedBy          string         `json:"decided_by,omitempty"`
	SignoffID          *int64         `json:"signoff_id,omitempty"`
	Note               string         `json:"note,omitempty"`
}

// Active is one revision currently swapped into the capability layer.
type Active struct {
	ID                 int64      `json:"id"`
	Kind               string     `json:"kind"`
	Name               string     `json:"name"`
	ContentHash        string     `json:"content_sha256"`
	Manifest           Manifest   `json:"manifest"`
	PreviousRevisionID *int64     `json:"previous_revision_id,omitempty"`
	DecidedAt          *time.Time `json:"decided_at,omitempty"`
}

// ActiveOf projects a revision onto the active-layer shape.
func ActiveOf(r Revision) Active {
	return Active{
		ID: r.ID, Kind: r.Kind, Name: r.Name, ContentHash: r.ContentHash, Manifest: r.Manifest,
		PreviousRevisionID: r.PreviousRevisionID, DecidedAt: r.DecidedAt,
	}
}

// Key identifies a slot in the capability layer.
func Key(kind, name string) string { return kind + ":" + name }

// Applier installs a complete active snapshot into the running process. It
// must report an error if any part cannot be applied; the registry then
// restores the previous snapshot.
type Applier func(map[string]Active) error

// Registry holds the active capability layer and swaps it atomically. Every
// change is a whole-snapshot replacement under one lock: a failed application
// leaves the previous snapshot in place.
type Registry struct {
	mu      sync.Mutex
	applier Applier
	active  map[string]Active
}

// NewRegistry returns a registry that calls applier after every accepted
// change. applier may be nil (tests).
func NewRegistry(applier Applier) *Registry {
	return &Registry{applier: applier, active: map[string]Active{}}
}

func cloneState(in map[string]Active) map[string]Active {
	out := make(map[string]Active, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Apply swaps one active revision in. A failed application restores the
// previous snapshot and returns the error; a validation error changes nothing.
func (r *Registry) Apply(a Active) error {
	if err := a.Manifest.Validate(); err != nil {
		return err
	}
	if a.Manifest.Kind != a.Kind || a.Manifest.Name != a.Name {
		return fmt.Errorf("capability: active revision id=%d does not match its manifest (%s/%s vs %s/%s)",
			a.ID, a.Kind, a.Name, a.Manifest.Kind, a.Manifest.Name)
	}
	key := Key(a.Kind, a.Name)
	r.mu.Lock()
	defer r.mu.Unlock()
	next := cloneState(r.active)
	next[key] = a
	return r.installLocked(next)
}

// ReplaceAll swaps the whole active snapshot (used on boot and rollback).
func (r *Registry) ReplaceAll(items []Active) error {
	next := make(map[string]Active, len(items))
	for _, a := range items {
		if err := a.Manifest.Validate(); err != nil {
			return err
		}
		next[Key(a.Kind, a.Name)] = a
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.installLocked(next)
}

func (r *Registry) installLocked(next map[string]Active) error {
	old := r.active
	if r.applier != nil {
		if err := r.applier(cloneState(next)); err != nil {
			// Restore the running process to what it had; keep r.active.
			_ = r.applier(cloneState(old))
			return fmt.Errorf("capability: apply: %w", err)
		}
	}
	r.active = next
	return nil
}

// Snapshot returns the active revisions sorted by kind and name.
func (r *Registry) Snapshot() []Active {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Active, 0, len(r.active))
	for _, a := range r.active {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}
