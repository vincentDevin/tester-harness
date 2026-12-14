package capability

import (
	"context"
	"errors"
	"fmt"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/events"
)

// ErrUnavailable is returned when the capability layer has no store wired.
var ErrUnavailable = errors.New("capability layer is not configured")

// ListFilter selects revisions; an empty field does not filter.
type ListFilter struct {
	Status string
	Kind   string
	Name   string
	Limit  int
}

// Prepared is the canonical statement an operator signs to reload a revision.
type Prepared struct {
	Canonical []byte
	SHA256    string
	Summary   string
	Statement attest.Statement
}

// Backend persists revisions and their signed decisions.
type Backend interface {
	Stage(ctx context.Context, m Manifest, by string) (Revision, error)
	Get(ctx context.Context, id int64) (Revision, error)
	List(ctx context.Context, f ListFilter) ([]Revision, error)
	Active(ctx context.Context) ([]Revision, error)
	PrepareAdoption(ctx context.Context, id int64, operator, keyID, attestation string, at time.Time) (Prepared, error)
	Activate(ctx context.Context, id int64, envelope attest.Envelope) (Revision, error)
	Reject(ctx context.Context, id int64, by, note string) (Revision, error)
	RestoreAfterFailed(ctx context.Context, id int64, by, note string) (Revision, error)
	Rollback(ctx context.Context, id int64, by, note string) (Revision, error)
}

// Service is the hot-reloadable capability layer: stage a manifest, take an
// operator's signed decision, swap it in atomically, and roll back on failure.
type Service struct {
	backend  Backend
	registry *Registry
	bus      events.Bus
}

// NewService wires a backend to the running registry and event bus.
func NewService(backend Backend, registry *Registry, bus events.Bus) *Service {
	if backend == nil || registry == nil {
		return nil
	}
	return &Service{backend: backend, registry: registry, bus: bus}
}

// Registry exposes the active layer for reads.
func (s *Service) Registry() *Registry {
	if s == nil {
		return nil
	}
	return s.registry
}

func (s *Service) publish(ev events.ActivityEvent) {
	if s != nil && s.bus != nil {
		s.bus.Publish(ev)
	}
}

// StageRaw parses and stages a manifest, recording provenance, gates and the
// diff against the active revision.
func (s *Service) StageRaw(ctx context.Context, raw []byte, by string) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	m, err := Parse(raw)
	if err != nil {
		return Revision{}, err
	}
	return s.Stage(ctx, m, by)
}

// Stage validates and stores a staged revision. Nothing is applied until an
// operator signs its adoption.
func (s *Service) Stage(ctx context.Context, m Manifest, by string) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	if err := m.Validate(); err != nil {
		return Revision{}, err
	}
	if m.Provenance.LessonID <= 0 && m.Provenance.EngagementID <= 0 {
		return Revision{}, fmt.Errorf("capability: a revision needs provenance: a confirmed lesson_id or a closed engagement_id")
	}
	rev, err := s.backend.Stage(ctx, m, by)
	if err != nil {
		return Revision{}, err
	}
	s.publish(events.ActivityEvent{
		Type: events.TypeCapabilityStaged, Source: events.SourceAgent, Status: events.StatusCompleted,
		Title: fmt.Sprintf("Capability revision #%d staged: %s %s", rev.ID, rev.Kind, rev.Name),
		Payload: map[string]any{
			"revision_id": rev.ID, "kind": rev.Kind, "name": rev.Name,
			"content_sha256": rev.ContentHash, "behavior_changing": rev.BehaviorChanging,
		},
	})
	return rev, nil
}

// PrepareAdoption builds the statement the operator signs to reload revision.
func (s *Service) PrepareAdoption(ctx context.Context, id int64, operator, keyID, attestation string, at time.Time) (Prepared, error) {
	if s == nil || s.backend == nil {
		return Prepared{}, ErrUnavailable
	}
	return s.backend.PrepareAdoption(ctx, id, operator, keyID, attestation, at)
}

// Adopt applies a signed adoption: the backend marks the revision active and
// the registry swaps it into the running process. If the swap fails, the
// previous revision is restored automatically and the operator is notified.
func (s *Service) Adopt(ctx context.Context, id int64, envelope attest.Envelope) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	rev, err := s.backend.Activate(ctx, id, envelope)
	if err != nil {
		return Revision{}, err
	}
	if err := s.registry.Apply(ActiveOf(rev)); err != nil {
		failed, rerr := s.backend.RestoreAfterFailed(ctx, id, "capability layer", "reload failed: "+err.Error())
		syncErr := s.syncActive(ctx)
		s.publish(events.ActivityEvent{
			Type: events.TypeCapabilityFailed, Source: events.SourceSystem, Status: events.StatusFailed,
			Title: fmt.Sprintf("Capability reload failed and rolled back: %s %s", rev.Kind, rev.Name),
			Payload: map[string]any{
				"revision_id": rev.ID, "kind": rev.Kind, "name": rev.Name,
				"previous_revision_id": rev.PreviousRevisionID, "error": err.Error(),
			},
		})
		return failed, errors.Join(fmt.Errorf("capability: reload failed and was rolled back: %w", err), rerr, syncErr)
	}
	s.publish(events.ActivityEvent{
		Type: events.TypeCapabilityReloaded, Source: events.SourceOperator, Status: events.StatusCompleted,
		Title: fmt.Sprintf("Capability reloaded: %s %s", rev.Kind, rev.Name),
		Payload: map[string]any{
			"revision_id": rev.ID, "kind": rev.Kind, "name": rev.Name,
			"content_sha256": rev.ContentHash, "previous_revision_id": rev.PreviousRevisionID,
			"behavior_changing": rev.BehaviorChanging, "decided_by": rev.DecidedBy,
		},
	})
	return rev, nil
}

// Reject records an operator's refusal of a staged revision.
func (s *Service) Reject(ctx context.Context, id int64, by, note string) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	rev, err := s.backend.Reject(ctx, id, by, note)
	if err != nil {
		return Revision{}, err
	}
	s.publish(events.ActivityEvent{
		Type: events.TypeCapabilityRejected, Source: events.SourceOperator, Status: events.StatusCompleted,
		Title:   fmt.Sprintf("Capability revision #%d rejected: %s %s", rev.ID, rev.Kind, rev.Name),
		Payload: map[string]any{"revision_id": rev.ID, "kind": rev.Kind, "name": rev.Name, "by": rev.DecidedBy, "note": rev.Note},
	})
	return rev, nil
}

// Rollback undoes an active revision, restoring the previous one.
func (s *Service) Rollback(ctx context.Context, id int64, by, note string) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	rev, err := s.backend.Rollback(ctx, id, by, note)
	if err != nil {
		return Revision{}, err
	}
	if err := s.syncActive(ctx); err != nil {
		return rev, fmt.Errorf("capability: rolled back in the store but the running layer did not follow: %w", err)
	}
	s.publish(events.ActivityEvent{
		Type: events.TypeCapabilityRolledBack, Source: events.SourceOperator, Status: events.StatusCompleted,
		Title:   fmt.Sprintf("Capability revision #%d rolled back: %s %s", rev.ID, rev.Kind, rev.Name),
		Payload: map[string]any{"revision_id": rev.ID, "kind": rev.Kind, "name": rev.Name, "by": rev.DecidedBy, "note": rev.Note},
	})
	return rev, nil
}

// Load applies every active revision at boot so the runtime matches the store.
func (s *Service) Load(ctx context.Context) error {
	if s == nil || s.backend == nil {
		return nil
	}
	return s.syncActive(ctx)
}

func (s *Service) syncActive(ctx context.Context) error {
	active, err := s.backend.Active(ctx)
	if err != nil {
		return err
	}
	items := make([]Active, 0, len(active))
	for _, r := range active {
		items = append(items, ActiveOf(r))
	}
	return s.registry.ReplaceAll(items)
}

// Get reads one revision.
func (s *Service) Get(ctx context.Context, id int64) (Revision, error) {
	if s == nil || s.backend == nil {
		return Revision{}, ErrUnavailable
	}
	return s.backend.Get(ctx, id)
}

// List reads revisions matching f.
func (s *Service) List(ctx context.Context, f ListFilter) ([]Revision, error) {
	if s == nil || s.backend == nil {
		return nil, ErrUnavailable
	}
	return s.backend.List(ctx, f)
}
