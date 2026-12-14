// Package artifactledger is the created-artifact ledger: every artifact the
// harness creates during an engagement (accounts, tokens, uploaded files,
// dev VMs and beacon/persistence artifacts) is recorded with enough detail to
// remove it, torn down at close with verified removal, or explicitly reported
// outstanding.
package artifactledger

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"
)

// Artifact kinds.
const (
	KindAccount      = "account"
	KindToken        = "token"
	KindUploadedFile = "uploaded_file"
	KindVM           = "vm"
	KindPersistence  = "persistence"
	KindBeacon       = "beacon"
	KindOther        = "other"
)

// Kinds lists every artifact kind.
var Kinds = []string{KindAccount, KindToken, KindUploadedFile, KindVM, KindPersistence, KindBeacon, KindOther}

// Statuses.
const (
	StatusOutstanding = "outstanding"
	StatusTornDown    = "torn_down"
)

// RefKindPersistenceTest links a ledger entry to a persistence_tests row.
const RefKindPersistenceTest = "persistence_test"

// ValidKind reports whether kind is a known artifact kind.
func ValidKind(kind string) bool {
	for _, k := range Kinds {
		if kind == k {
			return true
		}
	}
	return false
}

// Artifact is one created artifact and how to remove and verify it.
type Artifact struct {
	ID           int64      `json:"id"`
	EngagementID int64      `json:"engagement_id"`
	Kind         string     `json:"kind"`
	Label        string     `json:"label"`
	Box          string     `json:"box"`
	Target       string     `json:"target,omitempty"`
	Locator      string     `json:"locator,omitempty"`
	Teardown     string     `json:"teardown"`
	Verify       string     `json:"verify,omitempty"`
	RefKind      string     `json:"ref_kind,omitempty"`
	RefID        *int64     `json:"ref_id,omitempty"`
	Status       string     `json:"status"`
	Note         string     `json:"note,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	TornDownAt   *time.Time `json:"torn_down_at,omitempty"`
}

// Result is one artifact's close-out outcome.
type Result struct {
	ArtifactID int64  `json:"artifact_id"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Box        string `json:"box"`
	Status     string `json:"status"`
	Verified   bool   `json:"verified"`
	Note       string `json:"note,omitempty"`
}

// Report is the close-out report for one engagement: every artifact is either
// torn_down or explicitly outstanding.
type Report struct {
	EngagementID int64    `json:"engagement_id"`
	Total        int      `json:"total"`
	TornDown     int      `json:"torn_down"`
	Outstanding  int      `json:"outstanding"`
	Artifacts    []Result `json:"artifacts"`
}

// CreateInput registers a created artifact.
type CreateInput struct {
	EngagementID int64
	Kind         string
	Label        string
	Box          string
	Target       string
	Locator      string
	Teardown     string
	Verify       string
	RefKind      string
	RefID        int64
}

// Runner executes a shell command on an operator-declared box and returns its
// combined output.
type Runner func(ctx context.Context, box, shellCmd string) (string, error)

// Store persists created artifacts and their close-out events.
type Store interface {
	Create(ctx context.Context, in Artifact) (Artifact, error)
	Get(ctx context.Context, id int64) (Artifact, error)
	ByRef(ctx context.Context, refKind string, refID int64) (Artifact, error)
	ListByEngagement(ctx context.Context, engagementID int64) ([]Artifact, error)
	MarkTornDown(ctx context.Context, id int64, note string, at time.Time) (Artifact, error)
	MarkOutstanding(ctx context.Context, id int64, note string) (Artifact, error)
	RecordReport(ctx context.Context, engagementID int64, report Report) error
}

// Recorder is the slice of the service the beacon/persistence engine uses.
type Recorder interface {
	Record(ctx context.Context, in CreateInput) (Artifact, error)
	MarkTornDownByRef(ctx context.Context, refKind string, refID int64, note string) error
	MarkOutstandingByRef(ctx context.Context, refKind string, refID int64, note string) error
}

// ErrNotFound is returned for an unknown artifact or one outside the engagement.
var ErrNotFound = errors.New("created artifact not found")

// Service records, tears down and reports created artifacts.
type Service struct {
	store Store
	run   Runner
	now   func() time.Time
	log   *zap.Logger
}

// NewService builds the ledger service. A nil logger becomes a no-op logger.
func NewService(store Store, run Runner, logger *zap.Logger) *Service {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Service{store: store, run: run, now: time.Now, log: logger}
}

// SetNow is for tests.
func (s *Service) SetNow(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

func validateInput(in CreateInput) error {
	if in.EngagementID <= 0 {
		return errors.New("a created artifact needs an engagement")
	}
	if !ValidKind(in.Kind) {
		return fmt.Errorf("unknown artifact kind %q (use %s)", in.Kind, strings.Join(Kinds, ", "))
	}
	label := strings.TrimSpace(in.Label)
	if label == "" || len(label) > 200 {
		return errors.New("artifact label is required and at most 200 bytes")
	}
	box := strings.TrimSpace(in.Box)
	if box == "" || len(box) > 200 {
		return errors.New("artifact box (operator-declared sandbox) is required and at most 200 bytes")
	}
	teardown := strings.TrimSpace(in.Teardown)
	if teardown == "" || len(teardown) > 8192 {
		return errors.New("artifact teardown command is required and at most 8192 bytes")
	}
	if len(in.Verify) > 8192 || len(in.Target) > 500 || len(in.Locator) > 500 || len(in.RefKind) > 100 {
		return errors.New("artifact field exceeds its size limit")
	}
	if in.Kind != KindBeacon && strings.TrimSpace(in.Verify) == "" {
		return errors.New("artifact verify command is required so removal can be verified")
	}
	return nil
}

// Record writes a created artifact to the ledger. It must run before the
// artifact is created and refuses entries without a teardown plan.
func (s *Service) Record(ctx context.Context, in CreateInput) (Artifact, error) {
	if s == nil || s.store == nil {
		return Artifact{}, errors.New("artifact ledger is not configured")
	}
	if err := validateInput(in); err != nil {
		return Artifact{}, err
	}
	a := Artifact{
		EngagementID: in.EngagementID,
		Kind:         strings.TrimSpace(in.Kind),
		Label:        strings.TrimSpace(in.Label),
		Box:          strings.TrimSpace(in.Box),
		Target:       strings.TrimSpace(in.Target),
		Locator:      strings.TrimSpace(in.Locator),
		Teardown:     strings.TrimSpace(in.Teardown),
		Verify:       strings.TrimSpace(in.Verify),
		RefKind:      strings.TrimSpace(in.RefKind),
		Status:       StatusOutstanding,
		CreatedAt:    s.now().UTC(),
	}
	if in.RefID > 0 {
		id := in.RefID
		a.RefID = &id
	}
	art, err := s.store.Create(ctx, a)
	if err != nil {
		return Artifact{}, err
	}
	s.log.Info("Created artifact recorded in ledger",
		zap.Int64("engagement_id", art.EngagementID), zap.Int64("artifact_id", art.ID),
		zap.String("kind", art.Kind), zap.String("box", art.Box))
	return art, nil
}

// ListForEngagement lists every artifact recorded for engagementID.
func (s *Service) ListForEngagement(ctx context.Context, engagementID int64) ([]Artifact, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("artifact ledger is not configured")
	}
	return s.store.ListByEngagement(ctx, engagementID)
}

// MarkTornDownByRef marks the artifact linked to a persistence test torn down.
func (s *Service) MarkTornDownByRef(ctx context.Context, refKind string, refID int64, note string) error {
	if s == nil || s.store == nil {
		return errors.New("artifact ledger is not configured")
	}
	a, err := s.store.ByRef(ctx, refKind, refID)
	if err != nil {
		return err
	}
	if a.Status == StatusTornDown {
		return nil
	}
	if strings.TrimSpace(note) == "" {
		note = "verified removed"
	}
	_, err = s.store.MarkTornDown(ctx, a.ID, oneLine(note), s.now().UTC())
	return err
}

// MarkOutstandingByRef records why the artifact linked to a persistence test
// could not be verified removed.
func (s *Service) MarkOutstandingByRef(ctx context.Context, refKind string, refID int64, note string) error {
	if s == nil || s.store == nil {
		return errors.New("artifact ledger is not configured")
	}
	a, err := s.store.ByRef(ctx, refKind, refID)
	if err != nil {
		return err
	}
	if a.Status == StatusTornDown {
		return nil
	}
	_, err = s.store.MarkOutstanding(ctx, a.ID, oneLine(note))
	return err
}

// Teardown removes one artifact and verifies removal. A failed teardown or a
// verification that still sees the artifact leaves it outstanding; it returns
// a non-nil error only when the ledger itself cannot be updated.
func (s *Service) Teardown(ctx context.Context, engagementID, artifactID int64) (Result, error) {
	if s == nil || s.store == nil {
		return Result{}, errors.New("artifact ledger is not configured")
	}
	a, err := s.store.Get(ctx, artifactID)
	if err != nil {
		return Result{}, err
	}
	if a.EngagementID != engagementID {
		return Result{}, ErrNotFound
	}
	return s.teardownArtifact(ctx, a)
}

func (s *Service) teardownArtifact(ctx context.Context, a Artifact) (Result, error) {
	res := Result{ArtifactID: a.ID, Kind: a.Kind, Label: a.Label, Box: a.Box}
	if a.Status == StatusTornDown {
		res.Status, res.Verified, res.Note = StatusTornDown, true, a.Note
		return res, nil
	}
	note := ""
	if s.run == nil {
		note = "no teardown runner is configured for box commands"
	} else {
		out, terr := s.run(ctx, a.Box, a.Teardown)
		if terr != nil {
			note = fmt.Sprintf("teardown failed (manual cleanup may be needed): %s", oneLine(terr.Error()+" "+out))
		} else if strings.TrimSpace(a.Verify) != "" {
			vout, verr := s.run(ctx, a.Box, a.Verify)
			if verr != nil {
				note = fmt.Sprintf("removal could not be verified: %s", oneLine(verr.Error()+" "+vout))
			} else if !verifyAbsent(vout) {
				note = fmt.Sprintf("artifact still present after teardown: %s", oneLine(vout))
			}
		}
	}
	if note != "" {
		updated, err := s.store.MarkOutstanding(ctx, a.ID, note)
		if err != nil {
			return Result{}, err
		}
		res.Status, res.Note = StatusOutstanding, updated.Note
		return res, nil
	}
	verifiedNote := "verified removed"
	if strings.TrimSpace(a.Verify) == "" {
		verifiedNote = "removed (no verify command; nothing persists)"
	}
	updated, err := s.store.MarkTornDown(ctx, a.ID, verifiedNote, s.now().UTC())
	if err != nil {
		return Result{}, err
	}
	res.Status, res.Verified, res.Note = StatusTornDown, true, updated.Note
	return res, nil
}

// verifyAbsent interprets a verify command's output: empty or "0" means the
// artifact is gone; anything else (or a failed verify) is not verified gone.
func verifyAbsent(output string) bool {
	s := strings.TrimSpace(output)
	return s == "" || s == "0"
}

// CloseOut tears down every artifact of the engagement and reports each one as
// torn_down or explicitly outstanding. The report is recorded on the chain when
// there is at least one artifact. A teardown failure never aborts close-out.
func (s *Service) CloseOut(ctx context.Context, engagementID int64) (Report, error) {
	if s == nil || s.store == nil {
		return Report{}, errors.New("artifact ledger is not configured")
	}
	artifacts, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return Report{}, err
	}
	report := Report{EngagementID: engagementID, Artifacts: make([]Result, 0, len(artifacts))}
	for _, a := range artifacts {
		res, terr := s.teardownArtifact(ctx, a)
		if terr != nil {
			res = Result{
				ArtifactID: a.ID, Kind: a.Kind, Label: a.Label, Box: a.Box,
				Status: StatusOutstanding, Note: oneLine("ledger update failed: " + terr.Error()),
			}
		}
		if res.Status == StatusTornDown {
			report.TornDown++
		} else {
			report.Outstanding++
		}
		report.Artifacts = append(report.Artifacts, res)
	}
	report.Total = len(report.Artifacts)
	if len(artifacts) > 0 {
		if err := s.store.RecordReport(ctx, engagementID, report); err != nil {
			return report, err
		}
	}
	s.log.Info("Created-artifact close-out complete",
		zap.Int64("engagement_id", engagementID), zap.Int("total", report.Total),
		zap.Int("torn_down", report.TornDown), zap.Int("outstanding", report.Outstanding))
	return report, nil
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return strings.TrimSpace(s)
}
