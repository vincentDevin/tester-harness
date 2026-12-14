package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/bench"
	"tester-harness/internal/learning"
)

// SignoffKindAdoption is the statement kind of an operator's adoption of a
// lesson. It is the owner gate the RSI contract requires on this surface
// regardless of the operator-signature floor setting.
const SignoffKindAdoption = "adoption"

// Lesson is one derived candidate adjustment to a methodology surface and its
// owner-gated adoption.
type Lesson struct {
	ID              int64           `json:"id"`
	Fingerprint     string          `json:"fingerprint"`
	Surface         string          `json:"surface"`
	Cue             string          `json:"cue"`
	ProposedChange  json.RawMessage `json:"proposed_change"`
	Evidence        json.RawMessage `json:"evidence"`
	Status          string          `json:"status"`
	BenchmarkRunID  *int64          `json:"benchmark_run_id,omitempty"`
	BaselineRunID   *int64          `json:"baseline_run_id,omitempty"`
	BaselineVersion int             `json:"baseline_version"`
	AdoptedVersion  *int            `json:"adopted_version,omitempty"`
	ProposedBy      string          `json:"proposed_by"`
	ProposedAt      time.Time       `json:"proposed_at"`
	DecidedAt       *time.Time      `json:"decided_at,omitempty"`
	DecidedBy       string          `json:"decided_by,omitempty"`
	Rationale       string          `json:"rationale,omitempty"`
	SignoffID       *int64          `json:"signoff_id,omitempty"`
}

// Lessons derives lesson candidates and gates their adoption.
type Lessons struct {
	pool        *Pool
	methodology *Methodology
	benchmarks  *BenchmarkRuns
	signoffs    *Signoffs
	enabled     bool
}

// NewLessons returns the lesson store over pool. enabled is the deployment's
// HARNESS_LEARNING flag: off means nothing may be adopted, ever.
func NewLessons(pool *Pool, enabled bool) *Lessons {
	if pool == nil {
		return nil
	}
	return &Lessons{
		pool: pool, methodology: NewMethodology(pool), benchmarks: NewBenchmarkRuns(pool),
		signoffs: NewSignoffs(pool), enabled: enabled,
	}
}

// LearningEnabled reports whether adoption is permitted at all.
func (s *Lessons) LearningEnabled() bool { return s != nil && s.enabled }

// LessonFilter selects lessons; an empty field does not filter.
type LessonFilter struct {
	Status  string
	Surface string
	Limit   int
}

const lessonColumns = `id, fingerprint, surface, cue, proposed_change, evidence, status,
	benchmark_run_id, baseline_run_id, baseline_version, adopted_version, proposed_by,
	proposed_at, decided_at, COALESCE(decided_by, ''), rationale, signoff_id`

// Derive computes candidates from every closed engagement's recorded findings
// and stores the ones not already present. It returns the candidates it just
// derived (new and existing), sorted by fingerprint.
func (s *Lessons) Derive(ctx context.Context, by string) ([]Lesson, error) {
	if s == nil {
		return nil, errors.New("lessons store: postgres not configured")
	}
	facts, err := s.closedFacts(ctx)
	if err != nil {
		return nil, err
	}
	candidates := learning.Derive(facts)
	by = strings.TrimSpace(by)
	if by == "" {
		by = "tester-harness"
	}
	var out []Lesson
	for _, c := range candidates {
		active, err := s.activeFor(ctx, c.Surface)
		if err != nil {
			return nil, err
		}
		change, err := json.Marshal(c.Change)
		if err != nil {
			return nil, fmt.Errorf("encode lesson change: %w", err)
		}
		evidence, err := json.Marshal(c.Evidence)
		if err != nil {
			return nil, fmt.Errorf("encode lesson evidence: %w", err)
		}
		var id int64
		err = s.pool.QueryRow(ctx, `
			INSERT INTO harness.lessons
				(fingerprint, surface, cue, proposed_change, evidence, status, baseline_version, proposed_by, rationale)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (fingerprint) DO NOTHING
			RETURNING id`,
			c.Fingerprint(), c.Surface, c.Cue, change, evidence, LessonCandidate, active.Version, by, c.Rationale).
			Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			// Already derived: return the stored row so a re-run is idempotent.
			if id, err = s.idByFingerprint(ctx, c.Fingerprint()); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, fmt.Errorf("store lesson %s: %w", c.Cue, err)
		}
		l, err := s.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// activeFor returns the surface's active version, seeding version 1 from the
// compiled defaults when the boot seed has not run.
func (s *Lessons) activeFor(ctx context.Context, surface string) (MethodologyVersion, error) {
	v, err := s.methodology.Active(ctx, surface)
	if err == nil {
		return v, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return MethodologyVersion{}, err
	}
	defaults := learning.DefaultSurfaces()
	content, ok := defaults[surface]
	if !ok {
		return MethodologyVersion{}, fmt.Errorf("no compiled default for surface %q", surface)
	}
	if err := s.methodology.Seed(ctx, map[string]json.RawMessage{surface: content}); err != nil {
		return MethodologyVersion{}, err
	}
	return s.methodology.Active(ctx, surface)
}

func (s *Lessons) idByFingerprint(ctx context.Context, fingerprint string) (int64, error) {
	var id int64
	if err := s.pool.QueryRow(ctx, `SELECT id FROM harness.lessons WHERE fingerprint = $1`, fingerprint).Scan(&id); err != nil {
		return 0, fmt.Errorf("read lesson by fingerprint: %w", err)
	}
	return id, nil
}

// closedFacts reads the recorded findings of every closed engagement, grouped
// by engagement, in a stable order.
func (s *Lessons) closedFacts(ctx context.Context) ([]learning.EngagementFacts, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT v.engagement_id, COALESCE(v.evidence->>'vulnerability_type', ''), lower(v.severity), v.status,
		       COALESCE((SELECT p.outcome FROM harness.finding_priority p
		                 WHERE p.finding_id = v.id ORDER BY p.computed_at DESC, p.id DESC LIMIT 1), ''),
		       COALESCE(v.cvss_score, 0)
		FROM harness.vulnerabilities v
		JOIN harness.engagements e ON e.id = v.engagement_id
		WHERE e.finished_at IS NOT NULL
		ORDER BY v.engagement_id, v.id`)
	if err != nil {
		return nil, fmt.Errorf("read closed engagement findings: %w", err)
	}
	defer rows.Close()
	var out []learning.EngagementFacts
	for rows.Next() {
		var (
			engID int64
			f     learning.FindingFact
		)
		if err := rows.Scan(&engID, &f.Class, &f.Severity, &f.Disposition, &f.Priority, &f.CVSSScore); err != nil {
			return nil, fmt.Errorf("scan closed engagement finding: %w", err)
		}
		if n := len(out); n == 0 || out[n-1].EngagementID != engID {
			out = append(out, learning.EngagementFacts{EngagementID: engID})
		}
		last := &out[len(out)-1]
		last.Findings = append(last.Findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read closed engagement findings: %w", err)
	}
	return out, nil
}

// List returns lessons matching the filter, newest first.
func (s *Lessons) List(ctx context.Context, f LessonFilter) ([]Lesson, error) {
	if s == nil {
		return nil, errors.New("lessons store: postgres not configured")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+lessonColumns+` FROM harness.lessons
		WHERE ($1 = '' OR status = $1) AND ($2 = '' OR surface = $2)
		ORDER BY proposed_at DESC, id DESC LIMIT $3`, f.Status, f.Surface, limit)
	if err != nil {
		return nil, fmt.Errorf("list lessons: %w", err)
	}
	defer rows.Close()
	var out []Lesson
	for rows.Next() {
		l, err := scanLesson(rows)
		if err != nil {
			return nil, fmt.Errorf("scan lesson: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list lessons: %w", err)
	}
	return out, nil
}

// Get returns one lesson.
func (s *Lessons) Get(ctx context.Context, id int64) (Lesson, error) {
	if s == nil {
		return Lesson{}, errors.New("lessons store: postgres not configured")
	}
	return s.get(ctx, s.pool, id, "")
}

func (s *Lessons) get(ctx context.Context, q rowQuerier, id int64, suffix string) (Lesson, error) {
	l, err := scanLesson(q.QueryRow(ctx, `SELECT `+lessonColumns+` FROM harness.lessons WHERE id = $1`+suffix, id))
	if errors.Is(err, ErrNotFound) {
		return Lesson{}, fmt.Errorf("lesson %d %w", id, ErrNotFound)
	}
	return l, err
}

// Reject closes a lesson as rejected. No signature is needed to say no; the
// actor is recorded.
func (s *Lessons) Reject(ctx context.Context, id int64, by, rationale string) (Lesson, error) {
	if s == nil {
		return Lesson{}, errors.New("lessons store: postgres not configured")
	}
	l, err := scanLesson(s.pool.QueryRow(ctx, `
		UPDATE harness.lessons
		SET status = $3, decided_at = now(), decided_by = $4, rationale = $5
		WHERE id = $1 AND status IN ($2, 'proposed')
		RETURNING `+lessonColumns, id, LessonCandidate, LessonRejected, strings.TrimSpace(by), strings.TrimSpace(rationale)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Lesson{}, fmt.Errorf("lesson %d %w: it is not open", id, ErrNotFound)
	}
	if err != nil {
		return Lesson{}, fmt.Errorf("reject lesson %d: %w", id, err)
	}
	return l, nil
}

// Rollback undoes an adopted lesson: the surface's active pointer moves back to
// the lesson's baseline version and the lesson becomes rolled_back. The adopted
// version stays in the history.
func (s *Lessons) Rollback(ctx context.Context, id int64, by string) (Lesson, error) {
	if s == nil {
		return Lesson{}, errors.New("lessons store: postgres not configured")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Lesson{}, fmt.Errorf("begin lesson rollback: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := s.get(ctx, tx, id, " FOR UPDATE")
	if err != nil {
		return Lesson{}, err
	}
	if current.Status != LessonAdopted {
		return Lesson{}, fmt.Errorf("lesson %d %w: it is not adopted", id, ErrNotFound)
	}
	if _, err := s.methodology.Rollback(ctx, tx, current.Surface, current.BaselineVersion); err != nil {
		return Lesson{}, err
	}
	l, err := scanLesson(tx.QueryRow(ctx, `
		UPDATE harness.lessons SET status = $2, decided_at = now(), decided_by = $3
		WHERE id = $1 RETURNING `+lessonColumns, id, LessonRolledBack, strings.TrimSpace(by)))
	if err != nil {
		return Lesson{}, fmt.Errorf("record lesson %d rollback: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Lesson{}, fmt.Errorf("commit lesson %d rollback: %w", id, err)
	}
	return l, nil
}

// adoptionCounts returns how many adoptions happened in the trailing window.
func (s *Lessons) adoptionsInWindow(ctx context.Context, q rowQuerier, now time.Time) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM harness.lessons
		WHERE status = $1 AND decided_at > $2`, LessonAdopted, now.Add(-AdoptionBudgetWindow)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count recent adoptions: %w", err)
	}
	return n, nil
}

func scanLesson(row pgx.Row) (Lesson, error) {
	var (
		l                Lesson
		change, evidence []byte
	)
	err := row.Scan(&l.ID, &l.Fingerprint, &l.Surface, &l.Cue, &change, &evidence, &l.Status,
		&l.BenchmarkRunID, &l.BaselineRunID, &l.BaselineVersion, &l.AdoptedVersion, &l.ProposedBy,
		&l.ProposedAt, &l.DecidedAt, &l.DecidedBy, &l.Rationale, &l.SignoffID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Lesson{}, ErrNotFound
	}
	if err != nil {
		return Lesson{}, fmt.Errorf("read lesson: %w", err)
	}
	l.ProposedChange, l.Evidence = change, evidence
	return l, nil
}

// changeOf decodes a lesson's proposed change.
func changeOf(l Lesson) (learning.Change, error) {
	var c learning.Change
	if err := json.Unmarshal(l.ProposedChange, &c); err != nil {
		return learning.Change{}, fmt.Errorf("lesson %d change: %w", l.ID, err)
	}
	if !learning.Tunable(l.Surface) {
		return learning.Change{}, fmt.Errorf("lesson %d surface %q is not tunable", l.ID, l.Surface)
	}
	return c, nil
}

// adoptedContent applies the lesson's change to the surface's baseline content.
func adoptedContent(base json.RawMessage, l Lesson) (json.RawMessage, string, error) {
	change, err := changeOf(l)
	if err != nil {
		return nil, "", err
	}
	content, err := learning.Apply(base, change)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(content)
	return content, hex.EncodeToString(sum[:]), nil
}

// adoptionEvidence loads and checks the two benchmark cards an adoption cites:
// a held-out candidate run at baseline+1, a baseline run at baseline, and a
// like-for-like non-inferior comparison between them.
func (s *Lessons) adoptionEvidence(ctx context.Context, l Lesson, candidateID, baselineID int64) (bench.ScoreCard, bench.ScoreCard, error) {
	if candidateID <= 0 || baselineID <= 0 {
		return bench.ScoreCard{}, bench.ScoreCard{}, errors.New("adoption needs a candidate and a baseline benchmark run")
	}
	// A run and its metrics are immutable once written, so reading them here
	// (rather than through the adoption transaction) cannot see a torn card.
	read := func(id int64) (bench.ScoreCard, error) {
		run, err := s.benchmarks.Get(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return bench.ScoreCard{}, fmt.Errorf("benchmark run %d %w", id, ErrNotFound)
		}
		if err != nil {
			return bench.ScoreCard{}, err
		}
		return run.Card, nil
	}
	candidate, err := read(candidateID)
	if err != nil {
		return bench.ScoreCard{}, bench.ScoreCard{}, err
	}
	baseline, err := read(baselineID)
	if err != nil {
		return bench.ScoreCard{}, bench.ScoreCard{}, err
	}
	if err := bench.AdoptionEligible(candidate); err != nil {
		return bench.ScoreCard{}, bench.ScoreCard{}, err
	}
	if candidate.MethodologyVersion != l.BaselineVersion+1 {
		return bench.ScoreCard{}, bench.ScoreCard{}, fmt.Errorf("candidate run used methodology v%d, not the proposed v%d",
			candidate.MethodologyVersion, l.BaselineVersion+1)
	}
	if baseline.MethodologyVersion != l.BaselineVersion {
		return bench.ScoreCard{}, bench.ScoreCard{}, fmt.Errorf("baseline run used methodology v%d, not v%d",
			baseline.MethodologyVersion, l.BaselineVersion)
	}
	cmp, err := bench.Compare(baseline, candidate)
	if err != nil {
		return bench.ScoreCard{}, bench.ScoreCard{}, err
	}
	if !cmp.NonInferior {
		return bench.ScoreCard{}, bench.ScoreCard{}, fmt.Errorf("the candidate run is not non-inferior to the baseline")
	}
	return candidate, baseline, nil
}

// AdoptionSubject is what an operator's adoption signature covers.
type AdoptionSubject struct {
	LessonID        int64  `json:"lesson_id"`
	Fingerprint     string `json:"fingerprint"`
	Surface         string `json:"surface"`
	BaselineVersion int    `json:"baseline_version"`
	AdoptedVersion  int    `json:"adopted_version"`
	BenchmarkRunID  int64  `json:"benchmark_run_id"`
	BaselineRunID   int64  `json:"baseline_run_id"`
	ContentSHA256   string `json:"content_sha256"`
}

// PrepareAdoption builds the statement an operator signs to adopt a lesson.
// It stores nothing; Adopt re-derives the same subject inside its transaction.
func (s *Lessons) PrepareAdoption(ctx context.Context, id, candidateID, baselineID int64, operator, keyID, attestation string, at time.Time) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errors.New("lessons store: postgres not configured")
	}
	if !s.enabled {
		return PreparedSignoff{}, ErrLearningOff
	}
	l, err := s.Get(ctx, id)
	if err != nil {
		return PreparedSignoff{}, err
	}
	if l.Status != LessonCandidate && l.Status != LessonProposed {
		return PreparedSignoff{}, fmt.Errorf("lesson %d %w: it is not open", id, ErrNotFound)
	}
	if n, err := s.adoptionsInWindow(ctx, s.pool, time.Now()); err != nil {
		return PreparedSignoff{}, err
	} else if n >= AdoptionBudget {
		return PreparedSignoff{}, fmt.Errorf("the adoption budget of %d per %s is spent", AdoptionBudget, AdoptionBudgetWindow)
	}
	subject, err := s.adoptionSubject(ctx, s.pool, l, candidateID, baselineID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	p, err := prepareStatement(ctx, s.pool, NewOperators(s.pool), statementRequest{
		Operator: operator, KeyID: keyID, Attestation: attestation,
		Kind: SignoffKindAdoption, Subject: subject, At: at,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Adopt lesson #%d on %s: v%d -> v%d, held-out candidate run %d vs baseline run %d (content sha256 %s), signed by %s with key %s",
		l.ID, l.Surface, subject.BaselineVersion, subject.AdoptedVersion, candidateID, baselineID,
		subject.ContentSHA256, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// adoptionSubject re-derives what is being adopted from the lesson, the
// active methodology and the two benchmark runs.
func (s *Lessons) adoptionSubject(ctx context.Context, q rowQuerier, l Lesson, candidateID, baselineID int64) (AdoptionSubject, error) {
	active, err := scanMethodology(q.QueryRow(ctx, `SELECT `+methodologyColumns+`
		FROM harness.methodology_versions WHERE surface = $1 AND active`, l.Surface))
	if err != nil {
		return AdoptionSubject{}, err
	}
	if active.Version != l.BaselineVersion {
		return AdoptionSubject{}, fmt.Errorf("%w: the methodology moved to v%d after the lesson was proposed at v%d",
			ErrSignoffStale, active.Version, l.BaselineVersion)
	}
	_, _, err = s.adoptionEvidence(ctx, l, candidateID, baselineID)
	if err != nil {
		return AdoptionSubject{}, err
	}
	_, digest, err := adoptedContent(active.Content, l)
	if err != nil {
		return AdoptionSubject{}, err
	}
	return AdoptionSubject{
		LessonID: l.ID, Fingerprint: l.Fingerprint, Surface: l.Surface,
		BaselineVersion: l.BaselineVersion, AdoptedVersion: l.BaselineVersion + 1,
		BenchmarkRunID: candidateID, BaselineRunID: baselineID, ContentSHA256: digest,
	}, nil
}

// Adopt applies a signed adoption: it verifies the operator's signature over
// exactly the subject the current facts derive, refuses a signer who proposed
// the lesson, stores the sign-off, bumps the methodology version and records
// the lesson as adopted — all in one transaction.
func (s *Lessons) Adopt(ctx context.Context, id, candidateID, baselineID int64, envelope attest.Envelope) (Lesson, error) {
	if s == nil {
		return Lesson{}, errors.New("lessons store: postgres not configured")
	}
	if !s.enabled {
		return Lesson{}, ErrLearningOff
	}
	at := time.Now()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Lesson{}, fmt.Errorf("begin lesson adoption: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	l, err := s.get(ctx, tx, id, " FOR UPDATE")
	if err != nil {
		return Lesson{}, err
	}
	if l.Status != LessonCandidate && l.Status != LessonProposed {
		return Lesson{}, fmt.Errorf("lesson %d %w: it is not open", id, ErrNotFound)
	}
	if n, err := s.adoptionsInWindow(ctx, tx, at); err != nil {
		return Lesson{}, err
	} else if n >= AdoptionBudget {
		return Lesson{}, fmt.Errorf("the adoption budget of %d per %s is spent", AdoptionBudget, AdoptionBudgetWindow)
	}
	want, err := s.adoptionSubject(ctx, tx, l, candidateID, baselineID)
	if err != nil {
		return Lesson{}, err
	}
	v, err := verifySignoff(ctx, tx, envelope, SignoffKindAdoption, 0, want, at)
	if err != nil {
		return Lesson{}, err
	}
	if strings.TrimSpace(v.operator.Handle) == strings.TrimSpace(l.ProposedBy) {
		return Lesson{}, fmt.Errorf("%w: the proposer %q cannot adopt its own lesson", ErrSignoffRefused, l.ProposedBy)
	}
	row, err := v.input(envelope)
	if err != nil {
		return Lesson{}, err
	}
	sf, err := s.signoffs.Insert(ctx, tx, row)
	if err != nil {
		return Lesson{}, err
	}
	active, err := scanMethodology(tx.QueryRow(ctx, `SELECT `+methodologyColumns+`
		FROM harness.methodology_versions WHERE surface = $1 AND active FOR UPDATE`, l.Surface))
	if err != nil {
		return Lesson{}, err
	}
	content, _, err := adoptedContent(active.Content, l)
	if err != nil {
		return Lesson{}, err
	}
	adopted, err := s.methodology.Adopt(ctx, tx, l.Surface, content,
		fmt.Sprintf("lesson #%d: %s", l.ID, l.Cue), v.operator.Handle, sf.ID)
	if err != nil {
		return Lesson{}, err
	}
	updated, err := scanLesson(tx.QueryRow(ctx, `
		UPDATE harness.lessons
		SET status = $2, benchmark_run_id = $3, baseline_run_id = $4, adopted_version = $5,
		    decided_at = now(), decided_by = $6, signoff_id = $7
		WHERE id = $1 RETURNING `+lessonColumns,
		id, LessonAdopted, candidateID, baselineID, adopted.Version, v.operator.Handle, sf.ID))
	if err != nil {
		return Lesson{}, fmt.Errorf("record lesson %d adoption: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Lesson{}, fmt.Errorf("commit lesson %d adoption: %w", id, err)
	}
	return updated, nil
}
