package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"tester-harness/internal/assets"
	"tester-harness/internal/priority"
	"tester-harness/internal/proof"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var errUnconfiguredFindingPriority = errors.New("finding priority store: postgres not configured")

// cvePattern matches CVE identifiers in free text, e.g. CVE-2021-41773.
var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// FindingCVEs returns the distinct, upper-cased CVE identifiers named in a
// finding's title and evidence. It is the single definition of what counts as a
// finding's CVE, shared by the exploit-candidate search and the priority signal
// gatherer so the two can never disagree.
func FindingCVEs(f Finding) []string {
	text := f.Title
	if len(f.Evidence) > 0 {
		if b, err := json.Marshal(f.Evidence); err == nil {
			text += " " + string(b)
		}
	}
	found := cvePattern.FindAllString(text, -1)
	seen := make(map[string]bool, len(found))
	out := make([]string, 0, len(found))
	for _, c := range found {
		if c = strings.ToUpper(c); !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// FindingPriority persists the priority decisions made for a finding. Each
// recompute that changes the outcome, input tuple or matched rule appends a
// row; prior rows are never changed, so a finding's priority history is a
// complete, auditable record of what was decided and from which inputs.
type FindingPriority struct {
	pool *Pool
}

// NewFindingPriority returns a store over pool, or nil when pool is nil.
func NewFindingPriority(pool *Pool) *FindingPriority {
	if pool == nil {
		return nil
	}
	return &FindingPriority{pool: pool}
}

// FindingPriorityRecord is one persisted priority decision for a finding.
type FindingPriorityRecord struct {
	ID                  int64               `json:"id"`
	FindingID           int64               `json:"finding_id"`
	Outcome             priority.Outcome    `json:"outcome"`
	Inputs              priority.Inputs     `json:"input_tuple"`
	MatchedRule         string              `json:"matched_rule"`
	PolicyVersion       string              `json:"policy_version"`
	Provenance          priority.Provenance `json:"provenance"`
	ProvenanceSignature string              `json:"-"`
	ComputedAt          time.Time           `json:"computed_at"`
}

// Decision reconstructs the priority.Decision this record stored, so callers
// can render it (its one-line Explain, the "read as" demotion rationale)
// without recomputing — the stored decision is the single source of truth. The
// matched rule parses back from its persisted form; a malformed one falls back
// to the inputs so rendering never fails on a bad row.
func (r FindingPriorityRecord) Decision() priority.Decision {
	rule, err := priority.ParseInputs(r.MatchedRule)
	if err != nil {
		rule = r.Inputs
	}
	return priority.Decision{
		Outcome: r.Outcome,
		Inputs:  r.Inputs,
		Rule:    rule,
		Policy:  r.PolicyVersion,
	}
}

// PriorityChange is the result of a recompute. Changed is false when the new
// decision matches the finding's current one, in which case nothing is written
// and Current holds the unchanged decision. When Changed is true a new row was
// appended: First reports whether the finding had no prior decision, Previous
// is the decision it replaced (nil on the first), Current is the row just
// written, and ChangedInputs names the input dimensions whose value differed
// from Previous.
type PriorityChange struct {
	FindingID     int64                  `json:"finding_id"`
	Changed       bool                   `json:"changed"`
	First         bool                   `json:"first"`
	Previous      *FindingPriorityRecord `json:"previous,omitempty"`
	Current       FindingPriorityRecord  `json:"current"`
	ChangedInputs []string               `json:"changed_inputs,omitempty"`
	// EngagementID is set by the bulk recomputes.
	EngagementID int64 `json:"engagement_id,omitempty"`
}

// Recompute reads a finding's current signals, decides its priority against the
// built-in policy, and appends a new row when the outcome, input tuple or
// matched rule differs from the finding's latest decision. An unchanged
// decision writes nothing, so the history holds only real changes. The returned
// PriorityChange says what (if anything) changed, for the caller to publish.
func (s *FindingPriority) Recompute(ctx context.Context, findingID int64) (PriorityChange, error) {
	if s == nil {
		return PriorityChange{}, errUnconfiguredFindingPriority
	}
	sig, err := s.gatherSignals(ctx, findingID)
	if err != nil {
		return PriorityChange{}, err
	}
	assessment := priority.Assess(sig)
	dec := priority.Decide(assessment.Inputs)
	prov := assessment.Provenance

	var prev *FindingPriorityRecord
	latest, err := s.LatestFor(ctx, findingID)
	switch {
	case err == nil:
		if sameDecision(latest, dec, prov.Signature()) {
			return PriorityChange{FindingID: findingID, Current: latest}, nil
		}
		p := latest
		prev = &p
	case !errors.Is(err, ErrNotFound):
		return PriorityChange{}, err
	}

	rec, err := s.insert(ctx, findingID, dec, prov)
	if err != nil {
		return PriorityChange{}, err
	}
	change := PriorityChange{
		FindingID: findingID,
		Changed:   true,
		First:     prev == nil,
		Previous:  prev,
		Current:   rec,
	}
	if prev != nil {
		change.ChangedInputs = changedInputs(prev.Inputs, dec.Inputs)
	}
	return change, nil
}

// RecomputeEngagement re-decides every finding of the engagement, after
// something every one of them depends on changed (its asset classes), and
// returns the decisions that moved.
func (s *FindingPriority) RecomputeEngagement(ctx context.Context, engagementID int64) ([]PriorityChange, error) {
	return s.recomputeWhere(ctx, `engagement_id = $1`, engagementID)
}

// RecomputeTarget re-decides the findings of the target's open engagements.
func (s *FindingPriority) RecomputeTarget(ctx context.Context, targetID uuid.UUID) ([]PriorityChange, error) {
	return s.recomputeWhere(ctx, `engagement_id IN (SELECT id FROM harness.engagements
		WHERE target_id = $1 AND status IN ('planned', 'in_progress'))`, targetID)
}

// RecomputeNamingCVEs re-decides the findings of open engagements that name a
// CVE: what is known about exploitation in the wild changed. The pattern is
// PostgreSQL's (cvePattern's \b is a backspace there); a finding it takes in
// that names no CVE is re-decided unchanged.
func (s *FindingPriority) RecomputeNamingCVEs(ctx context.Context) ([]PriorityChange, error) {
	return s.recomputeWhere(ctx, `engagement_id IN (SELECT id FROM harness.engagements WHERE status IN ('planned', 'in_progress'))
		AND (title ~* $1 OR COALESCE(evidence::text, '') ~* $1)`, `CVE-[0-9]{4}-[0-9]{4,7}`)
}

func (s *FindingPriority) recomputeWhere(ctx context.Context, cond string, arg any) ([]PriorityChange, error) {
	if s == nil {
		return nil, errUnconfiguredFindingPriority
	}
	type finding struct{ id, engagementID int64 }
	found, err := collect(ctx, s.pool, "findings to recompute", func(r pgx.Row) (f finding, err error) {
		err = r.Scan(&f.id, &f.engagementID)
		return f, err
	}, `SELECT id, engagement_id FROM harness.vulnerabilities WHERE `+cond+` ORDER BY id`, arg)
	if err != nil {
		return nil, err
	}
	var moved []PriorityChange
	for _, f := range found {
		ch, err := s.Recompute(ctx, f.id)
		if err != nil {
			return moved, err
		}
		if ch.Changed {
			ch.EngagementID = f.engagementID
			moved = append(moved, ch)
		}
	}
	return moved, nil
}

// gatherSignals reads everything the priority engine needs to decide a finding:
// its CVSS vector and score, the exploit attempts that succeeded against it,
// the operator-declared class of the asset its evidence names, and
// any exploit-catalogue module that names one of its CVEs. It errors with
// ErrNotFound if the finding does not exist, so a recompute of a deleted finding
// is a clean failure rather than a decision over empty signals.
func (s *FindingPriority) gatherSignals(ctx context.Context, findingID int64) (priority.Signals, error) {
	f, err := NewEngagements(s.pool).GetFinding(ctx, findingID)
	if err != nil {
		return priority.Signals{}, err
	}

	proofs, err := s.succeededProofs(ctx, findingID)
	if err != nil {
		return priority.Signals{}, err
	}

	sig := priority.Signals{
		CVSSVector: f.CVSSVector,
		CVSSScore:  f.CVSSScore,
		Proofs:     proofs,
	}
	if target := f.Target(); target != "" {
		classes, err := NewAssetClasses(s.pool).ForEngagement(ctx, f.EngagementID)
		if err != nil {
			return priority.Signals{}, err
		}
		sig.Asset = assets.Resolve(Classes(classes), target)
	}
	if cves := FindingCVEs(f); len(cves) > 0 {
		mods, err := s.catalogueModules(ctx, cves)
		if err != nil {
			return priority.Signals{}, err
		}
		sig.PoCModules = mods
		intel := NewExploitIntel(s.pool)
		if sig.KEVAsOf, sig.EPSSAsOf, err = intel.Snapshots(ctx); err != nil {
			return priority.Signals{}, err
		}
		if sig.KnownExploited, err = intel.KnownExploited(ctx, cves); err != nil {
			return priority.Signals{}, err
		}
		if sig.EPSS, err = intel.EPSSScores(ctx, cves); err != nil {
			return priority.Signals{}, err
		}
	}
	return sig, nil
}

func (s *FindingPriority) succeededProofs(ctx context.Context, findingID int64) ([]priority.Proof, error) {
	return collect(ctx, s.pool, fmt.Sprintf("read succeeded attempts for finding %d", findingID), func(r pgx.Row) (p priority.Proof, err error) {
		var kind string
		if err = r.Scan(&p.AttemptID, &kind); err != nil {
			return p, err
		}
		p.Predicate = proof.Kind(kind)
		return p, nil
	}, `
		SELECT id, predicate_kind
		FROM harness.exploit_attempts
		WHERE finding_id = $1 AND outcome = $2
		ORDER BY id`, findingID, OutcomeSucceeded)
}

func (s *FindingPriority) catalogueModules(ctx context.Context, cves []string) ([]string, error) {
	entries, err := NewExploitCatalogue(s.pool).Lookup(ctx, LookupInput{CVEs: cves})
	if err != nil {
		return nil, fmt.Errorf("lookup catalogue modules for finding CVEs: %w", err)
	}
	mods := make([]string, 0, len(entries))
	for _, e := range entries {
		mods = append(mods, e.Module)
	}
	return mods, nil
}

func (s *FindingPriority) insert(ctx context.Context, findingID int64, dec priority.Decision, prov priority.Provenance) (FindingPriorityRecord, error) {
	tupleJSON, err := json.Marshal(dec.Inputs)
	if err != nil {
		return FindingPriorityRecord{}, fmt.Errorf("marshal input tuple: %w", err)
	}
	provJSON, err := json.Marshal(prov)
	if err != nil {
		return FindingPriorityRecord{}, fmt.Errorf("marshal provenance: %w", err)
	}
	rec := FindingPriorityRecord{
		FindingID:           findingID,
		Outcome:             dec.Outcome,
		Inputs:              dec.Inputs,
		MatchedRule:         dec.Rule.String(),
		PolicyVersion:       dec.Policy,
		Provenance:          prov,
		ProvenanceSignature: prov.Signature(),
	}
	err = s.pool.QueryRow(ctx, `
		INSERT INTO harness.finding_priority
			(finding_id, outcome, input_tuple, matched_rule, policy_version, provenance, provenance_signature)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, computed_at`,
		findingID, string(dec.Outcome), tupleJSON, rec.MatchedRule, rec.PolicyVersion, provJSON, rec.ProvenanceSignature,
	).Scan(&rec.ID, &rec.ComputedAt)
	if err != nil {
		return FindingPriorityRecord{}, fmt.Errorf("insert finding priority: %w", err)
	}
	return rec, nil
}

// LatestFor returns a finding's current priority decision, or ErrNotFound when
// none has been computed yet.
func (s *FindingPriority) LatestFor(ctx context.Context, findingID int64) (FindingPriorityRecord, error) {
	if s == nil {
		return FindingPriorityRecord{}, errUnconfiguredFindingPriority
	}
	rec, err := scanPriority(s.pool.QueryRow(ctx, `
		SELECT `+findingPriorityColumns+`
		FROM harness.finding_priority
		WHERE finding_id = $1
		ORDER BY computed_at DESC, id DESC
		LIMIT 1`, findingID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return FindingPriorityRecord{}, fmt.Errorf("finding %d has no priority %w", findingID, ErrNotFound)
		}
		return FindingPriorityRecord{}, fmt.Errorf("latest finding priority for %d: %w", findingID, err)
	}
	return rec, nil
}

// HistoryFor returns a finding's priority decisions, newest first. A limit of 0
// or less returns the whole history.
func (s *FindingPriority) HistoryFor(ctx context.Context, findingID int64, limit int) ([]FindingPriorityRecord, error) {
	if s == nil {
		return nil, errUnconfiguredFindingPriority
	}
	q := `SELECT ` + findingPriorityColumns + `
		FROM harness.finding_priority
		WHERE finding_id = $1
		ORDER BY computed_at DESC, id DESC`
	args := []any{findingID}
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	return collect(ctx, s.pool, fmt.Sprintf("finding priority history for %d", findingID), scanPriority, q, args...)
}

const findingPriorityColumns = `id, finding_id, outcome, input_tuple, matched_rule, policy_version,
	COALESCE(provenance, '{}'::jsonb), COALESCE(provenance_signature, ''), computed_at`

func scanPriority(row pgx.Row) (FindingPriorityRecord, error) {
	var (
		rec       FindingPriorityRecord
		outcome   string
		tupleJSON []byte
		provJSON  []byte
	)
	if err := row.Scan(&rec.ID, &rec.FindingID, &outcome, &tupleJSON, &rec.MatchedRule, &rec.PolicyVersion,
		&provJSON, &rec.ProvenanceSignature, &rec.ComputedAt); err != nil {
		return FindingPriorityRecord{}, err
	}
	rec.Outcome = priority.Outcome(outcome)
	if len(tupleJSON) > 0 {
		if err := json.Unmarshal(tupleJSON, &rec.Inputs); err != nil {
			return FindingPriorityRecord{}, fmt.Errorf("decode input tuple: %w", err)
		}
	}
	if len(provJSON) > 0 {
		if err := json.Unmarshal(provJSON, &rec.Provenance); err != nil {
			return FindingPriorityRecord{}, fmt.Errorf("decode provenance: %w", err)
		}
	}
	return rec, nil
}

func sameDecision(rec FindingPriorityRecord, dec priority.Decision, provSignature string) bool {
	return rec.Outcome == dec.Outcome &&
		rec.Inputs == dec.Inputs &&
		rec.MatchedRule == dec.Rule.String() &&
		rec.ProvenanceSignature == provSignature
}

func changedInputs(from, to priority.Inputs) []string {
	var out []string
	if from.Exploitation != to.Exploitation {
		out = append(out, "exploitation")
	}
	if from.Automatable != to.Automatable {
		out = append(out, "automatable")
	}
	if from.Impact != to.Impact {
		out = append(out, "impact")
	}
	if from.Asset != to.Asset {
		out = append(out, "asset")
	}
	return out
}
