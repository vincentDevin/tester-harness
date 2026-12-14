package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/assets"
	"tester-harness/internal/attest"
	"tester-harness/internal/catalogue"
	"tester-harness/internal/events"
	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
)

// RoE statuses: one open draft, at most one signed version in force, and the
// signed versions it replaced.
const (
	RoEDraft      = "draft"
	RoESigned     = "signed"
	RoESuperseded = "superseded"
)

// Sign-off assurance levels, stated wherever a signed RoE is shown.
const (
	// AssuranceSigned is a verified signature by an enrolled operator key.
	AssuranceSigned = "signed"
	// AssuranceAttested is a typed name under the admin token, unsigned.
	AssuranceAttested = "attested"
)

// RoEDocument is one version of an engagement's Rules of Engagement.
type RoEDocument struct {
	ID           int64           `json:"id"`
	EngagementID int64           `json:"engagement_id"`
	Version      int             `json:"version"`
	Status       string          `json:"status"`
	Document     json.RawMessage `json:"document"`
	Narrative    string          `json:"narrative,omitempty"`
	ContentHash  string          `json:"content_hash,omitempty"`
	DraftedBy    string          `json:"drafted_by,omitempty"`
	SignedBy     string          `json:"signed_by,omitempty"`
	Attestation  string          `json:"attestation,omitempty"`
	SignedAt     *time.Time      `json:"signed_at,omitempty"`
	// SignoffID is the verified operator signature that put this version in
	// force; nil for a legacy attested sign-off. KeyID is its signing key.
	SignoffID *int64 `json:"signoff_id,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	// Assurance is AssuranceSigned or AssuranceAttested; empty for a draft.
	Assurance string    `json:"assurance,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RoEs stores Rules of Engagement and signs them.
type RoEs struct {
	pool      *Pool
	operators *Operators
	signoffs  *Signoffs
}

func NewRoEs(pool *Pool) *RoEs {
	if pool == nil {
		return nil
	}
	return &RoEs{pool: pool, operators: NewOperators(pool), signoffs: NewSignoffs(pool)}
}

var errRoEsUnconfigured = errors.New("rules of engagement store: postgres not configured")

const roeColumns = `id, engagement_id, version, status, document, narrative, content_hash,
	drafted_by, signed_by, attestation, signed_at, created_at, updated_at, signoff_id,
	COALESCE((SELECT so.key_id FROM harness.signoffs so WHERE so.id = roe_documents.signoff_id), '')`

func scanRoE(row pgx.Row) (RoEDocument, error) {
	var r RoEDocument
	err := row.Scan(&r.ID, &r.EngagementID, &r.Version, &r.Status, &r.Document, &r.Narrative,
		&r.ContentHash, &r.DraftedBy, &r.SignedBy, &r.Attestation, &r.SignedAt, &r.CreatedAt, &r.UpdatedAt,
		&r.SignoffID, &r.KeyID)
	switch {
	case r.Status == RoEDraft:
	case r.SignoffID != nil:
		r.Assurance = AssuranceSigned
	default:
		r.Assurance = AssuranceAttested
	}
	return r, err
}

// SaveDraft replaces the engagement's open draft, or opens one as the next
// version. The document is validated and stored in canonical form.
func (s *RoEs) SaveDraft(ctx context.Context, engagementID int64, document json.RawMessage, narrative, draftedBy string) (RoEDocument, error) {
	if s == nil {
		return RoEDocument{}, errRoEsUnconfigured
	}
	canon, err := canonicalDraft(document, narrative)
	if err != nil {
		return RoEDocument{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RoEDocument{}, fmt.Errorf("begin RoE draft: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := lockOpenEngagement(ctx, tx, engagementID); err != nil {
		return RoEDocument{}, err
	}
	out, err := saveDraft(ctx, tx, engagementID, canon, narrative, draftedBy)
	if err != nil {
		return RoEDocument{}, err
	}
	return out, tx.Commit(ctx)
}

// canonicalDraft validates a draft and returns its document in canonical form.
func canonicalDraft(document json.RawMessage, narrative string) (json.RawMessage, error) {
	doc, err := roe.Parse(document)
	if err != nil {
		return nil, err
	}
	if len(narrative) > roe.MaxNarrative {
		return nil, fmt.Errorf("%w: the narrative is longer than %d bytes", roe.ErrInvalid, roe.MaxNarrative)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	canon, err := roe.Canonical(raw)
	if err != nil {
		return nil, err
	}
	return canon, nil
}

// saveDraft replaces the engagement's open draft with the canonical document,
// or opens one as the next version, in tx.
func saveDraft(ctx context.Context, tx pgx.Tx, engagementID int64, canon json.RawMessage, narrative, draftedBy string) (RoEDocument, error) {
	out, err := scanRoE(tx.QueryRow(ctx, `
		UPDATE harness.roe_documents
		SET document = $2, narrative = $3, drafted_by = $4, updated_at = now()
		WHERE engagement_id = $1 AND status = 'draft'
		RETURNING `+roeColumns, engagementID, canon, narrative, draftedBy))
	if errors.Is(err, pgx.ErrNoRows) {
		out, err = scanRoE(tx.QueryRow(ctx, `
			INSERT INTO harness.roe_documents (engagement_id, version, document, narrative, drafted_by)
			VALUES ($1, COALESCE((SELECT max(version) FROM harness.roe_documents WHERE engagement_id = $1), 0) + 1, $2, $3, $4)
			RETURNING `+roeColumns, engagementID, canon, narrative, draftedBy))
	}
	if err != nil {
		return RoEDocument{}, fmt.Errorf("save RoE draft: %w", err)
	}
	return out, nil
}

// Draft returns the engagement's open draft.
func (s *RoEs) Draft(ctx context.Context, engagementID int64) (RoEDocument, error) {
	return s.one(ctx, `WHERE engagement_id = $1 AND status = 'draft'`, engagementID, "draft RoE for engagement")
}

// Current returns the signed RoE in force for the engagement.
func (s *RoEs) Current(ctx context.Context, engagementID int64) (RoEDocument, error) {
	return s.one(ctx, `WHERE engagement_id = $1 AND status = 'signed'`, engagementID, "signed RoE for engagement")
}

// PermitsDangerousClass checks the current operator-signed RoE against the bound version.
func (s *RoEs) PermitsDangerousClass(ctx context.Context, engagementID, roeID int64, class string) (bool, error) {
	current, err := s.Current(ctx, engagementID)
	if err != nil {
		return false, err
	}
	if current.ID != roeID || current.SignoffID == nil {
		return false, nil
	}
	doc, err := roe.Parse(current.Document)
	if err != nil {
		return false, err
	}
	hash, err := roe.ContentHash(engagementID, current.Version, current.Document, current.Narrative)
	if err != nil {
		return false, err
	}
	if hash != current.ContentHash {
		return false, fmt.Errorf("RoE %d document does not match its signed content hash", roeID)
	}
	return slices.Contains(doc.PermittedDangerousClasses, class), nil
}

func (s *RoEs) one(ctx context.Context, where string, arg int64, what string) (RoEDocument, error) {
	if s == nil {
		return RoEDocument{}, errRoEsUnconfigured
	}
	out, err := scanRoE(s.pool.QueryRow(ctx, `SELECT `+roeColumns+` FROM harness.roe_documents `+where, arg))
	if errors.Is(err, pgx.ErrNoRows) {
		return RoEDocument{}, fmt.Errorf("no %s %d: %w", what, arg, ErrNotFound)
	}
	if err != nil {
		return RoEDocument{}, fmt.Errorf("get %s %d: %w", what, arg, err)
	}
	return out, nil
}

// Versions returns every version of the engagement's RoE, newest first.
func (s *RoEs) Versions(ctx context.Context, engagementID int64) ([]RoEDocument, error) {
	if s == nil {
		return nil, errRoEsUnconfigured
	}
	return collect(ctx, s.pool, "list RoE versions", scanRoE, `SELECT `+roeColumns+` FROM harness.roe_documents
		WHERE engagement_id = $1 ORDER BY version DESC`, engagementID)
}

// SignRoEInput is an operator's sign-off on an engagement's open draft: a
// signed statement from PrepareSignoff, or the legacy typed name.
type SignRoEInput struct {
	EngagementID int64
	// Envelope is the operator's signed statement. When set, the signer and
	// the attestation come from the verified statement.
	Envelope *attest.Envelope
	// SignedBy and Attestation are the legacy attested sign-off.
	SignedBy    string
	Attestation string
	// RequireAuthorization refuses to sign unless an attested authorization
	// that covers the signing time is attached to the engagement.
	RequireAuthorization bool
	// RequireSignature refuses the legacy attested sign-off.
	RequireSignature bool
	// At is the signing time; zero means now.
	At time.Time
	// Audit builds the events that record the sign-off. They are written in
	// its transaction, so the sign-off does not happen if they cannot be.
	Audit func(SignedRoE) []events.ActivityEvent
}

// SignedRoE is the outcome of a sign-off.
type SignedRoE struct {
	RoE        RoEDocument
	Superseded *RoEDocument
	Engagement Engagement
	// Activated is true when signing moved the engagement from planned to in_progress.
	Activated bool
	// Rules is how many intercept rules the RoE installed.
	Rules int
	// Assets is how many asset classes the RoE installed; AssetsChanged is
	// whether signing changed the engagement's RoE-installed classes at all.
	Assets        int
	AssetsChanged bool
	// Campaign is how many ATT&CK techniques the RoE planned.
	Campaign int
	// Signoff is the stored operator signature; nil when attested.
	Signoff *Signoff
	// Audited are the events written with the sign-off, for the bus.
	Audited []events.ActivityEvent
}

// Sign freezes the engagement's open draft under its content hash and puts it
// in force, in one transaction: the previous signed version is superseded;
// the engagement takes the RoE's scope and opsec posture and, if it was
// planned, becomes in_progress; and the intercept rules installed by earlier
// versions are replaced by this version's. A signed statement is verified
// against the locked draft in the same transaction, so a draft edited after it
// was signed cannot be put in force.
func (s *RoEs) Sign(ctx context.Context, in SignRoEInput) (SignedRoE, error) {
	if s == nil {
		return SignedRoE{}, errRoEsUnconfigured
	}
	if in.Envelope == nil {
		if in.RequireSignature {
			return SignedRoE{}, fmt.Errorf("%w: the accountability floor requires an operator signature; sign the prepared statement with an enrolled operator key", ErrSignoffRefused)
		}
		in.SignedBy, in.Attestation = strings.TrimSpace(in.SignedBy), strings.TrimSpace(in.Attestation)
		if in.SignedBy == "" || in.Attestation == "" {
			return SignedRoE{}, fmt.Errorf("%w: signing needs the signer and an attestation", roe.ErrInvalid)
		}
	}
	if in.At.IsZero() {
		in.At = time.Now()
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return SignedRoE{}, fmt.Errorf("begin RoE sign-off: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	eng, err := lockOpenEngagement(ctx, tx, in.EngagementID)
	if err != nil {
		return SignedRoE{}, err
	}
	if in.RequireAuthorization {
		if err := authorizationInForce(ctx, tx, eng, in.At); err != nil {
			return SignedRoE{}, err
		}
	}
	draft, doc, hash, err := loadDraftToSign(ctx, tx, in.EngagementID)
	if err != nil {
		return SignedRoE{}, err
	}
	if err := roeWithinAuthorization(ctx, tx, eng, doc, in.RequireAuthorization); err != nil {
		return SignedRoE{}, err
	}
	if err := exploitsInCatalogue(ctx, tx, doc.Exploits); err != nil {
		return SignedRoE{}, err
	}

	out := SignedRoE{Activated: eng.status == EngagementPlanned}
	var signer *int64
	if in.Envelope != nil {
		authSHA, err := authorizationDigest(ctx, tx, eng)
		if err != nil {
			return SignedRoE{}, err
		}
		want := RoESubject{RoEID: draft.ID, Version: draft.Version, ContentHash: hash, AuthorizationSHA256: authSHA}
		v, err := verifySignoff(ctx, tx, *in.Envelope, SignoffKindRoE, in.EngagementID, want, in.At)
		if err != nil {
			return SignedRoE{}, err
		}
		row, err := v.input(*in.Envelope)
		if err != nil {
			return SignedRoE{}, err
		}
		sf, err := s.signoffs.Insert(ctx, tx, row)
		if err != nil {
			return SignedRoE{}, err
		}
		out.Signoff = &sf
		in.SignedBy, in.Attestation = v.operator.Handle, strings.TrimSpace(v.statement.Attestation)
		signer = &v.operator.ID
	}
	if err := approvalsSignable(ctx, tx, doc, signer); err != nil {
		return SignedRoE{}, err
	}
	prev, err := scanRoE(tx.QueryRow(ctx, `UPDATE harness.roe_documents SET status = 'superseded', updated_at = now()
		WHERE engagement_id = $1 AND status = 'signed' RETURNING `+roeColumns, in.EngagementID))
	switch {
	case err == nil:
		out.Superseded = &prev
	case !errors.Is(err, pgx.ErrNoRows):
		return SignedRoE{}, fmt.Errorf("supersede RoE: %w", err)
	}
	if out.RoE, err = scanRoE(tx.QueryRow(ctx, `UPDATE harness.roe_documents
		SET status = 'signed', content_hash = $2, signed_by = $3, attestation = $4, signed_at = $5, signoff_id = $6, updated_at = now()
		WHERE id = $1 RETURNING `+roeColumns, draft.ID, hash, in.SignedBy, in.Attestation, in.At, signoffID(out.Signoff))); err != nil {
		return SignedRoE{}, fmt.Errorf("sign RoE: %w", err)
	}

	if _, err := tx.Exec(ctx, `UPDATE harness.engagements
		SET scope = $2, opsec = CASE WHEN $3 = '' THEN opsec ELSE $3 END, current_roe_id = $4,
		    status = CASE WHEN status = 'planned' THEN 'in_progress' ELSE status END
		WHERE id = $1`, in.EngagementID, nullJSON(doc.Scope), normalizeOpsec(doc.Opsec), out.RoE.ID); err != nil {
		return SignedRoE{}, fmt.Errorf("apply RoE to engagement: %w", err)
	}
	if out.Rules, err = replaceRoERules(ctx, tx, in.EngagementID, out.RoE.ID, doc.Rules(in.EngagementID, out.RoE.ID, draft.Version)); err != nil {
		return SignedRoE{}, err
	}
	if out.AssetsChanged, err = replaceRoEAssets(ctx, tx, in.EngagementID, out.RoE.ID, doc.Assets); err != nil {
		return SignedRoE{}, err
	}
	out.Assets = len(doc.Assets)
	plan := doc.PlannedCampaign()
	if err := replaceRoECampaign(ctx, tx, in.EngagementID, out.RoE.ID, plan); err != nil {
		return SignedRoE{}, err
	}
	out.Campaign = len(plan)
	if err := scanEngagement(tx.QueryRow(ctx, `SELECT `+engagementSelectColumns+` FROM harness.engagements e
		LEFT JOIN harness.targets t ON t.id = e.target_id WHERE e.id = $1`, in.EngagementID), &out.Engagement); err != nil {
		return SignedRoE{}, fmt.Errorf("reload engagement: %w", err)
	}
	if in.Audit != nil {
		if out.Audited, err = recordAudit(ctx, tx, in.Audit(out)); err != nil {
			return SignedRoE{}, err
		}
	}
	return out, tx.Commit(ctx)
}

// loadDraftToSign locks the engagement's open draft and returns it, its
// parsed document and the content hash it would be signed under.
func loadDraftToSign(ctx context.Context, tx pgx.Tx, engagementID int64) (RoEDocument, roe.Document, string, error) {
	draft, err := scanRoE(tx.QueryRow(ctx, `SELECT `+roeColumns+` FROM harness.roe_documents
		WHERE engagement_id = $1 AND status = 'draft' FOR UPDATE`, engagementID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RoEDocument{}, roe.Document{}, "", fmt.Errorf("engagement %d has no draft RoE to sign: %w", engagementID, ErrNotFound)
	}
	if err != nil {
		return RoEDocument{}, roe.Document{}, "", fmt.Errorf("load RoE draft: %w", err)
	}
	doc, err := roe.Parse(draft.Document)
	if err != nil {
		return RoEDocument{}, roe.Document{}, "", err
	}
	if err := doc.ReadyToSign(); err != nil {
		return RoEDocument{}, roe.Document{}, "", err
	}
	hash, err := roe.ContentHash(engagementID, draft.Version, draft.Document, draft.Narrative)
	if err != nil {
		return RoEDocument{}, roe.Document{}, "", err
	}
	return draft, doc, hash, nil
}

func signoffID(sf *Signoff) *int64 {
	if sf == nil {
		return nil
	}
	return &sf.ID
}

type lockedEngagement struct {
	status          string
	authorizationID *int64
}

// lockOpenEngagement locks an engagement that is not finished, serialising
// drafting and signing on it.
func lockOpenEngagement(ctx context.Context, tx pgx.Tx, id int64) (lockedEngagement, error) {
	var e lockedEngagement
	err := tx.QueryRow(ctx, `SELECT status, authorization_id FROM harness.engagements WHERE id = $1 FOR UPDATE`, id).
		Scan(&e.status, &e.authorizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return e, fmt.Errorf("lock engagement %d: %w", id, err)
	}
	if e.status != EngagementPlanned && e.status != EngagementInProgress {
		return e, fmt.Errorf("engagement %d %w (status %s)", id, ErrEngagementFinished, e.status)
	}
	return e, nil
}

func authorizationInForce(ctx context.Context, tx pgx.Tx, eng lockedEngagement, at time.Time) error {
	if eng.authorizationID == nil {
		return fmt.Errorf("%w: attach the signed client authorization to the engagement before signing (enforced by the accountability floor)", roe.ErrInvalid)
	}
	auth, err := loadAuthorization(ctx, tx, *eng.authorizationID)
	if err != nil {
		return err
	}
	if ok, why := auth.CoversAt(at); !ok {
		return fmt.Errorf("%w: %s", roe.ErrInvalid, why)
	}
	return nil
}

// replaceRoEAssets swaps the engagement's RoE-installed asset classes for
// classes and reports whether that changed any. The operator's own stay.
func replaceRoEAssets(ctx context.Context, tx pgx.Tx, engagementID, roeID int64, classes []assets.Class) (bool, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM harness.asset_classes
		WHERE engagement_id = $1 AND created_by LIKE 'roe:%'`, engagementID)
	if err != nil {
		return false, fmt.Errorf("remove earlier RoE asset classes: %w", err)
	}
	if err := insertClasses(ctx, tx, &engagementID, nil, classes, roe.CreatedBy(roeID)); err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0 || len(classes) > 0, nil
}

// exploitsInCatalogue refuses a plan naming a module the catalogue does not
// have: signing puts the plan in force, so every exploit in it must exist.
func exploitsInCatalogue(ctx context.Context, tx pgx.Tx, plan []roe.ExploitPlan) error {
	for i, e := range plan {
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM harness.exploit_catalogue
			WHERE catalogue = $1 AND module = $2)`, catalogue.SourceMetasploit, strings.TrimSpace(e.Technique)).Scan(&found); err != nil {
			return fmt.Errorf("check planned exploit %q: %w", e.Technique, err)
		}
		if !found {
			return fmt.Errorf("%w: exploits[%d]: %q is not in the exploit catalogue", roe.ErrInvalid, i, e.Technique)
		}
	}
	return nil
}

// PlannedExploit is an exploit the signed Rules of Engagement plan, and how
// many of its attempts the engagement has executed.
type PlannedExploit struct {
	roe.ExploitPlan
	Used int `json:"used"`
}

// ExploitPlan is the exploit plan of the Rules of Engagement in force, each
// with its executed attempts counted across the engagement (a re-signed RoE
// does not reset them); nil when none is in force or it plans no exploits.
func (s *RoEs) ExploitPlan(ctx context.Context, engagementID int64) ([]PlannedExploit, error) {
	if s == nil {
		return nil, errRoEsUnconfigured
	}
	cur, err := s.Current(ctx, engagementID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := roe.Parse(cur.Document)
	if err != nil || len(doc.Exploits) == 0 {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT technique, count(*) FROM harness.exploit_attempts
		WHERE engagement_id = $1 AND mode = $2 AND outcome <> $3 GROUP BY technique`,
		engagementID, AttemptModeExecuted, OutcomeRefused)
	if err != nil {
		return nil, fmt.Errorf("count exploit attempts: %w", err)
	}
	used := map[string]int{}
	for rows.Next() {
		var (
			t string
			n int
		)
		if err := rows.Scan(&t, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("count exploit attempts: %w", err)
		}
		used[t] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count exploit attempts: %w", err)
	}
	out := make([]PlannedExploit, len(doc.Exploits))
	for i, e := range doc.Exploits {
		out[i] = PlannedExploit{ExploitPlan: e, Used: used[strings.TrimSpace(e.Technique)]}
	}
	return out, nil
}

// replaceRoECampaign swaps the engagement's RoE-installed campaign for plan.
// A technique the operator listed before passes to the RoE.
func replaceRoECampaign(ctx context.Context, tx pgx.Tx, engagementID, roeID int64, plan []roe.CampaignEntry) error {
	if _, err := tx.Exec(ctx, `DELETE FROM harness.campaign_techniques
		WHERE engagement_id = $1 AND added_by LIKE 'roe:%'`, engagementID); err != nil {
		return fmt.Errorf("remove earlier RoE campaign: %w", err)
	}
	for _, c := range plan {
		if _, err := tx.Exec(ctx, `INSERT INTO harness.campaign_techniques
			(engagement_id, attck_technique_id, rationale, added_by) VALUES ($1, $2, $3, $4)
			ON CONFLICT (engagement_id, attck_technique_id) DO UPDATE
			SET rationale = EXCLUDED.rationale, added_by = EXCLUDED.added_by`,
			engagementID, c.Technique, c.Rationale, roe.CreatedBy(roeID)); err != nil {
			return fmt.Errorf("install RoE campaign technique %s: %w", c.Technique, err)
		}
	}
	return nil
}

// replaceRoERules swaps the engagement's RoE-installed intercept rules for
// rules and returns how many were installed.
func replaceRoERules(ctx context.Context, tx pgx.Tx, engagementID, roeID int64, rules []intercept.Rule) (int, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM harness.intercept_rules
		WHERE engagement_id = $1 AND created_by LIKE 'roe:%'`, engagementID); err != nil {
		return 0, fmt.Errorf("remove earlier RoE rules: %w", err)
	}
	for _, r := range rules {
		if _, err := tx.Exec(ctx, `INSERT INTO harness.intercept_rules
			(name, enabled, priority, engagement_id, match_type, pattern, action, reason, created_by)
			VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8)`,
			r.Name, r.Priority, engagementID, string(r.MatchType), r.Pattern, string(r.Action), r.Reason, roe.CreatedBy(roeID)); err != nil {
			return 0, fmt.Errorf("install RoE rule: %w", err)
		}
	}
	return len(rules), nil
}
