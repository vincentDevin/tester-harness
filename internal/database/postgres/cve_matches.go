package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/cve"
	"tester-harness/internal/svcprint"
	"tester-harness/internal/vercmp"
)

// CVEMatches correlates an engagement's discovered services with CVE data
// and keeps the matches. It reads stored data only.
type CVEMatches struct{ pool *Pool }

// NewCVEMatches returns the store over pool, or nil without one.
func NewCVEMatches(pool *Pool) *CVEMatches {
	if pool == nil {
		return nil
	}
	return &CVEMatches{pool: pool}
}

// Correlate matches the engagement's discovered services against imported
// CVE data and the engagement's own assertions, and keeps the matches; it
// returns how many it holds.
func (c *CVEMatches) Correlate(ctx context.Context, engagementID int64) (int, error) {
	if c == nil {
		return 0, errors.New("cve matches store: postgres not configured")
	}
	services, err := c.services(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	var products []string
	for _, s := range services {
		if s.Print.Product != "" && !slices.Contains(products, s.Print.Product) {
			products = append(products, s.Print.Product)
		}
	}
	var claims []cve.Claim
	if len(products) > 0 {
		if claims, err = c.claims(ctx, engagementID, products); err != nil {
			return 0, err
		}
	}
	return c.record(ctx, engagementID, cve.Correlate(services, claims))
}

// services reads the engagement's services, each product read again from
// its banner.
func (c *CVEMatches) services(ctx context.Context, engagementID int64) ([]cve.Service, error) {
	return collect(ctx, c.pool, "read services", func(row pgx.Row) (cve.Service, error) {
		var s cve.Service
		var version, banner string
		if err := row.Scan(&s.ID, &version, &banner); err != nil {
			return s, err
		}
		s.Print, _ = svcprint.Normalize(version, banner)
		return s, nil
	}, `SELECT s.id, s.version, s.banner FROM harness.discovered_services s
		JOIN harness.discovered_hosts h ON h.id = s.host_id WHERE h.engagement_id = $1 ORDER BY s.id`, engagementID)
}

// claims reads what imported records, and the engagement's assertions, say
// about the products.
func (c *CVEMatches) claims(ctx context.Context, engagementID int64, products []string) ([]cve.Claim, error) {
	return collect(ctx, c.pool, "read cve claims", func(row pgx.Row) (cl cve.Claim, err error) {
		err = row.Scan(&cl.CVE, &cl.Source, &cl.Product, &cl.Ecosystem, &cl.Constraint)
		return cl, err
	}, `
		SELECT cve_id, source, canonical, ecosystem, constraint_text FROM harness.cve_affected WHERE canonical = ANY($2)
		UNION ALL
		SELECT cve_id, 'assertion', canonical, '', constraint_text FROM harness.cve_assertions
		 WHERE engagement_id = $1 AND canonical = ANY($2)
		ORDER BY 1, 2`, engagementID, products)
}

// record keeps the matches, in one transaction: each is stored or
// refreshed, keeping its status, and an open match that no longer holds is
// dropped.
func (c *CVEMatches) record(ctx context.Context, engagementID int64, matches []cve.Match) (int, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin cve correlation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	cves, services := make([]string, 0, len(matches)), make([]int64, 0, len(matches))
	for _, m := range matches {
		basis, err := json.Marshal(m.Basis)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO harness.cve_matches (engagement_id, cve_id, service_id, confidence, basis)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (engagement_id, cve_id, service_id) DO UPDATE SET confidence = EXCLUDED.confidence, basis = EXCLUDED.basis,
				matched_at = CASE WHEN cve_matches.confidence = EXCLUDED.confidence THEN cve_matches.matched_at ELSE now() END`,
			engagementID, m.CVE, m.ServiceID, m.Confidence, basis); err != nil {
			return 0, fmt.Errorf("record match %s: %w", m.CVE, err)
		}
		cves, services = append(cves, m.CVE), append(services, m.ServiceID)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM harness.cve_matches m WHERE m.engagement_id = $1 AND m.status = 'open'
		   AND NOT EXISTS (SELECT 1 FROM unnest($2::text[], $3::bigint[]) AS k(cve_id, service_id)
		                    WHERE k.cve_id = m.cve_id AND k.service_id = m.service_id)`,
		engagementID, cves, services); err != nil {
		return 0, fmt.Errorf("drop stale matches: %w", err)
	}
	return len(matches), tx.Commit(ctx)
}

// OpenEngagements lists the engagements an import correlates: planned and
// in progress.
func (c *CVEMatches) OpenEngagements(ctx context.Context) ([]int64, error) {
	if c == nil {
		return nil, errors.New("cve matches store: postgres not configured")
	}
	return collect(ctx, c.pool, "list open engagements", func(r pgx.Row) (id int64, err error) {
		err = r.Scan(&id)
		return id, err
	}, `SELECT id FROM harness.engagements WHERE status IN ('planned', 'in_progress') ORDER BY id`)
}

// CVEMatch is a match as it is shown: the CVE, the service it may touch,
// how far it goes and why, and its triage.
type CVEMatch struct {
	ID             int64           `json:"id"`
	EngagementID   int64           `json:"engagement_id"`
	CVE            string          `json:"cve_id"`
	Summary        string          `json:"summary,omitempty"`
	ServiceID      int64           `json:"service_id"`
	Address        string          `json:"address"`
	Port           int             `json:"port"`
	Proto          string          `json:"proto"`
	Product        string          `json:"product,omitempty"`
	ProductVersion string          `json:"product_version,omitempty"`
	Confidence     string          `json:"confidence"`
	Basis          json.RawMessage `json:"basis"`
	Status         string          `json:"status"`
	MatchedAt      time.Time       `json:"matched_at"`
	// KEV and EPSS are what exploitation snapshots say of the CVE.
	KEV  bool     `json:"kev"`
	EPSS *float64 `json:"epss,omitempty"`
	// FindingID is the finding a promoted match became; DecidedBy and
	// DecisionNote are the operator's triage.
	FindingID    *int64 `json:"finding_id,omitempty"`
	DecidedBy    string `json:"decided_by,omitempty"`
	DecisionNote string `json:"decision_note,omitempty"`
}

// ListCVEMatches narrows an engagement's matches. MinConfidence defaults to
// product_only: a version out of range is a check, not a hit.
type ListCVEMatches struct {
	CVE           string
	MinConfidence string
	Limit         int
	// Promoted keeps the matches promoted to a finding.
	Promoted bool
}

// ErrConfidence is a confidence that is not one of the three.
var ErrConfidence = errors.New("confidence is version_in_range, product_only or version_out_of_range")

var confidenceRank = map[string]int{cve.VersionOutOfRange: 0, cve.ProductOnly: 1, cve.VersionInRange: 2}

// List returns the engagement's matches, strongest first.
func (c *CVEMatches) List(ctx context.Context, engagementID int64, in ListCVEMatches) ([]CVEMatch, error) {
	if c == nil {
		return nil, errors.New("cve matches store: postgres not configured")
	}
	if in.MinConfidence == "" {
		in.MinConfidence = cve.ProductOnly
	}
	floor, ok := confidenceRank[in.MinConfidence]
	if !ok {
		return nil, ErrConfidence
	}
	var allowed []string
	for name, r := range confidenceRank {
		if r >= floor {
			allowed = append(allowed, name)
		}
	}
	if in.Limit <= 0 || in.Limit > 500 {
		in.Limit = 500
	}
	return collect(ctx, c.pool, "list cve matches", scanCVEMatch, `SELECT `+cveMatchColumns+cveMatchFrom+`
		WHERE m.engagement_id = $1 AND m.confidence = ANY($2) AND ($3 = '' OR m.cve_id = $3)
		  AND (NOT $5 OR m.finding_id IS NOT NULL)
		ORDER BY CASE m.confidence WHEN 'version_in_range' THEN 0 WHEN 'product_only' THEN 1 ELSE 2 END,
		         COALESCE(x.kev, false) DESC, m.cve_id DESC, h.address, s.port
		LIMIT $4`, engagementID, allowed, in.CVE, in.Limit, in.Promoted)
}

const (
	cveMatchColumns = `m.id, m.engagement_id, m.cve_id, COALESCE(r.summary, ''), m.service_id, h.address, s.port, s.proto,
		s.product, s.product_version, m.confidence, m.basis, m.status, m.matched_at, COALESCE(x.kev, false), x.epss::float8,
		m.finding_id, m.decided_by, m.decision_note`
	cveMatchFrom = `
		FROM harness.cve_matches m
		JOIN harness.discovered_services s ON s.id = m.service_id
		JOIN harness.discovered_hosts h ON h.id = s.host_id
		LEFT JOIN harness.cve_records r ON r.id = m.cve_id
		LEFT JOIN harness.exploit_intel x ON x.cve_id = m.cve_id`
)

func scanCVEMatch(row pgx.Row) (CVEMatch, error) {
	var m CVEMatch
	err := row.Scan(&m.ID, &m.EngagementID, &m.CVE, &m.Summary, &m.ServiceID, &m.Address, &m.Port, &m.Proto,
		&m.Product, &m.ProductVersion, &m.Confidence, &m.Basis, &m.Status, &m.MatchedAt, &m.KEV, &m.EPSS,
		&m.FindingID, &m.DecidedBy, &m.DecisionNote)
	return m, err
}

// Get returns one of the engagement's matches.
func (c *CVEMatches) Get(ctx context.Context, engagementID, id int64) (CVEMatch, error) {
	if c == nil {
		return CVEMatch{}, errors.New("cve matches store: postgres not configured")
	}
	m, err := scanCVEMatch(c.pool.QueryRow(ctx, `SELECT `+cveMatchColumns+cveMatchFrom+` WHERE m.engagement_id = $1 AND m.id = $2`, engagementID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return CVEMatch{}, ErrNotFound
	}
	if err != nil {
		return CVEMatch{}, fmt.Errorf("read cve match: %w", err)
	}
	return m, nil
}

// ErrMatchTriaged is a triage of a match that was already triaged.
var ErrMatchTriaged = errors.New("the match was already dismissed or promoted")

// Dismiss sets an open match aside, with who decided and why; a
// re-correlation keeps it set aside.
func (c *CVEMatches) Dismiss(ctx context.Context, engagementID, id int64, by, note string) (CVEMatch, error) {
	if c == nil {
		return CVEMatch{}, errors.New("cve matches store: postgres not configured")
	}
	if err := c.decide(ctx, engagementID, id, "dismissed", by, note, nil); err != nil {
		return CVEMatch{}, err
	}
	return c.Get(ctx, engagementID, id)
}

// Promote makes an open match a finding of its engagement: its title names
// the CVE, so the priority engine reads what is known about it, and its
// severity is the highest score a source gives (medium without one). A
// promotion repeated after a failure finds the same finding by its
// fingerprint.
func (c *CVEMatches) Promote(ctx context.Context, engagementID, id int64, by string) (CVEMatch, error) {
	if c == nil {
		return CVEMatch{}, errors.New("cve matches store: postgres not configured")
	}
	m, err := c.Get(ctx, engagementID, id)
	if err != nil {
		return CVEMatch{}, err
	}
	if m.Status != "open" {
		return CVEMatch{}, ErrMatchTriaged
	}
	engs := NewEngagements(c.pool)
	eng, err := engs.Get(ctx, engagementID)
	if err != nil {
		return CVEMatch{}, err
	}
	in := RecordFindingInput{EngagementID: engagementID, TargetID: eng.TargetID, Severity: "MEDIUM",
		Title:       fmt.Sprintf("%s may affect %s %s on %s:%d/%s", m.CVE, m.Product, m.ProductVersion, m.Address, m.Port, m.Proto),
		Fingerprint: fmt.Sprintf("cve:%s:%s:%d/%s", m.CVE, m.Address, m.Port, m.Proto),
		Evidence: map[string]any{"target": m.Address, "cve_id": m.CVE, "service_id": m.ServiceID, "confidence": m.Confidence,
			"basis": m.Basis, "summary": m.Summary, "promoted_by": by},
	}
	var score *float64
	var vector string
	switch err := c.pool.QueryRow(ctx, `SELECT score::float8, vector FROM harness.cve_severities WHERE cve_id = $1 AND score IS NOT NULL
		ORDER BY score DESC, kind LIMIT 1`, m.CVE).Scan(&score, &vector); {
	case err == nil:
		in.Severity, in.CVSSScore = severityOf(*score), score
		if strings.HasPrefix(vector, "CVSS:3") {
			in.CVSSVector = vector
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return CVEMatch{}, fmt.Errorf("read the cve's severity: %w", err)
	}
	findingID, _, err := engs.RecordFinding(ctx, in)
	if err != nil {
		return CVEMatch{}, err
	}
	if err := c.decide(ctx, engagementID, id, "promoted", by, "", &findingID); err != nil {
		return CVEMatch{}, err
	}
	return c.Get(ctx, engagementID, id)
}

func (c *CVEMatches) decide(ctx context.Context, engagementID, id int64, status, by, note string, findingID *int64) error {
	tag, err := c.pool.Exec(ctx, `UPDATE harness.cve_matches SET status = $3, decided_by = $4, decision_note = $5, finding_id = $6, decided_at = now()
		WHERE engagement_id = $1 AND id = $2 AND status = 'open'`, engagementID, id, status, by, note, findingID)
	if err != nil {
		return fmt.Errorf("triage cve match: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := c.Get(ctx, engagementID, id); err != nil {
			return err
		}
		return ErrMatchTriaged
	}
	return nil
}

// severityOf is a CVSS score's qualitative rating.
func severityOf(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return "INFO"
}

// CVEAssertion is an agent's statement of what a CVE affects, for its
// engagement.
type CVEAssertion struct {
	EngagementID int64
	CVE          string
	Vendor       string
	Product      string
	Constraint   string
	Reference    string
	AssertedBy   string
}

// ErrUnknownProduct is an assertion about a product correlation cannot
// recognise on a service.
var ErrUnknownProduct = errors.New("the product is not one a discovered service's banner can be matched to")

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Assert keeps an assertion for its engagement, replacing the same agent
// statement about the same CVE and product. It never touches imported data.
func (c *CVEMatches) Assert(ctx context.Context, a CVEAssertion) error {
	if c == nil {
		return errors.New("cve matches store: postgres not configured")
	}
	if !cveIDPattern.MatchString(a.CVE) {
		return fmt.Errorf("%q is not a CVE id", a.CVE)
	}
	canonical := svcprint.Canonical(a.Vendor, a.Product)
	if canonical == "" {
		return ErrUnknownProduct
	}
	r, err := vercmp.ParseConstraint(a.Constraint)
	if err != nil {
		return err
	}
	if _, err := c.pool.Exec(ctx, `
		INSERT INTO harness.cve_assertions (engagement_id, cve_id, vendor, product, canonical, constraint_text, reference, asserted_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (engagement_id, cve_id, canonical) DO UPDATE SET vendor = EXCLUDED.vendor, product = EXCLUDED.product,
			constraint_text = EXCLUDED.constraint_text, reference = EXCLUDED.reference, asserted_by = EXCLUDED.asserted_by, created_at = now()`,
		a.EngagementID, a.CVE, a.Vendor, a.Product, canonical, r.String(), a.Reference, a.AssertedBy); err != nil {
		return fmt.Errorf("store assertion: %w", err)
	}
	return nil
}
