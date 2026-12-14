package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// DetectionPacks stores imported detection-rule corpora: a pack's identity and
// counts, and its rules indexed by ATT&CK technique and format. Rule bodies are
// third-party content, kept in the database and never in the repository.
type DetectionPacks struct {
	pool *Pool
}

func NewDetectionPacks(pool *Pool) *DetectionPacks {
	if pool == nil {
		return nil
	}
	return &DetectionPacks{pool: pool}
}

// DetectionPack is one imported pack.
type DetectionPack struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Version       string    `json:"version,omitempty"`
	License       string    `json:"license,omitempty"`
	Source        string    `json:"source,omitempty"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	ATTCKVersion  string    `json:"attck_version,omitempty"`
	RuleCount     int       `json:"rule_count"`
	SkippedCount  int       `json:"skipped_count"`
	ImportedBy    string    `json:"imported_by,omitempty"`
	ImportedAt    time.Time `json:"imported_at"`
}

// DetectionRule is one stored rule, attributed to its pack.
type DetectionRule struct {
	ID                int64             `json:"id"`
	PackID            int64             `json:"pack_id"`
	RuleUID           string            `json:"rule_uid"`
	Format            string            `json:"format"`
	Title             string            `json:"title,omitempty"`
	Level             string            `json:"level,omitempty"`
	Status            string            `json:"status,omitempty"`
	LogSource         map[string]string `json:"logsource,omitempty"`
	Techniques        []string          `json:"techniques"`
	UnknownTechniques []string          `json:"unknown_techniques"`
	BodySHA256        string            `json:"body_sha256"`
	Path              string            `json:"path,omitempty"`
	Evaluable         bool              `json:"evaluable"`
	ParseNote         string            `json:"parse_note,omitempty"`
}

// ImportRuleInput is one parsed rule to persist.
type ImportRuleInput struct {
	RuleUID           string
	Format            string
	Title             string
	Level             string
	Status            string
	LogSource         map[string]string
	Techniques        []string
	UnknownTechniques []string
	Body              string
	BodySHA256        string
	Path              string
	Evaluable         bool
	ParseNote         string
}

// ImportPackInput is a parsed pack and its rules to persist together.
type ImportPackInput struct {
	Name          string
	Version       string
	License       string
	Source        string
	ArchiveSHA256 string
	ATTCKVersion  string
	SkippedCount  int
	ImportedBy    string
	Rules         []ImportRuleInput
}

// RuleFilter narrows a rule listing.
type RuleFilter struct {
	Technique string // an ATT&CK id the rule is tagged with
	Format    string
	PackID    int64
	Query     string // case-insensitive substring of the title
	Limit     int
}

const packColumns = `id, name, version, license, source, archive_sha256, attck_version,
	rule_count, skipped_count, imported_by, imported_at`

const ruleColumns = `id, pack_id, rule_uid, format, title, level, status,
	logsource, techniques, unknown_techniques, body_sha256, path, evaluable, parse_note`

// Import persists a pack and all its rules in one transaction. rule_count is
// derived from the rules given.
func (s *DetectionPacks) Import(ctx context.Context, in ImportPackInput) (DetectionPack, error) {
	if s == nil {
		return DetectionPack{}, errors.New("detection packs store: postgres not configured")
	}
	if strings.TrimSpace(in.Name) == "" {
		return DetectionPack{}, errors.New("detection pack: name is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return DetectionPack{}, fmt.Errorf("import detection pack: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	pack, err := scanPack(tx.QueryRow(ctx, `
		INSERT INTO harness.detection_packs
			(name, version, license, source, archive_sha256, attck_version, rule_count, skipped_count, imported_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING `+packColumns,
		strings.TrimSpace(in.Name), in.Version, in.License, in.Source, in.ArchiveSHA256,
		in.ATTCKVersion, len(in.Rules), in.SkippedCount, in.ImportedBy))
	if err != nil {
		return DetectionPack{}, fmt.Errorf("import detection pack: %w", err)
	}

	for _, r := range in.Rules {
		ls, err := json.Marshal(nonNilMap(r.LogSource))
		if err != nil {
			return DetectionPack{}, fmt.Errorf("import detection pack: logsource: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO harness.detection_rules
				(pack_id, rule_uid, format, title, level, status, logsource,
				 techniques, unknown_techniques, body, body_sha256, path, evaluable, parse_note)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
			ON CONFLICT (pack_id, format, rule_uid) DO NOTHING`,
			pack.ID, r.RuleUID, r.Format, r.Title, r.Level, r.Status, ls,
			nonNilSlice(r.Techniques), nonNilSlice(r.UnknownTechniques),
			r.Body, r.BodySHA256, r.Path, r.Evaluable, r.ParseNote); err != nil {
			return DetectionPack{}, fmt.Errorf("import detection rule %q: %w", r.RuleUID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return DetectionPack{}, fmt.Errorf("import detection pack: commit: %w", err)
	}
	return pack, nil
}

// ListPacks returns imported packs, newest first.
func (s *DetectionPacks) ListPacks(ctx context.Context, limit int) ([]DetectionPack, error) {
	if s == nil {
		return nil, errors.New("detection packs store: postgres not configured")
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	return collect(ctx, s.pool, "list detection packs", scanPack, `
		SELECT `+packColumns+`
		FROM harness.detection_packs
		ORDER BY imported_at DESC, id DESC
		LIMIT $1`, limit)
}

// ListRules returns rules matching the filter: a tagged technique, a format, a
// pack, and/or a title substring. Rule bodies are not returned by the listing.
func (s *DetectionPacks) ListRules(ctx context.Context, f RuleFilter) ([]DetectionRule, error) {
	if s == nil {
		return nil, errors.New("detection packs store: postgres not configured")
	}
	limit := f.Limit
	if limit <= 0 || limit > 2000 {
		limit = 500
	}

	var (
		conds []string
		args  []any
	)
	add := func(cond string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if t := strings.TrimSpace(f.Technique); t != "" {
		add("$%d = ANY(techniques)", strings.ToUpper(t))
	}
	if ft := strings.TrimSpace(f.Format); ft != "" {
		add("format = $%d", strings.ToLower(ft))
	}
	if f.PackID > 0 {
		add("pack_id = $%d", f.PackID)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		add("title ILIKE '%%' || $%d || '%%'", q)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	return collect(ctx, s.pool, "list detection rules", scanRule, `
		SELECT `+ruleColumns+`
		FROM harness.detection_rules
		`+where+`
		ORDER BY id DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
}

// TechniqueCoverage is how many imported rules are tagged with a technique and
// in which formats.
type TechniqueCoverage struct {
	RuleCount int      `json:"rule_count"`
	Formats   []string `json:"formats"`
}

// TechniqueCoverage aggregates, across every imported pack, the rules tagged
// with each ATT&CK technique. An empty map means no pack has been imported, so
// a caller can fall back to another coverage source.
func (s *DetectionPacks) TechniqueCoverage(ctx context.Context) (map[string]TechniqueCoverage, error) {
	if s == nil {
		return nil, errors.New("detection packs store: postgres not configured")
	}
	rows, err := s.pool.Query(ctx, `
		SELECT technique, count(*)::int, array_agg(DISTINCT format ORDER BY format)
		FROM harness.detection_rules, unnest(techniques) AS technique
		GROUP BY technique`)
	if err != nil {
		return nil, fmt.Errorf("technique coverage: %w", err)
	}
	defer rows.Close()
	out := map[string]TechniqueCoverage{}
	for rows.Next() {
		var (
			tech    string
			n       int
			formats []string
		)
		if err := rows.Scan(&tech, &n, &formats); err != nil {
			return nil, fmt.Errorf("technique coverage: %w", err)
		}
		out[tech] = TechniqueCoverage{RuleCount: n, Formats: formats}
	}
	return out, rows.Err()
}

// EvaluableRule is a Sigma rule with its body, for the evaluated detection
// source to compile and run.
type EvaluableRule struct {
	RuleUID    string
	Title      string
	Techniques []string
	Body       string
}

// EvaluableRules returns the imported Sigma rules the evaluator can run,
// optionally narrowed to those tagged with a technique. Only these carry the
// body, which is third-party content run only through the Sigma-subset engine.
func (s *DetectionPacks) EvaluableRules(ctx context.Context, technique string) ([]EvaluableRule, error) {
	if s == nil {
		return nil, errors.New("detection packs store: postgres not configured")
	}
	q := `SELECT rule_uid, title, techniques, body
		FROM harness.detection_rules
		WHERE format = 'sigma' AND evaluable = true`
	var args []any
	if t := strings.TrimSpace(technique); t != "" {
		q += ` AND $1 = ANY(techniques)`
		args = append(args, strings.ToUpper(t))
	}
	q += ` ORDER BY id`
	return collect(ctx, s.pool, "list evaluable rules", func(row pgx.Row) (EvaluableRule, error) {
		var r EvaluableRule
		if err := row.Scan(&r.RuleUID, &r.Title, &r.Techniques, &r.Body); err != nil {
			return EvaluableRule{}, err
		}
		if r.Techniques == nil {
			r.Techniques = []string{}
		}
		return r, nil
	}, q, args...)
}

func scanPack(row pgx.Row) (DetectionPack, error) {
	var p DetectionPack
	err := row.Scan(&p.ID, &p.Name, &p.Version, &p.License, &p.Source, &p.ArchiveSHA256,
		&p.ATTCKVersion, &p.RuleCount, &p.SkippedCount, &p.ImportedBy, &p.ImportedAt)
	if err != nil {
		return DetectionPack{}, err
	}
	return p, nil
}

func scanRule(row pgx.Row) (DetectionRule, error) {
	var (
		r  DetectionRule
		ls []byte
	)
	err := row.Scan(&r.ID, &r.PackID, &r.RuleUID, &r.Format, &r.Title, &r.Level, &r.Status,
		&ls, &r.Techniques, &r.UnknownTechniques, &r.BodySHA256, &r.Path, &r.Evaluable, &r.ParseNote)
	if err != nil {
		return DetectionRule{}, err
	}
	if len(ls) > 0 {
		m := map[string]string{}
		if err := json.Unmarshal(ls, &m); err == nil && len(m) > 0 {
			r.LogSource = m
		}
	}
	if r.Techniques == nil {
		r.Techniques = []string{}
	}
	if r.UnknownTechniques == nil {
		r.UnknownTechniques = []string{}
	}
	return r, nil
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
