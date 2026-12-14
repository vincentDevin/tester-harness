package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OSINTAsset is one deduplicated asset discovered by a passive OSINT sweep — a
// subdomain, URL, email, etc. Resolved hosts live in discovered_hosts instead;
// this table holds the things that are not hosts (yet).
type OSINTAsset struct {
	ID           int64     `json:"id"`
	EngagementID int64     `json:"engagement_id"`
	Kind         string    `json:"kind"`
	Value        string    `json:"value"`
	Source       string    `json:"source,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

type OSINTAssets struct {
	pool *Pool
}

func NewOSINTAssets(pool *Pool) *OSINTAssets {
	if pool == nil {
		return nil
	}
	return &OSINTAssets{pool: pool}
}

// Upsert records an asset, refreshing last_seen (and backfilling source) on
// repeat. The (engagement_id, kind, value) uniqueness makes a sweep idempotent.
func (o *OSINTAssets) Upsert(ctx context.Context, engagementID int64, kind, value, source string) (int64, error) {
	if o == nil {
		return 0, errors.New("osint assets store: postgres not configured")
	}
	kind = strings.TrimSpace(kind)
	value = strings.TrimSpace(value)
	if engagementID == 0 {
		return 0, errors.New("engagement_id is required")
	}
	if kind == "" || value == "" {
		return 0, errors.New("kind and value are required")
	}
	const q = `
		INSERT INTO harness.osint_assets (engagement_id, kind, value, source, last_seen)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (engagement_id, kind, value) DO UPDATE SET
			last_seen = now(),
			source    = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE harness.osint_assets.source END
		RETURNING id`
	var id int64
	if err := o.pool.QueryRow(ctx, q, engagementID, kind, value, source).Scan(&id); err != nil {
		return 0, fmt.Errorf("upsert osint asset %q/%q: %w", kind, value, err)
	}
	return id, nil
}

// ListByEngagement returns an engagement's assets, newest-seen first. An empty
// kind returns every kind.
func (o *OSINTAssets) ListByEngagement(ctx context.Context, engagementID int64, kind string) ([]OSINTAsset, error) {
	if o == nil {
		return nil, errors.New("osint assets store: postgres not configured")
	}
	kind = strings.TrimSpace(kind)
	args := []any{engagementID}
	q := `
		SELECT id, engagement_id, kind, value, source, first_seen, last_seen
		FROM harness.osint_assets
		WHERE engagement_id = $1`
	if kind != "" {
		q += ` AND kind = $2`
		args = append(args, kind)
	}
	q += ` ORDER BY last_seen DESC, id DESC`

	return collect(ctx, o.pool, "list osint assets", func(r pgx.Row) (a OSINTAsset, err error) {
		err = r.Scan(&a.ID, &a.EngagementID, &a.Kind, &a.Value, &a.Source, &a.FirstSeen, &a.LastSeen)
		return a, err
	}, q, args...)
}

// CountsByKind returns a kind→count summary for an engagement.
func (o *OSINTAssets) CountsByKind(ctx context.Context, engagementID int64) (map[string]int, error) {
	if o == nil {
		return nil, errors.New("osint assets store: postgres not configured")
	}
	const q = `
		SELECT kind, count(*)
		FROM harness.osint_assets
		WHERE engagement_id = $1
		GROUP BY kind`
	rows, err := o.pool.Query(ctx, q, engagementID)
	if err != nil {
		return nil, fmt.Errorf("count osint assets: %w", err)
	}
	defer rows.Close()

	out := make(map[string]int)
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, fmt.Errorf("scan osint asset count: %w", err)
		}
		out[kind] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count osint assets rows: %w", err)
	}
	return out, nil
}
