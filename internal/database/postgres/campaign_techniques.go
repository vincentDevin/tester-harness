package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/attck"

	"github.com/jackc/pgx/v5"
)

type CampaignTechniques struct {
	pool *Pool
}

func NewCampaignTechniques(pool *Pool) *CampaignTechniques {
	if pool == nil {
		return nil
	}
	return &CampaignTechniques{pool: pool}
}

type CampaignTechnique struct {
	EngagementID     int64     `json:"engagement_id"`
	ATTCKTechniqueID string    `json:"attck_technique_id"`
	TechniqueName    string    `json:"technique_name"`
	Rationale        string    `json:"rationale,omitempty"`
	AddedBy          string    `json:"added_by,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

func (s *CampaignTechniques) Add(ctx context.Context, engagementID int64, ids []string, rationale, addedBy string) ([]CampaignTechnique, error) {
	if s == nil {
		return nil, errors.New("campaign store: postgres not configured")
	}
	if len(ids) == 0 {
		return nil, errors.New("no techniques given")
	}

	normalized := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, raw := range ids {
		id, err := attck.Validate(raw)
		if err != nil {
			return nil, fmt.Errorf("campaign: %w", err)
		}
		if id == "" {
			return nil, errors.New("campaign: an empty technique id cannot be added")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		normalized = append(normalized, id)
	}

	for _, id := range normalized {
		_, err := s.pool.Exec(ctx, `
			INSERT INTO harness.campaign_techniques
				(engagement_id, attck_technique_id, rationale, added_by)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (engagement_id, attck_technique_id) DO UPDATE SET
				rationale = CASE WHEN EXCLUDED.rationale <> '' THEN EXCLUDED.rationale
				                 ELSE harness.campaign_techniques.rationale END`,
			engagementID, id, strings.TrimSpace(rationale), strings.TrimSpace(addedBy))
		if err != nil {
			return nil, fmt.Errorf("add campaign technique %s: %w", id, err)
		}
	}
	return s.List(ctx, engagementID)
}

func (s *CampaignTechniques) Remove(ctx context.Context, engagementID int64, id string) error {
	if s == nil {
		return errors.New("campaign store: postgres not configured")
	}
	normalized := attck.Normalize(id)
	if normalized == "" {
		return errors.New("campaign: no technique id given")
	}
	_, err := s.pool.Exec(ctx,
		`DELETE FROM harness.campaign_techniques WHERE engagement_id = $1 AND attck_technique_id = $2`,
		engagementID, normalized)
	if err != nil {
		return fmt.Errorf("remove campaign technique: %w", err)
	}
	return nil
}

func (s *CampaignTechniques) List(ctx context.Context, engagementID int64) ([]CampaignTechnique, error) {
	if s == nil {
		return nil, errors.New("campaign store: postgres not configured")
	}
	return collect(ctx, s.pool, "list campaign techniques", func(r pgx.Row) (c CampaignTechnique, err error) {
		if err = r.Scan(&c.EngagementID, &c.ATTCKTechniqueID, &c.Rationale, &c.AddedBy, &c.CreatedAt); err != nil {
			return c, err
		}
		c.TechniqueName, _ = attck.Name(c.ATTCKTechniqueID)
		return c, nil
	}, `
		SELECT engagement_id, attck_technique_id, rationale, added_by, created_at
		FROM harness.campaign_techniques
		WHERE engagement_id = $1
		ORDER BY attck_technique_id`, engagementID)
}

func (s *CampaignTechniques) IDs(ctx context.Context, engagementID int64) ([]string, error) {
	rows, err := s.List(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.ATTCKTechniqueID)
	}
	return out, nil
}
