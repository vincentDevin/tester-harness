package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type AlertWebhooks struct {
	pool *Pool
}

func NewAlertWebhooks(pool *Pool) *AlertWebhooks {
	if pool == nil {
		return nil
	}
	return &AlertWebhooks{pool: pool}
}

type AlertWebhook struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	Format      string   `json:"format"`
	Enabled     bool     `json:"enabled"`
	EventTypes  []string `json:"event_types"`
	MinSeverity string   `json:"min_severity"`
	HasSecret   bool     `json:"has_secret"`
	Secret      string   `json:"-"`
	// Options are the target's per-format settings (alerting.ValidateOptions).
	Options map[string]any `json:"options"`

	DiscordUsername  string     `json:"discord_username,omitempty"`
	DiscordAvatarURL string     `json:"discord_avatar_url,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	LastStatus       string     `json:"last_status,omitempty"`
	LastSentAt       *time.Time `json:"last_sent_at,omitempty"`
}

type AlertWebhookInput struct {
	Name        string
	URL         string
	Format      string
	Enabled     bool
	EventTypes  []string
	MinSeverity string
	Secret      string
	// Options replace the target's options; nil keeps them on update.
	Options map[string]any

	DiscordUsername  string
	DiscordAvatarURL string
}

func (s *AlertWebhooks) Create(ctx context.Context, id string, in AlertWebhookInput) (*AlertWebhook, error) {
	if s == nil {
		return nil, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		INSERT INTO harness.alert_webhooks
			(id, name, url, format, enabled, event_types, min_severity, secret,
			 discord_username, discord_avatar_url, options)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''),
			NULLIF($9, ''), NULLIF($10, ''), COALESCE($11::jsonb, '{}'::jsonb))
	`
	if _, err := s.pool.Exec(ctx, q, id, in.Name, in.URL, in.Format, in.Enabled,
		eventTypes(in.EventTypes), in.MinSeverity, in.Secret,
		in.DiscordUsername, in.DiscordAvatarURL, in.Options); err != nil {
		return nil, fmt.Errorf("insert alert webhook: %w", err)
	}
	return s.Get(ctx, id)
}

func (s *AlertWebhooks) Update(ctx context.Context, id string, in AlertWebhookInput) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		UPDATE harness.alert_webhooks
		SET name = $2, url = $3, format = $4, enabled = $5,
		    event_types = $6, min_severity = $7,
		    secret = COALESCE(NULLIF($8, ''), secret),
		    discord_username = NULLIF($9, ''),
		    discord_avatar_url = NULLIF($10, ''),
		    options = COALESCE($11::jsonb, options),
		    updated_at = now()
		WHERE id = $1
	`
	tag, err := s.pool.Exec(ctx, q, id, in.Name, in.URL, in.Format, in.Enabled,
		eventTypes(in.EventTypes), in.MinSeverity, in.Secret,
		in.DiscordUsername, in.DiscordAvatarURL, in.Options)
	if err != nil {
		return false, fmt.Errorf("update alert webhook: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SetEnabled switches a target on or off and reports whether it exists.
func (s *AlertWebhooks) SetEnabled(ctx context.Context, id string, enabled bool) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE harness.alert_webhooks SET enabled = $2, updated_at = now() WHERE id = $1`, id, enabled)
	if err != nil {
		return false, fmt.Errorf("set alert webhook enabled: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *AlertWebhooks) Delete(ctx context.Context, id string) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM harness.alert_webhooks WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete alert webhook: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *AlertWebhooks) Get(ctx context.Context, id string) (*AlertWebhook, error) {
	if s == nil {
		return nil, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		SELECT id, name, url, format, enabled, event_types, min_severity,
		       (secret IS NOT NULL AND secret <> '') AS has_secret,
		       created_at, updated_at, last_status, last_sent_at,
		       COALESCE(discord_username, ''), COALESCE(discord_avatar_url, ''), options
		FROM harness.alert_webhooks WHERE id = $1
	`
	var r AlertWebhook
	var lastStatus *string
	err := s.pool.QueryRow(ctx, q, id).Scan(&r.ID, &r.Name, &r.URL, &r.Format, &r.Enabled,
		&r.EventTypes, &r.MinSeverity, &r.HasSecret, &r.CreatedAt, &r.UpdatedAt, &lastStatus, &r.LastSentAt, &r.DiscordUsername, &r.DiscordAvatarURL, &r.Options)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get alert webhook: %w", err)
	}
	if lastStatus != nil {
		r.LastStatus = *lastStatus
	}
	return &r, nil
}

func (s *AlertWebhooks) List(ctx context.Context) ([]AlertWebhook, error) {
	if s == nil {
		return nil, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		SELECT id, name, url, format, enabled, event_types, min_severity,
		       (secret IS NOT NULL AND secret <> '') AS has_secret,
		       created_at, updated_at, last_status, last_sent_at,
		       COALESCE(discord_username, ''), COALESCE(discord_avatar_url, ''), options
		FROM harness.alert_webhooks ORDER BY created_at DESC
	`
	return collect(ctx, s.pool, "list alert webhooks", func(row pgx.Row) (r AlertWebhook, err error) {
		var lastStatus *string
		if err = row.Scan(&r.ID, &r.Name, &r.URL, &r.Format, &r.Enabled,
			&r.EventTypes, &r.MinSeverity, &r.HasSecret, &r.CreatedAt, &r.UpdatedAt, &lastStatus, &r.LastSentAt, &r.DiscordUsername, &r.DiscordAvatarURL, &r.Options); err != nil {
			return r, err
		}
		if lastStatus != nil {
			r.LastStatus = *lastStatus
		}
		return r, nil
	}, q)
}

func (s *AlertWebhooks) ListEnabled(ctx context.Context) ([]AlertWebhook, error) {
	if s == nil {
		return nil, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		SELECT id, name, url, format, enabled, event_types, min_severity,
		       COALESCE(secret, ''),
		       COALESCE(discord_username, ''), COALESCE(discord_avatar_url, ''), options
		FROM harness.alert_webhooks WHERE enabled
	`
	return collect(ctx, s.pool, "list enabled alert webhooks", func(row pgx.Row) (r AlertWebhook, err error) {
		if err = row.Scan(&r.ID, &r.Name, &r.URL, &r.Format, &r.Enabled,
			&r.EventTypes, &r.MinSeverity, &r.Secret, &r.DiscordUsername, &r.DiscordAvatarURL, &r.Options); err != nil {
			return r, err
		}
		r.HasSecret = r.Secret != ""
		return r, nil
	}, q)
}

func (s *AlertWebhooks) GetForDispatch(ctx context.Context, id string) (*AlertWebhook, error) {
	if s == nil {
		return nil, fmt.Errorf("alert webhooks store: postgres not configured")
	}
	const q = `
		SELECT id, name, url, format, enabled, event_types, min_severity, COALESCE(secret, ''),
		       COALESCE(discord_username, ''), COALESCE(discord_avatar_url, ''), options
		FROM harness.alert_webhooks WHERE id = $1
	`
	var r AlertWebhook
	err := s.pool.QueryRow(ctx, q, id).Scan(&r.ID, &r.Name, &r.URL, &r.Format, &r.Enabled,
		&r.EventTypes, &r.MinSeverity, &r.Secret, &r.DiscordUsername, &r.DiscordAvatarURL, &r.Options)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get alert webhook for dispatch: %w", err)
	}
	r.HasSecret = r.Secret != ""
	return &r, nil
}

func (s *AlertWebhooks) UpdateDeliveryStatus(ctx context.Context, id, status string, at time.Time) error {
	if s == nil {
		return nil
	}
	if _, err := s.pool.Exec(ctx,
		`UPDATE harness.alert_webhooks SET last_status = $2, last_sent_at = $3 WHERE id = $1`,
		id, status, at); err != nil {
		return fmt.Errorf("update alert delivery status: %w", err)
	}
	return nil
}

func eventTypes(t []string) []string {
	if t == nil {
		return []string{}
	}
	return t
}
