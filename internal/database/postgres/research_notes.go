package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ResearchNote is one appended entry in an engagement's research document. The
// "document" is the ordered set of notes for a topic, rendered to markdown on
// demand (see internal/osint.RenderResearch). Append-only by design: a research
// record should accrete, not be silently rewritten.
type ResearchNote struct {
	ID           int64     `json:"id"`
	EngagementID int64     `json:"engagement_id"`
	Topic        string    `json:"topic"`
	Heading      string    `json:"heading,omitempty"`
	Body         string    `json:"body"`
	Source       string    `json:"source,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type ResearchNotes struct {
	pool *Pool
}

func NewResearchNotes(pool *Pool) *ResearchNotes {
	if pool == nil {
		return nil
	}
	return &ResearchNotes{pool: pool}
}

// Append writes a note. Topic defaults to "general"; body is required.
func (r *ResearchNotes) Append(ctx context.Context, note ResearchNote) (int64, error) {
	if r == nil {
		return 0, errors.New("research notes store: postgres not configured")
	}
	if note.EngagementID == 0 {
		return 0, errors.New("engagement_id is required")
	}
	topic := strings.TrimSpace(note.Topic)
	if topic == "" {
		topic = "general"
	}
	if strings.TrimSpace(note.Body) == "" {
		return 0, errors.New("body is required")
	}
	const q = `
		INSERT INTO harness.research_notes (engagement_id, topic, heading, body, source)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id`
	var id int64
	if err := r.pool.QueryRow(ctx, q, note.EngagementID, topic, note.Heading, note.Body, note.Source).Scan(&id); err != nil {
		return 0, fmt.Errorf("append research note: %w", err)
	}
	return id, nil
}

// List returns an engagement's notes in document order (topic, then chronological).
// An empty topic returns every topic.
func (r *ResearchNotes) List(ctx context.Context, engagementID int64, topic string) ([]ResearchNote, error) {
	if r == nil {
		return nil, errors.New("research notes store: postgres not configured")
	}
	topic = strings.TrimSpace(topic)
	args := []any{engagementID}
	q := `
		SELECT id, engagement_id, topic, heading, body, source, created_at
		FROM harness.research_notes
		WHERE engagement_id = $1`
	if topic != "" {
		q += ` AND topic = $2`
		args = append(args, topic)
	}
	q += ` ORDER BY topic ASC, created_at ASC, id ASC`

	return collect(ctx, r.pool, "list research notes", func(row pgx.Row) (n ResearchNote, err error) {
		err = row.Scan(&n.ID, &n.EngagementID, &n.Topic, &n.Heading, &n.Body, &n.Source, &n.CreatedAt)
		return n, err
	}, q, args...)
}
