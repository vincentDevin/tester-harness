package auditchain

import (
	"fmt"
	"time"
)

// Line is one sealed row of a chain export, one JSON object per line.
// payload_text is the stored JSON text as a string, not re-encoded, so a
// verifier hashes the bytes the sealer hashed.
type Line struct {
	RowID        int64  `json:"row_id"`
	Version      int    `json:"chain_version"`
	PrevHash     string `json:"prev_hash"`
	Hash         string `json:"hash"`
	Leaf         string `json:"leaf_hash,omitempty"`
	EventID      string `json:"event_id"`
	EventType    string `json:"event_type"`
	Source       string `json:"source"`
	ConnID       string `json:"conn_id"`
	EngagementID int64  `json:"engagement_id"`
	TargetID     string `json:"target_id"`
	ToolName     string `json:"tool_name"`
	Status       string `json:"status"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	DurationMS   int64  `json:"duration_ms"`
	PayloadText  string `json:"payload_text"`
	// CreatedAt is RFC 3339 with nanoseconds, in UTC, as it is hashed.
	CreatedAt string `json:"created_at"`
}

// LineOf renders a row with its content as an export line.
func LineOf(e Entry) (Line, error) {
	if e.Row == nil {
		return Line{}, fmt.Errorf("row %d: a stub has no export line", e.RowID)
	}
	r := e.Row
	return Line{
		RowID: e.RowID, Version: e.Version, PrevHash: e.PrevHash, Hash: e.Hash, Leaf: e.Leaf,
		EventID: r.EventID, EventType: r.EventType, Source: r.Source, ConnID: r.ConnID, EngagementID: r.EngagementID,
		TargetID: r.TargetID, ToolName: r.ToolName, Status: r.Status, Title: r.Title, Severity: r.Severity,
		DurationMS: r.DurationMS, PayloadText: r.Payload, CreatedAt: r.CreatedAt.UTC().Format(time.RFC3339Nano),
	}, nil
}

// Entry reads a line back into a row with its content.
func (l Line) Entry() (Entry, error) {
	at, err := time.Parse(time.RFC3339Nano, l.CreatedAt)
	if err != nil {
		return Entry{}, fmt.Errorf("row %d: created_at: %w", l.RowID, err)
	}
	return Entry{Version: l.Version, RowID: l.RowID, Leaf: l.Leaf, PrevHash: l.PrevHash, Hash: l.Hash, Row: &Row{
		ID: l.RowID, EventID: l.EventID, EventType: l.EventType, Source: l.Source, ConnID: l.ConnID,
		EngagementID: l.EngagementID, TargetID: l.TargetID, ToolName: l.ToolName, Status: l.Status, Title: l.Title,
		Severity: l.Severity, DurationMS: l.DurationMS, Payload: l.PayloadText, CreatedAt: at,
	}}, nil
}
