// Package auditchain computes and verifies the activity log's hash chain
// apart from the database that stores it, so an exported log can be checked
// on its own. It imports only the standard library.
//
// A row's fields are hashed in a fixed order, each length-prefixed as
// "<byte length>:<bytes>": id, event_id, event_type, source, conn_id,
// engagement_id, target_id, tool_name, status, title, severity, duration_ms,
// payload, created_at. Integers are decimal; created_at is RFC 3339 with
// nanoseconds, in UTC; payload is the stored JSON text exactly as the
// database rendered it.
//
// Version 1 hashed the previous row's hash and the fields as one stream, so a
// row can only be checked with its full content. Version 2 hashes the fields
// alone into a leaf and links it to the previous row, so a row known only by
// its leaf (a stub) still links:
//
//	leaf = H("leaf/v2", fields...)
//	link = H("link/v2", previous link, leaf)
//
// Rows are chained in ascending id, which is their commit order.
package auditchain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"iter"
	"strconv"
	"time"
)

// Chain format versions.
const (
	V1 = 1
	V2 = 2
)

// Row is the content of one activity row, as it is hashed.
type Row struct {
	ID           int64
	EventID      string
	EventType    string
	Source       string
	ConnID       string
	EngagementID int64
	TargetID     string
	ToolName     string
	Status       string
	Title        string
	Severity     string
	DurationMS   int64
	// Payload is the stored JSON text, byte for byte.
	Payload   string
	CreatedAt time.Time
}

func (r Row) fields() []string {
	return []string{
		strconv.FormatInt(r.ID, 10), r.EventID, r.EventType, r.Source, r.ConnID,
		strconv.FormatInt(r.EngagementID, 10), r.TargetID, r.ToolName, r.Status, r.Title, r.Severity,
		strconv.FormatInt(r.DurationMS, 10), r.Payload, r.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
}

// sum hashes length-prefixed parts.
func sum(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(strconv.AppendInt(nil, int64(len(p)), 10))
		h.Write([]byte{':'})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HashV1 is a version 1 row's hash: the previous row's hash and the fields.
func HashV1(r Row, prev string) string {
	return sum(append([]string{prev}, r.fields()...)...)
}

// Leaf is a version 2 row's leaf: the hash of its fields alone.
func Leaf(r Row) string {
	return sum(append([]string{"leaf/v2"}, r.fields()...)...)
}

// Link is a version 2 row's hash: its leaf linked to the previous row's hash.
func Link(prev, leaf string) string {
	return sum("link/v2", prev, leaf)
}

// Entry is one row of a chain as stored or exported. Row is its content, or
// nil for a stub: a version 2 stub links by its Leaf; a version 1 stub cannot
// be checked and is counted as unverifiable.
type Entry struct {
	Version  int
	RowID    int64
	Row      *Row
	Leaf     string
	PrevHash string
	Hash     string
}

// Break is the first row at which a chain does not hold.
type Break struct {
	RowID    int64  `json:"row_id"`
	Reason   string `json:"reason"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

// Result is a walk over a chain.
type Result struct {
	Intact  bool
	Checked int64
	// Unverifiable counts version 1 stubs, whose links cannot be recomputed.
	Unverifiable    int64
	FirstID, LastID int64
	Head            string
	// PrefixTruncated is set when the first row links to one not given:
	// older rows were pruned, or the walk starts mid-chain.
	PrefixTruncated bool
	Break           *Break
}

// Verify walks entries in ascending row id, recomputing every hash it can,
// and stops at the first that does not hold.
func Verify(entries iter.Seq[Entry]) Result {
	var out Result
	prev, first := "", true
	for e := range entries {
		if first {
			out.FirstID, out.PrefixTruncated, prev, first = e.RowID, e.PrevHash != "", e.PrevHash, false
		}
		if e.PrevHash != prev {
			out.Break = &Break{RowID: e.RowID, Expected: prev, Actual: e.PrevHash,
				Reason: "prev_hash does not match the preceding row's hash: a row was altered or removed"}
			return out
		}
		if b := check(e, prev); b != nil {
			out.Break = b
			return out
		}
		if e.Row == nil && e.Version == V1 {
			out.Unverifiable++
		}
		prev, out.LastID = e.Hash, e.RowID
		out.Checked++
	}
	out.Intact, out.Head = true, prev
	return out
}

func check(e Entry, prev string) *Break {
	if e.Row != nil && e.Row.ID != e.RowID {
		return &Break{RowID: e.RowID, Reason: fmt.Sprintf("the row's content is row %d's", e.Row.ID)}
	}
	switch e.Version {
	case V1:
		if e.Row == nil {
			return nil
		}
		if want := HashV1(*e.Row, prev); want != e.Hash {
			return &Break{RowID: e.RowID, Expected: want, Actual: e.Hash,
				Reason: "row contents do not match its recorded hash: the row was altered after it was sealed"}
		}
	case V2:
		leaf := e.Leaf
		if e.Row != nil {
			if leaf = Leaf(*e.Row); e.Leaf != "" && e.Leaf != leaf {
				return &Break{RowID: e.RowID, Expected: leaf, Actual: e.Leaf,
					Reason: "row contents do not match its recorded leaf: the row was altered after it was sealed"}
			}
		}
		if want := Link(prev, leaf); want != e.Hash {
			return &Break{RowID: e.RowID, Expected: want, Actual: e.Hash,
				Reason: "the row's hash does not link its leaf to the preceding row"}
		}
	default:
		return &Break{RowID: e.RowID, Reason: fmt.Sprintf("unknown chain version %d", e.Version)}
	}
	return nil
}
