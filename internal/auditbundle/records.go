package auditbundle

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"

	"tester-harness/internal/auditchain"
)

// The records each member holds, one per line of an .ndjson member. Times are
// RFC 3339 in UTC, so a record reads the same wherever it was exported.

// Instance is instance.json: the public half of the key that signed the
// manifest and the chain checkpoints. A bundle vouches for its own key, so a
// verifier pins the key id it obtained elsewhere.
type Instance struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"public_key"`
}

// ChainCheckpoint is a line of chain_checkpoints.ndjson: a signed checkpoint
// of the chain's head, which verifies against the instance key.
type ChainCheckpoint struct {
	ID         int64           `json:"id"`
	RowID      int64           `json:"row_id"`
	HeadHash   string          `json:"head_hash"`
	SealedRows int64           `json:"sealed_rows"`
	KeyID      string          `json:"key_id"`
	CreatedAt  string          `json:"created_at"`
	Envelope   json.RawMessage `json:"envelope"`
}

// Signoff is a line of signoffs.ndjson: the exact bytes an operator signed and
// the envelope carrying the signature.
type Signoff struct {
	ID           int64           `json:"id"`
	Kind         string          `json:"kind"`
	EngagementID int64           `json:"engagement_id,omitempty"`
	Statement    []byte          `json:"statement"`
	Envelope     json.RawMessage `json:"envelope"`
	OperatorID   int64           `json:"operator_id"`
	KeyID        string          `json:"key_id"`
	ChainRowID   int64           `json:"chain_row_id,omitempty"`
	ChainHead    string          `json:"chain_head,omitempty"`
	CreatedAt    string          `json:"created_at"`
}

// Operators is operators.json: each operator a record in the bundle names,
// with the public half of each key they signed with.
type Operators struct {
	Operators []Operator `json:"operators"`
}

// Operator is an operator and their keys.
type Operator struct {
	ID          int64         `json:"id"`
	Handle      string        `json:"handle"`
	DisplayName string        `json:"display_name"`
	CreatedAt   string        `json:"created_at"`
	DisabledAt  string        `json:"disabled_at,omitempty"`
	Keys        []OperatorKey `json:"keys"`
}

// OperatorKey is the public half of an operator's key and its state.
type OperatorKey struct {
	KeyID            string `json:"key_id"`
	Algorithm        string `json:"algorithm"`
	PublicKey        []byte `json:"public_key"`
	Label            string `json:"label"`
	EnrolledAt       string `json:"enrolled_at"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	RevokeReason     string `json:"revoke_reason,omitempty"`
	CompromisedSince string `json:"compromised_since,omitempty"`
	// EnrolEnvelope is the key's signed proof of possession, naming itself and
	// its operator. A key enrolled before proofs were kept has none: its
	// binding to the operator rests on the instance alone.
	EnrolEnvelope json.RawMessage `json:"enrol_envelope,omitempty"`
}

// RoE is a line of roe.ndjson: a version of the Rules of Engagement that was
// put in force. SignoffID is 0 when it was attested by name, unsigned.
type RoE struct {
	ID          int64           `json:"id"`
	Version     int             `json:"version"`
	Status      string          `json:"status"`
	Document    json.RawMessage `json:"document"`
	Narrative   string          `json:"narrative"`
	ContentHash string          `json:"content_hash"`
	SignedBy    string          `json:"signed_by"`
	Attestation string          `json:"attestation"`
	SignedAt    string          `json:"signed_at"`
	SignoffID   int64           `json:"signoff_id,omitempty"`
}

// Authorization is authorization.json: the client authorization attached to
// the engagement, without the document itself.
type Authorization struct {
	ID              int64           `json:"id"`
	Title           string          `json:"title"`
	ClientName      string          `json:"client_name"`
	DocumentSHA256  string          `json:"document_sha256"`
	ContentType     string          `json:"content_type"`
	Filename        string          `json:"filename"`
	SizeBytes       int64           `json:"size_bytes"`
	ValidFrom       string          `json:"valid_from,omitempty"`
	ValidUntil      string          `json:"valid_until,omitempty"`
	AttestedBy      string          `json:"attested_by,omitempty"`
	AttestedAt      string          `json:"attested_at,omitempty"`
	Attestation     string          `json:"attestation,omitempty"`
	AttestSignoffID int64           `json:"attest_signoff_id,omitempty"`
	Scope           json.RawMessage `json:"scope,omitempty"`
	ScopeSHA256     string          `json:"scope_sha256,omitempty"`
	ScopeSource     string          `json:"scope_source,omitempty"`
	ScopeAttestedBy string          `json:"scope_attested_by,omitempty"`
	ScopeRecordedAt string          `json:"scope_recorded_at,omitempty"`
	ScopeSignoffID  int64           `json:"scope_signoff_id,omitempty"`
}

// Clients is clients.json: the client keys that acted in the engagement. It
// holds no key material.
type Clients struct {
	Clients []Client `json:"clients"`
}

// Client is a client key as the operator declared it.
type Client struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Role          string `json:"role,omitempty"`
	CreatedAt     string `json:"created_at"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	RevokedAt     string `json:"revoked_at,omitempty"`
	AgentModel    string `json:"agent_model,omitempty"`
	PromptVersion string `json:"prompt_version,omitempty"`
}

// Approval is a line of approvals.ndjson: a held action, the request and its
// decisions.
type Approval struct {
	ID                 int64           `json:"id"`
	ToolName           string          `json:"tool_name"`
	Args               json.RawMessage `json:"args"`
	Reason             string          `json:"reason"`
	Rule               string          `json:"rule"`
	Deviation          string          `json:"deviation,omitempty"`
	Status             string          `json:"status"`
	RequestedAt        string          `json:"requested_at"`
	ExpiresAt          string          `json:"expires_at"`
	DecidedBy          string          `json:"decided_by,omitempty"`
	DecisionNote       string          `json:"decision_note,omitempty"`
	DecidedAt          string          `json:"decided_at,omitempty"`
	ConnID             string          `json:"conn_id,omitempty"`
	APIKeyID           string          `json:"api_key_id,omitempty"`
	RoEID              int64           `json:"roe_id,omitempty"`
	SignoffID          int64           `json:"signoff_id,omitempty"`
	DecisionSignoffID  int64           `json:"decision_signoff_id,omitempty"`
	RequiredApprovals  int             `json:"required_approvals"`
	ExcludedOperatorID int64           `json:"excluded_operator_id,omitempty"`
	// RequestedByOperatorID is the operator whose own signed action was held.
	RequestedByOperatorID int64              `json:"requested_by_operator_id,omitempty"`
	Decisions             []ApprovalDecision `json:"decisions,omitempty"`
}

// ApprovalDecision is one operator's signed decision under a quorum.
type ApprovalDecision struct {
	OperatorID int64  `json:"operator_id"`
	KeyID      string `json:"key_id"`
	Approved   bool   `json:"approved"`
	Note       string `json:"note"`
	SignoffID  int64  `json:"signoff_id"`
	DecidedAt  string `json:"decided_at"`
}

// OperatorCheckpoint is a line of operator_checkpoints.ndjson: what the agent
// asked and how it was answered.
type OperatorCheckpoint struct {
	ID           int64           `json:"id"`
	Kind         string          `json:"kind"`
	Blocking     bool            `json:"blocking"`
	Title        string          `json:"title"`
	Question     string          `json:"question"`
	Context      json.RawMessage `json:"context"`
	Options      json.RawMessage `json:"options"`
	Status       string          `json:"status"`
	Answer       string          `json:"answer,omitempty"`
	AnswerChoice string          `json:"answer_choice,omitempty"`
	AnsweredBy   string          `json:"answered_by,omitempty"`
	AnsweredAt   string          `json:"answered_at,omitempty"`
	SignoffID    int64           `json:"signoff_id,omitempty"`
	ConnID       string          `json:"conn_id,omitempty"`
	APIKeyID     string          `json:"api_key_id,omitempty"`
	CreatedAt    string          `json:"created_at"`
}

// Evidence is a line of evidence.ndjson: a reference to an evidence blob. The
// blob itself is not in an audit bundle.
type Evidence struct {
	SHA256    string `json:"sha256"`
	Kind      string `json:"kind"`
	RefTable  string `json:"ref_table"`
	RefID     string `json:"ref_id"`
	Basis     string `json:"basis"`
	Bytes     int64  `json:"bytes,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Redacted  bool   `json:"redacted,omitempty"`
	CreatedAt string `json:"created_at"`
}

// ChainEntries reads chain.ndjson back into the entries of its segment, whose
// first row links to firstPrev. A stub's link is computed from its leaf, so a
// stub that was altered breaks the chain at the next row given in full.
func ChainEntries(data []byte, firstPrev string) ([]auditchain.Entry, error) {
	var out []auditchain.Entry
	prev := firstPrev
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		line := sc.Bytes()
		var probe struct {
			Stub bool `json:"stub"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			return nil, fmt.Errorf("auditbundle: chain line %d: %w", len(out)+1, err)
		}
		var e auditchain.Entry
		if probe.Stub {
			var s StubLine
			if err := strictDecode(line, &s); err != nil {
				return nil, fmt.Errorf("auditbundle: chain line %d: %w", len(out)+1, err)
			}
			e = auditchain.Entry{Version: s.Version, RowID: s.RowID, Leaf: s.Leaf, PrevHash: prev, Hash: s.Hash}
			if s.Version == auditchain.V2 {
				e.Hash = auditchain.Link(prev, s.Leaf)
			}
		} else {
			var l auditchain.Line
			if err := strictDecode(line, &l); err != nil {
				return nil, fmt.Errorf("auditbundle: chain line %d: %w", len(out)+1, err)
			}
			full, err := l.Entry()
			if err != nil {
				return nil, fmt.Errorf("auditbundle: %w", err)
			}
			e = full
		}
		out = append(out, e)
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("auditbundle: chain: %w", err)
	}
	return out, nil
}
