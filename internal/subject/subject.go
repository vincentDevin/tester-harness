// Package subject computes what each kind of operator sign-off commits to,
// from what was approved, and when a key may still sign. The database layer
// uses it to prepare and re-verify sign-offs, and an offline verifier uses it
// to check an exported record, so it depends on nothing beyond the standard
// library and canonical JSON.
package subject

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/canonjson"
)

// RoE is what an operator signs to put a version of the Rules of Engagement
// in force.
type RoE struct {
	RoEID               int64  `json:"roe_id"`
	Version             int    `json:"version"`
	ContentHash         string `json:"content_hash"`
	AuthorizationSHA256 string `json:"authorization_sha256"`
}

// ContentHash is the hex SHA-256 of the canonical JSON of
// {"document":…,"engagement_id":…,"narrative":…,"version":…}. Anyone holding
// the signed RoE can recompute it.
func ContentHash(engagementID int64, version int, document []byte, narrative string) (string, error) {
	doc, err := canonjson.Canonical(document)
	if err != nil {
		return "", err
	}
	env, err := canonjson.Marshal(map[string]any{
		"document":      json.RawMessage(doc),
		"engagement_id": engagementID,
		"narrative":     narrative,
		"version":       version,
	})
	if err != nil {
		return "", err
	}
	return digest(env), nil
}

// Authorization is what an operator attests about a client authorization:
// this document, from this client, for this window, with this scope.
type Authorization struct {
	DocumentSHA256 string `json:"document_sha256"`
	ClientName     string `json:"client_name"`
	ValidFrom      string `json:"valid_from"`
	ValidUntil     string `json:"valid_until"`
	ScopeSHA256    string `json:"scope_sha256,omitempty"`
}

// NewAuthorization is the subject attesting a client authorization.
func NewAuthorization(documentSHA256, client string, from, until *time.Time, scopeSHA256 string) Authorization {
	return Authorization{
		DocumentSHA256: documentSHA256, ClientName: strings.TrimSpace(client),
		ValidFrom: stamp(from), ValidUntil: stamp(until), ScopeSHA256: scopeSHA256,
	}
}

// AuthorizationScope is what an operator signs to record the scope of an
// authorization that had none.
type AuthorizationScope struct {
	AuthorizationID int64  `json:"authorization_id"`
	DocumentSHA256  string `json:"document_sha256"`
	ScopeSHA256     string `json:"scope_sha256"`
}

// ScopeDigest is the hex SHA-256 of a scope's JSON as canonjson.Marshal
// encodes it, and that JSON. A decoded scope's fields keep their declaration
// order, and stored scope JSON is exactly these bytes, so a verifier holding
// them passes them as json.RawMessage, which is compacted, not reordered.
func ScopeDigest(scope any) (string, []byte, error) {
	canon, err := canonjson.Marshal(scope)
	if err != nil {
		return "", nil, fmt.Errorf("canonicalise scope: %w", err)
	}
	return digest(canon), canon, nil
}

// Checkpoint is what an operator signs to answer an agent's checkpoint: this
// checkpoint, what it asked, and this answer.
type Checkpoint struct {
	CheckpointID   int64  `json:"checkpoint_id"`
	EngagementID   int64  `json:"engagement_id"`
	QuestionSHA256 string `json:"question_sha256"`
	AnswerSHA256   string `json:"answer_sha256"`
	Choice         string `json:"choice"`
}

// QuestionDigest is the hex SHA-256 of what the operator was shown: the
// title, question, snapshot and options in canonical form.
func QuestionDigest(title, question string, context any, options []string) (string, error) {
	canon, err := canonjson.Marshal(map[string]any{
		"title": title, "question": question, "context": context, "options": options,
	})
	if err != nil {
		return "", err
	}
	return digest(canon), nil
}

// NewCheckpoint is the subject answering a checkpoint whose question digests
// to questionSHA256.
func NewCheckpoint(checkpointID, engagementID int64, questionSHA256, answer, choice string) Checkpoint {
	return Checkpoint{CheckpointID: checkpointID, EngagementID: engagementID, QuestionSHA256: questionSHA256,
		AnswerSHA256: TextDigest(answer), Choice: strings.TrimSpace(choice)}
}

// Approval is what an operator signs to decide a held action: this request,
// this tool, these (masked) arguments, this decision.
type Approval struct {
	ApprovalID int64  `json:"approval_id"`
	Tool       string `json:"tool"`
	ArgsSHA256 string `json:"args_sha256"`
	Decision   string `json:"decision"`
	Deviation  string `json:"deviation"`
}

// ArgsDigest is the hex SHA-256 of a request's arguments in canonical form:
// what the operator saw.
func ArgsDigest(args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	canon, err := canonjson.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("canonicalise approval arguments: %w", err)
	}
	return digest(canon), nil
}

// NewApproval is the subject deciding approval request id.
func NewApproval(id int64, tool string, args map[string]any, decision, deviation string) (Approval, error) {
	sum, err := ArgsDigest(args)
	if err != nil {
		return Approval{}, err
	}
	return Approval{ApprovalID: id, Tool: tool, ArgsSHA256: sum, Decision: decision, Deviation: deviation}, nil
}

// PoCApproval is what an operator signs to approve a proof-of-concept
// artifact: this artifact and the exact body, byte for byte. The signature
// vouches for that code, so any edit produces a new hash and a new review.
type PoCApproval struct {
	PoCID      int64  `json:"poc_id"`
	BodySHA256 string `json:"body_sha256"`
}

// NewPoCApproval is the subject approving the PoC whose body digests to
// bodySHA256.
func NewPoCApproval(pocID int64, bodySHA256 string) PoCApproval {
	return PoCApproval{PoCID: pocID, BodySHA256: bodySHA256}
}

// Triage is what an operator signs to move a finding: this finding, from
// this status to that one, for this reason.
type Triage struct {
	FindingID    int64  `json:"finding_id"`
	EngagementID int64  `json:"engagement_id"`
	Fingerprint  string `json:"fingerprint"`
	From         string `json:"from"`
	To           string `json:"to"`
	NoteSHA256   string `json:"note_sha256"`
}

// NewTriage is the subject moving a finding.
func NewTriage(findingID, engagementID int64, fingerprint, from, to, note string) Triage {
	return Triage{FindingID: findingID, EngagementID: engagementID, Fingerprint: fingerprint,
		From: from, To: to, NoteSHA256: TextDigest(note)}
}

// TerminalSend is what an operator signs to send a command line to one of an
// engagement's tmux sessions: this engagement, this session, this exact line.
type TerminalSend struct {
	EngagementID int64  `json:"engagement_id"`
	Session      string `json:"session"`
	LineSHA256   string `json:"line_sha256"`
}

// NewTerminalSend is the subject sending line to session.
func NewTerminalSend(engagementID int64, session, line string) TerminalSend {
	return TerminalSend{EngagementID: engagementID, Session: session, LineSHA256: LineDigest(line)}
}

// LineDigest is the hex SHA-256 of a command line, byte for byte.
func LineDigest(line string) string { return digest([]byte(line)) }

// TextDigest is the hex SHA-256 of text with surrounding space trimmed.
func TextDigest(text string) string { return digest([]byte(strings.TrimSpace(text))) }

// KeyState is what a key, and its operator, allowed at a point in time.
type KeyState struct {
	KeyID            string
	RevokedAt        *time.Time
	CompromisedSince *time.Time
	Operator         string
	DisabledAt       *time.Time
}

// At refuses a signature made at signed after the key was revoked or marked
// compromised, or after its operator was disabled. A later revocation does not
// undo an earlier signature.
func (k KeyState) At(signed time.Time) error {
	switch {
	case k.RevokedAt != nil && !signed.Before(*k.RevokedAt):
		return fmt.Errorf("signed at %s, after key %s was revoked at %s", stamp(&signed), k.KeyID, stamp(k.RevokedAt))
	case k.CompromisedSince != nil && !signed.Before(*k.CompromisedSince):
		return fmt.Errorf("signed at %s, after key %s was compromised (since %s)", stamp(&signed), k.KeyID, stamp(k.CompromisedSince))
	case k.DisabledAt != nil && !signed.Before(*k.DisabledAt):
		return fmt.Errorf("signed at %s, after operator %s was disabled", stamp(&signed), k.Operator)
	}
	return nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// stamp is a time as subjects and messages carry it: RFC 3339, UTC, or empty.
func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
