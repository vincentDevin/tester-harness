// Package attest signs and verifies operator sign-off statements. A Statement
// is canonical JSON describing what an operator approved; it is carried in a
// DSSE v1 envelope, which separates "what was signed" (the payload) from "who
// signed" (one or more Ed25519 signatures over the DSSE pre-authentication
// encoding). DSSE is the envelope in-toto and Sigstore use: a few lines of pure
// Go, several signatures on one payload — exactly what separation of duties and
// a portable, independently verifiable audit record need.
//
// The package is standard-library only (a test enforces it) so the offline
// verifier that depends on it carries no third-party code.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// StatementType is the v1 statement type tag.
	StatementType = "tester-harness/signoff/v1"
	// PayloadType is the DSSE payloadType for a sign-off statement.
	PayloadType = "application/vnd.tester-harness.signoff+json"
)

// Statement is what an operator signs. Its canonical JSON is the signed
// payload, so every field is always present and ordering is fixed by
// canonicalisation, not by this struct's field order.
type Statement struct {
	Type         string          `json:"type"`
	Kind         string          `json:"kind"`
	Operator     string          `json:"operator"`
	KeyID        string          `json:"key_id"`
	EngagementID int64           `json:"engagement_id"`
	Subject      json.RawMessage `json:"subject"`
	Attestation  string          `json:"attestation"`
	ChainHead    string          `json:"chain_head"`
	ChainRowID   int64           `json:"chain_row_id"`
	IssuedAt     string          `json:"issued_at"`
}

// Canonical returns the statement's canonical JSON: the one byte form that is
// signed and hashed. Keys are sorted, numbers kept as written, no HTML escaping.
func (s Statement) Canonical() ([]byte, error) { return canonicalJSON(s) }

// ParseStatement decodes a canonical statement. It is strict: unknown fields
// are refused, there must be no trailing data, and the input must already be in
// canonical form (it is re-canonicalised and compared byte for byte), so a
// statement has exactly one valid encoding.
func ParseStatement(raw []byte) (Statement, error) {
	var s Statement
	if err := parseCanonical(raw, &s); err != nil {
		return Statement{}, err
	}
	return s, nil
}

// canonicalJSON is v's canonical JSON.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("attest: marshal statement: %w", err)
	}
	return canonicalize(raw)
}

// parseCanonical decodes raw into the statement v, strictly (see
// ParseStatement).
func parseCanonical(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("attest: decode statement: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("attest: trailing data after the statement")
	}
	canon, err := canonicalJSON(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(canon, raw) {
		return errors.New("attest: statement is not in canonical form")
	}
	return nil
}

// canonicalize re-encodes raw as canonical JSON (sorted keys, numbers as
// written, no HTML escaping). It is attest's own copy so the package depends on
// nothing outside the standard library.
func canonicalize(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("attest: not JSON: %w", err)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Envelope is a DSSE v1 envelope carrying one signed payload.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"` // base64 (std, padded) of the canonical statement
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signer's Ed25519 signature over the envelope's PAE.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64 (std, padded) of the raw signature
}

// PAE is the DSSE pre-authentication encoding — the exact bytes that are
// signed: "DSSEv1 <len(type)> <type> <len(payload)> <payload>", lengths in
// bytes, single-space separated.
func PAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

// KeyID is the lower-hex SHA-256 of an Ed25519 public key's 32 bytes.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ShortKeyID abbreviates a key id for display: its first 12 hex digits.
func ShortKeyID(keyID string) string {
	if len(keyID) > 12 {
		return keyID[:12] + "…"
	}
	return keyID
}

// KindEnrol is the statement kind of a proof of possession: the key it names
// signs it to show its holder is the operator it names.
const KindEnrol = "enrol"

// EnrolStatement is the proof of possession for enrolling the key keyID for
// operator, issued at issued.
func EnrolStatement(operator, keyID string, issued time.Time) (Statement, error) {
	subject, err := json.Marshal(map[string]string{"operator": operator, "key_id": keyID})
	if err != nil {
		return Statement{}, fmt.Errorf("attest: enrol subject: %w", err)
	}
	return Statement{
		Type: StatementType, Kind: KindEnrol, Operator: operator, KeyID: keyID,
		Subject: subject, IssuedAt: issued.UTC().Format(time.RFC3339),
	}, nil
}

// Sign canonicalises s and returns a DSSE envelope signed by priv.
func Sign(priv ed25519.PrivateKey, s Statement) (Envelope, error) {
	payload, err := s.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{signature(priv, PayloadType, payload)},
	}, nil
}

// signature is priv's signature over the PAE of payload as payloadType.
func signature(priv ed25519.PrivateKey, payloadType string, payload []byte) Signature {
	// ed25519.PrivateKey.Public always returns an ed25519.PublicKey.
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, PAE(payloadType, payload))
	return Signature{KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}
}

// AddSignature signs env's existing payload with another key and appends the
// signature — one payload, several signers, as separation of duties needs.
func AddSignature(env Envelope, priv ed25519.PrivateKey) (Envelope, error) {
	payload, err := openPayload(env, PayloadType)
	if err != nil {
		return env, err
	}
	env.Signatures = append(env.Signatures, signature(priv, env.PayloadType, payload))
	return env, nil
}

// openPayload returns env's payload, if env carries payloadType.
func openPayload(env Envelope, payloadType string) ([]byte, error) {
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("attest: unexpected payloadType %q", env.PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("attest: decode payload: %w", err)
	}
	return payload, nil
}

// KeyResolver returns the public key enrolled for a key id.
type KeyResolver func(keyID string) (ed25519.PublicKey, bool)

// Verified is one valid signature on an envelope and the statement it covers.
type Verified struct {
	KeyID     string
	Statement Statement
}

// Verify checks every signature on env against keys and returns one Verified
// per valid signature. It errors when the payloadType is not ours, the payload
// is not a canonical statement, or no signature verifies — so a caller can
// never mistake "zero valid signers" for success.
func Verify(env Envelope, keys KeyResolver) ([]Verified, error) {
	payload, err := openPayload(env, PayloadType)
	if err != nil {
		return nil, err
	}
	stmt, err := ParseStatement(payload)
	if err != nil {
		return nil, err
	}
	signers := validSigners(env, payload, keys)
	if len(signers) == 0 {
		return nil, errors.New("attest: no valid signature")
	}
	out := make([]Verified, 0, len(signers))
	for _, id := range signers {
		out = append(out, Verified{KeyID: id, Statement: stmt})
	}
	return out, nil
}

// validSigners are the key ids whose signatures on env verify over payload.
func validSigners(env Envelope, payload []byte, keys KeyResolver) []string {
	pae := PAE(env.PayloadType, payload)
	var out []string
	for _, s := range env.Signatures {
		pub, ok := keys(s.KeyID)
		if !ok {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, pae, sig) {
			out = append(out, s.KeyID)
		}
	}
	return out
}
