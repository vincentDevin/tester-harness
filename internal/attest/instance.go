package attest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Instance statements are what the harness instance itself asserts, signed by
// its own key rather than an operator's. They carry their own payload type,
// which the signature covers, so an instance statement never verifies as an
// operator sign-off, nor a sign-off as an instance statement.
const (
	InstanceStatementType = "tester-harness/instance/v1"
	InstancePayloadType   = "application/vnd.tester-harness.instance+json"

	// KindChainCheckpoint commits to the activity chain's head.
	KindChainCheckpoint = "chain_checkpoint"
	// KindBundleManifest commits to the contents of an audit export.
	KindBundleManifest = "bundle_manifest"
)

// InstanceStatement is what the instance signs. As with Statement, its
// canonical JSON is the signed payload.
type InstanceStatement struct {
	Type     string          `json:"type"`
	Kind     string          `json:"kind"`
	KeyID    string          `json:"key_id"`
	Subject  json.RawMessage `json:"subject"`
	IssuedAt string          `json:"issued_at"`
}

// Canonical returns the statement's canonical JSON.
func (s InstanceStatement) Canonical() ([]byte, error) { return canonicalJSON(s) }

// ParseInstanceStatement decodes a canonical instance statement, as strictly
// as ParseStatement.
func ParseInstanceStatement(raw []byte) (InstanceStatement, error) {
	var s InstanceStatement
	if err := parseCanonical(raw, &s); err != nil {
		return InstanceStatement{}, err
	}
	return s, nil
}

// SignInstance signs a statement of kind about subject, issued at issued, with
// the instance key priv. The statement names the key that signs it.
func SignInstance(priv ed25519.PrivateKey, kind string, subject any, issued time.Time) (Envelope, error) {
	if kind != KindChainCheckpoint && kind != KindBundleManifest {
		return Envelope{}, fmt.Errorf("attest: unknown instance statement kind %q", kind)
	}
	raw, err := json.Marshal(subject)
	if err != nil {
		return Envelope{}, fmt.Errorf("attest: %s subject: %w", kind, err)
	}
	// ed25519.PrivateKey.Public always returns an ed25519.PublicKey.
	pub := priv.Public().(ed25519.PublicKey)
	payload, err := InstanceStatement{
		Type: InstanceStatementType, Kind: kind, KeyID: KeyID(pub),
		Subject: raw, IssuedAt: issued.UTC().Format(time.RFC3339),
	}.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		PayloadType: InstancePayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{signature(priv, InstancePayloadType, payload)},
	}, nil
}

// VerifyInstance checks that env is an instance statement of kind, signed by
// pub and naming it, and returns the statement. A sign-off, a statement of
// another kind, or one pub did not sign is refused.
func VerifyInstance(env Envelope, pub ed25519.PublicKey, kind string) (InstanceStatement, error) {
	payload, err := openPayload(env, InstancePayloadType)
	if err != nil {
		return InstanceStatement{}, err
	}
	stmt, err := ParseInstanceStatement(payload)
	if err != nil {
		return InstanceStatement{}, err
	}
	id := KeyID(pub)
	if len(validSigners(env, payload, func(k string) (ed25519.PublicKey, bool) { return pub, k == id })) == 0 {
		return InstanceStatement{}, errors.New("attest: no valid signature")
	}
	switch {
	case stmt.Type != InstanceStatementType:
		return InstanceStatement{}, fmt.Errorf("attest: unexpected statement type %q", stmt.Type)
	case stmt.Kind != kind:
		return InstanceStatement{}, fmt.Errorf("attest: a %s statement, not a %s", stmt.Kind, kind)
	case stmt.KeyID != id:
		return InstanceStatement{}, errors.New("attest: the statement names a key other than its signer")
	}
	return stmt, nil
}
