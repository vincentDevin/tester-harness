// Package auditverify checks an engagement's audit bundle offline. It trusts
// only what its caller pins: the instance key's id, operator key ids, and
// witness copies of chain checkpoints. Every check passes, fails or is skipped,
// with the reason. It depends on no database, network or harness package.
package auditverify

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/subject"
)

// Outcomes of a check.
const (
	Pass = "pass"
	Fail = "fail"
	Skip = "skip"
)

// Check is the outcome of one check. Notes name each row or record that
// failed or deserves saying.
type Check struct {
	Name    string   `json:"name"`
	Outcome string   `json:"outcome"`
	Detail  string   `json:"detail,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Options are what the caller trusts, obtained apart from the bundle.
type Options struct {
	// InstanceKeyID pins the instance key; empty leaves it unpinned.
	InstanceKeyID string
	// OperatorKeyIDs pin operator keys: a sign-off by any other fails.
	OperatorKeyIDs []string
	// Witnesses are copies of signed chain checkpoints kept apart from the
	// harness, as a witness alert target received them.
	Witnesses []attest.Envelope
}

// Report is a bundle's verification.
type Report struct {
	Engagement      auditbundle.Engagement `json:"engagement"`
	Depth           string                 `json:"depth"`
	InstancePinned  bool                   `json:"instance_pinned"`
	OperatorsPinned bool                   `json:"operators_pinned"`
	Checks          []Check                `json:"checks"`
}

// OK is whether no check failed.
func (r Report) OK() bool {
	return !slices.ContainsFunc(r.Checks, func(c Check) bool { return c.Outcome == Fail })
}

// Verify checks a bundle that auditbundle.Read accepted.
func Verify(b *auditbundle.Bundle, opts Options) Report {
	v := &verifier{b: b, opts: opts, hashAt: map[int64]string{}, signoffs: map[int64]auditbundle.Signoff{},
		statements: map[int64]attest.Statement{}, keys: map[string]operatorKey{}}
	r := Report{Engagement: b.Manifest.Engagement, Depth: b.Manifest.Depth, InstancePinned: opts.InstanceKeyID != "", OperatorsPinned: len(opts.OperatorKeyIDs) > 0}
	r.Checks = []Check{
		{Name: "archive", Outcome: Pass, Detail: fmt.Sprintf("%d members match the manifest", len(b.Manifest.Members))},
		v.instance(), v.manifest(), v.chain(), v.checkpoints(), v.operators(), v.signoffChecks(),
		v.roes(), v.anchors(), v.actions(), v.evidence(), v.blobs(), v.authorizationDocument(),
	}
	return r
}

type operatorKey struct {
	auditbundle.OperatorKey
	operator auditbundle.Operator
}

type verifier struct {
	b          *auditbundle.Bundle
	opts       Options
	pub        ed25519.PublicKey
	hashAt     map[int64]string
	entries    []auditchain.Entry
	keys       map[string]operatorKey
	signoffs   map[int64]auditbundle.Signoff
	statements map[int64]attest.Statement
	roeRecords []auditbundle.RoE
}

// member is the bundle's member of kind, if it has one.
func (v *verifier) member(kind string) ([]byte, bool) {
	for _, m := range v.b.Manifest.Members {
		if m.Kind == kind {
			return v.b.Members[m.Path], true
		}
	}
	return nil, false
}

// records decodes an .ndjson member, one T per line.
func records[T any](data []byte) ([]T, error) {
	var out []T
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		var r T
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("line %d: %w", len(out)+1, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

func failed(name string, notes []string, passed string) Check {
	if len(notes) > 0 {
		return Check{Name: name, Outcome: Fail, Detail: fmt.Sprintf("%d failed", len(notes)), Notes: notes}
	}
	return Check{Name: name, Outcome: Pass, Detail: passed}
}

func (v *verifier) instance() Check {
	const name = "instance key"
	data, ok := v.member(auditbundle.KindInstance)
	if !ok {
		return Check{Name: name, Outcome: Fail, Detail: "the bundle carries no instance key"}
	}
	var in auditbundle.Instance
	if err := json.Unmarshal(data, &in); err != nil || len(in.PublicKey) != ed25519.PublicKeySize || attest.KeyID(in.PublicKey) != in.KeyID {
		return Check{Name: name, Outcome: Fail, Detail: "instance.json does not hold a key whose id it names"}
	}
	switch v.opts.InstanceKeyID {
	case "":
		v.pub = in.PublicKey
		return Check{Name: name, Outcome: Skip, Detail: "instance key not pinned: the bundle vouches for its own key " + in.KeyID + "; pin the id you obtained elsewhere"}
	case in.KeyID:
		v.pub = in.PublicKey
		return Check{Name: name, Outcome: Pass, Detail: "the pinned key " + in.KeyID}
	}
	return Check{Name: name, Outcome: Fail, Detail: fmt.Sprintf("the bundle's key %s is not the pinned %s", in.KeyID, v.opts.InstanceKeyID)}
}

func (v *verifier) manifest() Check {
	const name = "manifest signature"
	if v.pub == nil {
		return Check{Name: name, Outcome: Skip, Detail: "no instance key to check it against"}
	}
	if _, err := v.b.VerifySignature(v.pub); err != nil {
		return Check{Name: name, Outcome: Fail, Detail: err.Error()}
	}
	return Check{Name: name, Outcome: Pass, Detail: "signed by the instance key"}
}

func (v *verifier) chain() Check {
	const name = "chain"
	data, _ := v.member(auditbundle.KindChain)
	seg := v.b.Manifest.Segment
	entries, err := auditbundle.ChainEntries(data, seg.FirstPrevHash)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "chain.ndjson: " + err.Error()}
	}
	if len(entries) == 0 {
		return Check{Name: name, Outcome: Pass, Detail: "the engagement has no sealed history"}
	}
	v.entries = entries
	res := auditchain.Verify(slices.Values(entries))
	if !res.Intact {
		return Check{Name: name, Outcome: Fail, Detail: fmt.Sprintf("chain.ndjson row %d: %s", res.Break.RowID, res.Break.Reason)}
	}
	for _, e := range entries {
		v.hashAt[e.RowID] = e.Hash
	}
	if res.Head != seg.HeadHash || res.LastID != seg.LastRowID || res.FirstID != seg.FirstRowID {
		return Check{Name: name, Outcome: Fail, Detail: fmt.Sprintf("the chain runs rows %d to %d, head %s; the manifest says %d to %d, head %s",
			res.FirstID, res.LastID, res.Head, seg.FirstRowID, seg.LastRowID, seg.HeadHash)}
	}
	c := Check{Name: name, Outcome: Pass, Detail: fmt.Sprintf("%d rows link from %d to %d", res.Checked, res.FirstID, res.LastID)}
	if res.Unverifiable > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("%d format-1 stubs: link not verifiable (v1)", res.Unverifiable))
	}
	return c
}

// checkpointSubject is what a chain checkpoint commits to.
type checkpointSubject struct {
	RowID    int64  `json:"row_id"`
	HeadHash string `json:"head_hash"`
}

// signedCheckpoint verifies a checkpoint envelope against the instance key.
func (v *verifier) signedCheckpoint(env attest.Envelope) (checkpointSubject, error) {
	stmt, err := attest.VerifyInstance(env, v.pub, attest.KindChainCheckpoint)
	if err != nil {
		return checkpointSubject{}, err
	}
	var sub checkpointSubject
	if err := json.Unmarshal(stmt.Subject, &sub); err != nil {
		return checkpointSubject{}, fmt.Errorf("subject: %w", err)
	}
	return sub, nil
}

func (v *verifier) checkpoints() Check {
	const name = "checkpoints"
	if v.pub == nil {
		return Check{Name: name, Outcome: Skip, Detail: "no instance key to check them against"}
	}
	data, _ := v.member(auditbundle.KindChainCheckpoints)
	cps, err := records[auditbundle.ChainCheckpoint](data)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "chain_checkpoints.ndjson: " + err.Error()}
	}
	if len(cps) == 0 && len(v.opts.Witnesses) == 0 {
		return Check{Name: name, Outcome: Skip, Detail: "no signed checkpoint covers the segment yet"}
	}
	var fails, notes []string
	seg, ending := v.b.Manifest.Segment, false
	for _, cp := range cps {
		var env attest.Envelope
		var sub checkpointSubject
		err := json.Unmarshal(cp.Envelope, &env)
		if err == nil {
			sub, err = v.signedCheckpoint(env)
		}
		switch hash := v.hashAt[sub.RowID]; {
		case err != nil:
			fails = append(fails, fmt.Sprintf("chain_checkpoints.ndjson: checkpoint %d does not verify: %v", cp.ID, err))
		case hash != sub.HeadHash:
			fails = append(fails, fmt.Sprintf("chain_checkpoints.ndjson: checkpoint %d signs row %d as %s; the chain has %q", cp.ID, sub.RowID, sub.HeadHash, hash))
		case cp.ID == seg.CheckpointID:
			ending = sub.RowID == seg.LastRowID
		}
	}
	if seg.CheckpointID != 0 && !ending && len(fails) == 0 {
		fails = append(fails, fmt.Sprintf("the segment ends at checkpoint %d, which does not sign its last row", seg.CheckpointID))
	}
	for i, env := range v.opts.Witnesses {
		sub, err := v.signedCheckpoint(env)
		hash, inSegment := v.hashAt[sub.RowID]
		switch {
		case err != nil:
			fails = append(fails, fmt.Sprintf("witness %d does not verify against the instance key: %v", i+1, err))
		case !inSegment:
			notes = append(notes, fmt.Sprintf("witness %d signs row %d, outside the segment: not compared", i+1, sub.RowID))
		case hash != sub.HeadHash:
			fails = append(fails, fmt.Sprintf("witness %d signs row %d as %s; the bundle has %s: history was rewritten after the witness was taken",
				i+1, sub.RowID, sub.HeadHash, hash))
		}
	}
	c := failed(name, fails, fmt.Sprintf("%d checkpoints and %d witnesses agree with the chain", len(cps), len(v.opts.Witnesses)))
	c.Notes = append(c.Notes, notes...)
	return c
}

func (v *verifier) operators() Check {
	const name = "operator keys"
	data, _ := v.member(auditbundle.KindOperators)
	var ops auditbundle.Operators
	if err := json.Unmarshal(data, &ops); err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "operators.json: " + err.Error()}
	}
	var notes, asserted []string
	for _, op := range ops.Operators {
		for _, k := range op.Keys {
			if len(k.PublicKey) != ed25519.PublicKeySize || attest.KeyID(k.PublicKey) != k.KeyID {
				notes = append(notes, fmt.Sprintf("operators.json: %s's key %s is not the public key it lists", op.Handle, k.KeyID))
				continue
			}
			v.keys[k.KeyID] = operatorKey{OperatorKey: k, operator: op}
			if len(k.EnrolEnvelope) == 0 {
				asserted = append(asserted, fmt.Sprintf("%s's key %s: enrolled before proofs were kept; its binding rests on the instance", op.Handle, k.KeyID))
				continue
			}
			if err := checkEnrolment(k, op.Handle); err != nil {
				notes = append(notes, fmt.Sprintf("operators.json: %s's key %s: %v", op.Handle, k.KeyID, err))
			}
		}
	}
	c := failed(name, notes, fmt.Sprintf("%d keys prove which operator they belong to", len(v.keys)-len(asserted)))
	c.Notes = append(c.Notes, asserted...)
	return c
}

// checkEnrolment checks a key's proof of possession names it and its operator.
func checkEnrolment(k auditbundle.OperatorKey, handle string) error {
	var env attest.Envelope
	if err := json.Unmarshal(k.EnrolEnvelope, &env); err != nil {
		return fmt.Errorf("enrolment proof: %w", err)
	}
	vs, err := attest.Verify(env, func(id string) (ed25519.PublicKey, bool) { return k.PublicKey, id == k.KeyID })
	if err != nil {
		return fmt.Errorf("enrolment proof: %w", err)
	}
	if s := vs[0].Statement; s.Kind != attest.KindEnrol || s.Operator != handle || s.KeyID != k.KeyID {
		return fmt.Errorf("the enrolment proof names %s's key %s", s.Operator, s.KeyID)
	}
	return nil
}

func (v *verifier) signoffChecks() Check {
	const name = "sign-offs"
	data, _ := v.member(auditbundle.KindSignoffs)
	sfs, err := records[auditbundle.Signoff](data)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "signoffs.ndjson: " + err.Error()}
	}
	var notes []string
	for _, sf := range sfs {
		v.signoffs[sf.ID] = sf
		stmt, err := v.signoff(sf)
		if err != nil {
			notes = append(notes, fmt.Sprintf("signoffs.ndjson: sign-off %d: %v", sf.ID, err))
			continue
		}
		v.statements[sf.ID] = stmt
	}
	return failed(name, notes, fmt.Sprintf("%d sign-offs verify against their operators' keys", len(sfs)))
}

// signoff checks one sign-off: its bytes are what was signed, the signature
// is its key's, the key was in good standing when it signed, and, when
// operator keys are pinned, the key is one of them.
func (v *verifier) signoff(sf auditbundle.Signoff) (attest.Statement, error) {
	var env attest.Envelope
	if err := json.Unmarshal(sf.Envelope, &env); err != nil {
		return attest.Statement{}, fmt.Errorf("envelope: %w", err)
	}
	if payload, err := base64.StdEncoding.DecodeString(env.Payload); err != nil || !bytes.Equal(payload, sf.Statement) {
		return attest.Statement{}, fmt.Errorf("the stored statement is not the signed one")
	}
	k, ok := v.keys[sf.KeyID]
	if !ok {
		return attest.Statement{}, fmt.Errorf("signed by key %s, which operators.json does not hold", sf.KeyID)
	}
	if len(v.opts.OperatorKeyIDs) > 0 && !slices.Contains(v.opts.OperatorKeyIDs, sf.KeyID) {
		return attest.Statement{}, fmt.Errorf("signed by key %s, which is not pinned", sf.KeyID)
	}
	vs, err := attest.Verify(env, func(id string) (ed25519.PublicKey, bool) { return k.PublicKey, id == sf.KeyID })
	if err != nil {
		return attest.Statement{}, err
	}
	stmt := vs[0].Statement
	if stmt.KeyID != sf.KeyID || stmt.Operator != k.operator.Handle {
		return attest.Statement{}, fmt.Errorf("the statement names %s's key %s", stmt.Operator, stmt.KeyID)
	}
	signed, err := time.Parse(time.RFC3339Nano, sf.CreatedAt)
	if err != nil {
		return attest.Statement{}, fmt.Errorf("created_at: %w", err)
	}
	state := subject.KeyState{KeyID: sf.KeyID, Operator: k.operator.Handle}
	state.RevokedAt, state.CompromisedSince, state.DisabledAt = when(k.RevokedAt), when(k.CompromisedSince), when(k.operator.DisabledAt)
	if err := state.At(signed); err != nil {
		return attest.Statement{}, err
	}
	return stmt, nil
}

// when parses a bundle time; "" is never.
func when(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

func (v *verifier) roes() Check {
	const name = "rules of engagement"
	data, _ := v.member(auditbundle.KindRoE)
	roes, err := records[auditbundle.RoE](data)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "roe.ndjson: " + err.Error()}
	}
	v.roeRecords = roes
	var notes, attested []string
	for _, r := range roes {
		hash, err := subject.ContentHash(v.b.Manifest.Engagement.ID, r.Version, r.Document, r.Narrative)
		switch {
		case err != nil || hash != r.ContentHash:
			notes = append(notes, fmt.Sprintf("roe.ndjson: version %d's content hashes to %s, not the recorded %s", r.Version, hash, r.ContentHash))
			continue
		case r.SignoffID == 0:
			attested = append(attested, fmt.Sprintf("version %d was attested by name (%s), unsigned", r.Version, r.SignedBy))
			continue
		}
		stmt, ok := v.statements[r.SignoffID]
		var sub subject.RoE
		if !ok || json.Unmarshal(stmt.Subject, &sub) != nil || sub.RoEID != r.ID || sub.Version != r.Version || sub.ContentHash != hash {
			notes = append(notes, fmt.Sprintf("roe.ndjson: version %d is not what its sign-off %d approved", r.Version, r.SignoffID))
		}
	}
	c := failed(name, notes, fmt.Sprintf("%d versions are what their sign-offs approved", len(roes)-len(attested)))
	c.Notes = append(c.Notes, attested...)
	return c
}

func (v *verifier) anchors() Check {
	const name = "anchors"
	var notes []string
	n := 0
	for id, stmt := range v.statements {
		if stmt.ChainRowID == 0 {
			continue
		}
		n++
		if hash := v.hashAt[stmt.ChainRowID]; hash != stmt.ChainHead {
			notes = append(notes, fmt.Sprintf("sign-off %d was signed after row %d as %s; the chain has %q", id, stmt.ChainRowID, stmt.ChainHead, hash))
		}
	}
	slices.Sort(notes)
	return failed(name, notes, fmt.Sprintf("%d sign-offs are anchored where the chain says", n))
}

// actionTypes are the rows that record an agent acting or being refused.
var actionTypes = []string{"tool_call", "scope_violation", "tool_acl_violation"}

func (v *verifier) actions() Check {
	const name = "actions"
	var notes []string
	actions, unsigned := 0, 0
	roes := map[int64]bool{}
	for _, r := range v.roeRecords {
		roes[r.ID] = true
	}
	for _, e := range v.entries {
		if e.Row == nil || e.Row.EngagementID != v.b.Manifest.Engagement.ID || !slices.Contains(actionTypes, e.Row.EventType) {
			continue
		}
		actions++
		var refs struct {
			RoEID     int64 `json:"roe_id"`
			SignoffID int64 `json:"signoff_id"`
		}
		_ = json.Unmarshal([]byte(e.Row.Payload), &refs)
		switch {
		case refs.SignoffID != 0 && v.signoffs[refs.SignoffID].ID == 0:
			notes = append(notes, fmt.Sprintf("chain.ndjson row %d names sign-off %d, which the bundle does not hold", e.RowID, refs.SignoffID))
		case refs.RoEID != 0 && !roes[refs.RoEID]:
			notes = append(notes, fmt.Sprintf("chain.ndjson row %d names RoE %d, which the bundle does not hold", e.RowID, refs.RoEID))
		case refs.RoEID == 0 && refs.SignoffID == 0:
			unsigned++
		}
	}
	c := failed(name, notes, fmt.Sprintf("%d actions name the RoE and sign-off they ran under", actions-unsigned))
	if unsigned > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("%d actions ran without a signed RoE", unsigned))
	}
	return c
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (v *verifier) evidence() Check {
	const name = "evidence"
	data, ok := v.member(auditbundle.KindEvidence)
	if !ok {
		return Check{Name: name, Outcome: Skip, Detail: "the engagement has no evidence references"}
	}
	refs, err := records[auditbundle.Evidence](data)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "evidence.ndjson: " + err.Error()}
	}
	var notes []string
	for i, r := range refs {
		if !sha256Hex.MatchString(r.SHA256) {
			notes = append(notes, fmt.Sprintf("evidence.ndjson line %d: %q is not a SHA-256 address", i+1, r.SHA256))
		}
	}
	return failed(name, notes, fmt.Sprintf("%d references are well formed", len(refs)))
}

// blobs checks a full bundle's evidence: each blob is kept at its address,
// and every address the evidence index or a finding cites is held or listed
// as no longer stored.
func (v *verifier) blobs() Check {
	const name = "evidence blobs"
	listed, ok := v.member(auditbundle.KindEvidenceMissing)
	if !ok {
		return Check{Name: name, Outcome: Skip, Detail: "the bundle holds no evidence blobs: an audit bundle, or one exported without them"}
	}
	missing, err := records[auditbundle.EvidenceMissing](listed)
	if err != nil {
		return Check{Name: name, Outcome: Fail, Detail: "evidence_missing.ndjson: " + err.Error()}
	}
	held, notes := map[string]bool{}, []string{}
	for _, m := range v.b.Manifest.Members {
		if m.Kind != auditbundle.KindEvidenceBlob {
			continue
		}
		if m.Path != auditbundle.BlobPath(m.SHA256) {
			notes = append(notes, fmt.Sprintf("%s does not hash to its name", m.Path))
		}
		held[m.SHA256] = true
	}
	gone := map[string]bool{}
	for _, m := range missing {
		gone[m.SHA256] = true
	}
	cite := func(where, sha string) {
		if !held[sha] && !gone[sha] {
			notes = append(notes, fmt.Sprintf("%s cites %s, which the bundle neither holds nor lists as missing", where, sha))
		}
	}
	if data, ok := v.member(auditbundle.KindEvidence); ok {
		refs, err := records[auditbundle.Evidence](data)
		if err != nil {
			return Check{Name: name, Outcome: Fail, Detail: "evidence.ndjson: " + err.Error()}
		}
		for i, r := range refs {
			cite(fmt.Sprintf("evidence.ndjson line %d", i+1), r.SHA256)
		}
	}
	if data, ok := v.member(auditbundle.KindFindings); ok {
		findings, err := records[auditbundle.Finding](data)
		if err != nil {
			return Check{Name: name, Outcome: Fail, Detail: "findings.ndjson: " + err.Error()}
		}
		for _, f := range findings {
			for _, sha := range f.Evidence {
				cite(fmt.Sprintf("finding %d", f.ID), sha)
			}
		}
	}
	if data, ok := v.member(auditbundle.KindHTTPExchanges); ok {
		exchanges, err := records[auditbundle.HTTPExchange](data)
		if err != nil {
			return Check{Name: name, Outcome: Fail, Detail: "http_exchanges.ndjson: " + err.Error()}
		}
		for _, e := range exchanges {
			cite(fmt.Sprintf("HTTP exchange %s", e.CaptureID), e.EvidenceSHA256)
		}
	}
	c := failed(name, notes, fmt.Sprintf("%d blobs hash to their addresses; every cited address is held or listed", len(held)))
	if len(missing) > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("%d cited blobs were no longer stored when the bundle was exported", len(missing)))
	}
	return c
}

// authorizationDocument checks the authorization's document, when the bundle
// holds it, against the digest the authorization records.
func (v *verifier) authorizationDocument() Check {
	const name = "authorization document"
	doc, ok := v.member(auditbundle.KindAuthorizationDocument)
	if !ok {
		return Check{Name: name, Outcome: Skip, Detail: "the bundle does not hold the authorization's document"}
	}
	var a auditbundle.Authorization
	if data, _ := v.member(auditbundle.KindAuthorization); json.Unmarshal(data, &a) != nil {
		return Check{Name: name, Outcome: Fail, Detail: "the document is held, but authorization.json is not readable"}
	}
	if sum := sha256.Sum256(doc); hex.EncodeToString(sum[:]) != a.DocumentSHA256 {
		return Check{Name: name, Outcome: Fail, Detail: "the document is not the one authorization.json records"}
	}
	return Check{Name: name, Outcome: Pass, Detail: "the document is the one authorization.json records"}
}
