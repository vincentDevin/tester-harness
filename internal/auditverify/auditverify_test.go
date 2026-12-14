package auditverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/build"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/subject"
)

const engagementID = 7

type keySigner struct{ priv ed25519.PrivateKey }

func (k keySigner) Sign(kind string, sub any, at time.Time) (attest.Envelope, error) {
	return attest.SignInstance(k.priv, kind, sub, at)
}

type row struct {
	id         int64
	engagement int64
	eventType  string
	payload    string
}

// fixture is an engagement's record, rendered into a bundle by bundle(). Tests
// change it to tamper the way someone holding the instance key could, the
// chain re-sealed and the manifest re-signed, or reach into the rendered
// members with edit.
type fixture struct {
	t          *testing.T
	inst, op   ed25519.PrivateKey
	opKeyID    string
	handle     string
	rows       []row
	roeDoc     string
	signedAt   time.Time
	anchor     int64
	compromise string
	enrolAs    string
	evidence   []auditbundle.Evidence
	extra      []auditbundle.Content
	noInstance bool
	edit       func(path string, data []byte) []byte
	// signer signs the manifest, enrolSigner the enrolment proof; both are
	// the honest keys unless a test swaps them.
	signer, enrolSigner ed25519.PrivateKey
	checkpointHead      string
	segmentHead         string
	noEnrol, attested   bool
}

func newFixture(t *testing.T) *fixture {
	inst := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	op := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	return &fixture{
		t: t, inst: inst, op: op, opKeyID: attest.KeyID(op.Public().(ed25519.PublicKey)), handle: "alice",
		rows: []row{
			{1, 9, "tool_call", `{"other":"engagement"}`},
			{2, engagementID, "roe_signed", `{"roe_id":10,"signoff_id":20}`},
			{3, 9, "tool_call", `{"other":"engagement"}`},
			{4, engagementID, "tool_call", `{"roe_id":10,"signoff_id":20}`},
			{5, engagementID, "tool_call", `{}`},
		},
		roeDoc: `{"scope":{"hostnames":["app.example.com"]}}`, signedAt: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		anchor: 2, enrolAs: "alice", signer: inst, enrolSigner: op,
		evidence: []auditbundle.Evidence{{SHA256: strings.Repeat("a", 64), Kind: "tool_output", RefTable: "tool_runs", RefID: "r1", Basis: "produced", CreatedAt: "2026-01-02T03:00:00Z"}},
	}
}

func (f *fixture) chain() ([]auditchain.Entry, []byte) {
	var entries []auditchain.Entry
	var out bytes.Buffer
	prev := ""
	for _, r := range f.rows {
		content := auditchain.Row{ID: r.id, EventType: r.eventType, Source: "agent", EngagementID: r.engagement,
			Payload: r.payload, CreatedAt: time.Unix(r.id, 0).UTC()}
		leaf := auditchain.Leaf(content)
		e := auditchain.Entry{Version: auditchain.V2, RowID: r.id, Row: &content, Leaf: leaf, PrevHash: prev, Hash: auditchain.Link(prev, leaf)}
		entries, prev = append(entries, e), e.Hash
		var line any = auditbundle.StubLine{RowID: r.id, Version: auditchain.V2, Stub: true, Leaf: leaf}
		if r.engagement == engagementID {
			l, err := auditchain.LineOf(e)
			if err != nil {
				f.t.Fatal(err)
			}
			line = l
		}
		raw, _ := json.Marshal(line)
		out.Write(append(raw, '\n'))
	}
	return entries, out.Bytes()
}

// checkpointAt is the instance's signed checkpoint of the chain's head.
func (f *fixture) checkpointAt(entries []auditchain.Entry) attest.Envelope {
	last := entries[len(entries)-1]
	head := last.Hash
	if f.checkpointHead != "" {
		head = f.checkpointHead
	}
	env, err := attest.SignInstance(f.inst, attest.KindChainCheckpoint,
		map[string]any{"row_id": last.RowID, "head_hash": head, "sealed_rows": len(entries), "created_at": "x", "previous_checkpoint_hash": ""}, time.Unix(0, 0))
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

func (f *fixture) bundle() *auditbundle.Bundle {
	t := f.t
	entries, chain := f.chain()
	hashAt := map[int64]string{}
	for _, e := range entries {
		hashAt[e.RowID] = e.Hash
	}
	cp, _ := json.Marshal(f.checkpointAt(entries))
	last := entries[len(entries)-1]
	checkpoints, _ := json.Marshal(auditbundle.ChainCheckpoint{ID: 3, RowID: last.RowID, HeadHash: last.Hash, SealedRows: 5, KeyID: attest.KeyID(f.inst.Public().(ed25519.PublicKey)), Envelope: cp})

	content, err := subject.ContentHash(engagementID, 1, []byte(f.roeDoc), "plan")
	if err != nil {
		t.Fatal(err)
	}
	roeSubject, _ := json.Marshal(subject.RoE{RoEID: 10, Version: 1, ContentHash: content})
	stmt := attest.Statement{Type: attest.StatementType, Kind: "roe", Operator: "alice", KeyID: f.opKeyID, EngagementID: engagementID,
		Subject: roeSubject, ChainHead: hashAt[f.anchor], ChainRowID: f.anchor, IssuedAt: f.signedAt.Format(time.RFC3339)}
	env, err := attest.Sign(f.op, stmt)
	if err != nil {
		t.Fatal(err)
	}
	statement, _ := stmt.Canonical()
	envRaw, _ := json.Marshal(env)
	signoff, _ := json.Marshal(auditbundle.Signoff{ID: 20, Kind: "roe", EngagementID: engagementID, Statement: statement, Envelope: envRaw,
		OperatorID: 1, KeyID: f.opKeyID, ChainRowID: f.anchor, ChainHead: hashAt[f.anchor], CreatedAt: f.signedAt.Format(time.RFC3339Nano)})
	roeSignoff := int64(20)
	if f.attested {
		roeSignoff = 0
	}
	roe, _ := json.Marshal(auditbundle.RoE{ID: 10, Version: 1, Status: "signed", Document: json.RawMessage(f.roeDoc), Narrative: "plan",
		ContentHash: content, SignedBy: "alice", SignedAt: f.signedAt.Format(time.RFC3339Nano), SignoffID: roeSignoff})

	enrol, err := attest.EnrolStatement(f.enrolAs, f.opKeyID, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	enrolEnv, _ := attest.Sign(f.enrolSigner, enrol)
	enrolRaw, _ := json.Marshal(enrolEnv)
	if f.noEnrol {
		enrolRaw = nil
	}
	operators, _ := json.Marshal(auditbundle.Operators{Operators: []auditbundle.Operator{{ID: 1, Handle: f.handle, CreatedAt: "2026-01-01T00:00:00Z",
		Keys: []auditbundle.OperatorKey{{KeyID: f.opKeyID, Algorithm: "ed25519", PublicKey: f.op.Public().(ed25519.PublicKey),
			EnrolledAt: "2026-01-01T00:00:00Z", CompromisedSince: f.compromise, EnrolEnvelope: enrolRaw}}}}})

	members := []auditbundle.Content{
		{Kind: auditbundle.KindChain, Data: chain, Records: len(entries)},
		{Kind: auditbundle.KindChainCheckpoints, Data: append(checkpoints, '\n'), Records: 1},
		{Kind: auditbundle.KindSignoffs, Data: append(signoff, '\n'), Records: 1},
		{Kind: auditbundle.KindRoE, Data: append(roe, '\n'), Records: 1},
		{Kind: auditbundle.KindOperators, Data: append(operators, '\n'), Records: 1},
	}
	if !f.noInstance {
		inst, _ := json.Marshal(auditbundle.Instance{KeyID: attest.KeyID(f.inst.Public().(ed25519.PublicKey)), Algorithm: "ed25519", PublicKey: f.inst.Public().(ed25519.PublicKey)})
		members = append(members, auditbundle.Content{Kind: auditbundle.KindInstance, Data: inst, Records: 1})
	}
	if f.evidence != nil {
		var ev bytes.Buffer
		for _, e := range f.evidence {
			raw, _ := json.Marshal(e)
			ev.Write(append(raw, '\n'))
		}
		members = append(members, auditbundle.Content{Kind: auditbundle.KindEvidence, Data: ev.Bytes(), Records: len(f.evidence)})
	}
	members = append(members, f.extra...)
	if f.edit != nil {
		for i, m := range members {
			members[i].Data = f.edit(m.Kind, m.Data)
		}
	}
	head := last.Hash
	if f.segmentHead != "" {
		head = f.segmentHead
	}
	m := auditbundle.Manifest{Depth: "audit", Engagement: auditbundle.Engagement{ID: engagementID, Name: "web"}, ExportedAt: "2026-01-03T00:00:00Z",
		Segment: auditbundle.Segment{FirstRowID: 1, LastRowID: last.RowID, HeadHash: head, CheckpointID: 3}}
	var out bytes.Buffer
	if _, err := auditbundle.Write(&out, m, members, keySigner{f.signer}); err != nil {
		t.Fatal(err)
	}
	b, err := auditbundle.Read(bytes.NewReader(out.Bytes()), auditbundle.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *fixture) instanceKeyID() string { return attest.KeyID(f.inst.Public().(ed25519.PublicKey)) }

func check(t *testing.T, r Report, name, outcome, mention string) {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name != name {
			continue
		}
		text := c.Detail + " " + strings.Join(c.Notes, " ")
		if c.Outcome != outcome || !strings.Contains(text, mention) {
			t.Errorf("%s = %s %q %v; want %s mentioning %q", name, c.Outcome, c.Detail, c.Notes, outcome, mention)
		}
		return
	}
	t.Errorf("no %s check", name)
}

// A clean bundle passes every check against its pinned keys, and says what
// it could not check.
func TestCleanBundlePasses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID(), OperatorKeyIDs: []string{f.opKeyID}})
	if !r.OK() || !r.InstancePinned || !r.OperatorsPinned || r.Engagement.ID != engagementID {
		t.Fatalf("report = %+v", r)
	}
	for _, c := range r.Checks {
		if c.Outcome != Pass && c.Name != "evidence blobs" && c.Name != "authorization document" {
			t.Errorf("%s = %s: %s", c.Name, c.Outcome, c.Detail)
		}
	}
	check(t, r, "actions", Pass, "1 actions ran without a signed RoE")
	check(t, r, "evidence", Pass, "1 references are well formed")
	check(t, r, "evidence blobs", Skip, "an audit bundle")
	check(t, r, "authorization document", Skip, "does not hold")

	unpinned := Verify(f.bundle(), Options{})
	if !unpinned.OK() || unpinned.InstancePinned {
		t.Fatalf("unpinned = %+v", unpinned)
	}
	check(t, unpinned, "instance key", Skip, "instance key not pinned")
	check(t, unpinned, "manifest signature", Pass, "signed by the instance key")
}

// Each tamper fails at the check that should catch it, naming where.
func TestTamperMatrix(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		tamper  func(*fixture)
		opts    func(*fixture) Options
		check   string
		mention string
	}{
		"another instance key": {nil, func(_ *fixture) Options { return Options{InstanceKeyID: strings.Repeat("0", 64)} }, "instance key", "is not the pinned"},
		"no instance key":      {func(f *fixture) { f.noInstance = true }, nil, "instance key", "carries no instance key"},
		"a chain row altered": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindChain {
					return data
				}
				return bytes.Replace(data, []byte(`"payload_text":"{}"`), []byte(`"payload_text":"{\"roe_id\":99}"`), 1)
			}
		}, nil, "chain", "row 5"},
		"a chain row removed": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindChain {
					return data
				}
				lines := bytes.SplitAfter(data, []byte("\n"))
				return bytes.Join(append(lines[:2:2], lines[3:]...), nil)
			}
		}, nil, "chain", "row 4"},
		"an operator key swapped": {func(f *fixture) {
			other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindOperators {
					return data
				}
				var ops auditbundle.Operators
				_ = json.Unmarshal(data, &ops)
				ops.Operators[0].Keys[0].PublicKey = other
				out, _ := json.Marshal(ops)
				return out
			}
		}, nil, "operator keys", "is not the public key it lists"},
		"an enrolment proof for someone else": {func(f *fixture) { f.enrolAs = "mallory" }, nil, "operator keys", "names mallory's key"},
		"a key compromised before it signed":  {func(f *fixture) { f.compromise = "2026-01-01T12:00:00Z" }, nil, "sign-offs", "was compromised"},
		"a signer that is not pinned":         {nil, func(_ *fixture) Options { return Options{OperatorKeyIDs: []string{"someone-else"}} }, "sign-offs", "is not pinned"},
		"an RoE changed after signing": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindRoE {
					return data
				}
				return bytes.Replace(data, []byte("app.example.com"), []byte("evil.example.com"), 1)
			}
		}, nil, "rules of engagement", "version 1's content hashes"},
		"an anchor that is not on the chain": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindChain {
					return data
				}
				return data
			}
			f.anchor = 3
			f.rows[2].payload = `{"other":"engagement","n":2}`
		}, nil, "anchors", ""},
		"an action naming a missing sign-off": {func(f *fixture) { f.rows[4].payload = `{"signoff_id":77}` }, nil, "actions", "row 5 names sign-off 77"},
		"a malformed evidence address":        {func(f *fixture) { f.evidence[0].SHA256 = "x" }, nil, "evidence", "is not a SHA-256 address"},
		"a manifest signed by another key":    {func(f *fixture) { f.signer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)) }, nil, "manifest signature", "no valid signature"},
		"a checkpoint over another head":      {func(f *fixture) { f.checkpointHead = strings.Repeat("f", 64) }, nil, "checkpoints", "signs row 5 as"},
		"a segment end misstated":             {func(f *fixture) { f.segmentHead = strings.Repeat("e", 64) }, nil, "chain", "the manifest says"},
		"a forged enrolment proof":            {func(f *fixture) { f.enrolSigner = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)) }, nil, "operator keys", "enrolment proof"},
		"a sign-off's bytes replaced": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindSignoffs {
					return data
				}
				var sf auditbundle.Signoff
				_ = json.Unmarshal(bytes.TrimSpace(data), &sf)
				sf.Statement = []byte(`{"kind":"roe"}`)
				out, _ := json.Marshal(sf)
				return append(out, '\n')
			}
		}, nil, "sign-offs", "is not the signed one"},
		"a signer operators.json does not hold": {func(f *fixture) {
			f.edit = func(kind string, data []byte) []byte {
				if kind != auditbundle.KindOperators {
					return data
				}
				return []byte(`{"operators":[]}`)
			}
		}, nil, "sign-offs", "which operators.json does not hold"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			if c.tamper != nil {
				c.tamper(f)
			}
			opts := Options{InstanceKeyID: f.instanceKeyID()}
			if c.opts != nil {
				opts = c.opts(f)
			}
			r := Verify(f.bundle(), opts)
			if c.check == "anchors" {
				// The anchor's statement was signed over row 3's hash, then row
				// 3 changed and the chain was re-sealed: the anchor no longer holds.
				r = Verify(anchorRewritten(t), opts)
			}
			if r.OK() {
				t.Fatalf("a tampered bundle passed: %+v", r)
			}
			check(t, r, c.check, Fail, c.mention)
		})
	}
}

// Every member that does not parse fails the check that reads it.
func TestMalformedMembers(t *testing.T) {
	t.Parallel()
	for kind, check := range map[string]string{
		auditbundle.KindChain: "chain", auditbundle.KindChainCheckpoints: "checkpoints", auditbundle.KindSignoffs: "sign-offs",
		auditbundle.KindRoE: "rules of engagement", auditbundle.KindOperators: "operator keys", auditbundle.KindEvidence: "evidence",
		auditbundle.KindInstance: "instance key",
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.edit = func(k string, data []byte) []byte {
				if k == kind {
					return []byte("not json\n")
				}
				return data
			}
			r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID()})
			for _, c := range r.Checks {
				if c.Name == check && c.Outcome != Fail {
					t.Errorf("%s = %s %q, want a failure", check, c.Outcome, c.Detail)
				}
			}
		})
	}
}

// What a bundle cannot prove is said, not failed: a key enrolled before
// proofs were kept, an RoE attested by name, no evidence, no checkpoint.
func TestWhatABundleCannotProve(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noEnrol, f.attested, f.evidence = true, true, nil
	r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID()})
	if !r.OK() {
		t.Fatalf("report = %+v", r)
	}
	check(t, r, "operator keys", Pass, "its binding rests on the instance")
	check(t, r, "rules of engagement", Pass, "attested by name")
	check(t, r, "evidence", Skip, "no evidence references")

	f = newFixture(t)
	f.noInstance = true
	r = Verify(f.bundle(), Options{})
	check(t, r, "manifest signature", Skip, "no instance key")
	check(t, r, "checkpoints", Skip, "no instance key")
}

// anchorRewritten is a bundle whose sign-off was anchored at row 2, after
// which row 2 was rewritten and the chain re-sealed by someone with the
// instance key; the operator's signature still names the old hash.
func anchorRewritten(t *testing.T) *auditbundle.Bundle {
	f := newFixture(t)
	entries, _ := f.chain()
	oldHead := entries[1].Hash
	f.rows[1].payload = `{"roe_id":10,"signoff_id":20,"rewritten":true}`
	f.edit = func(kind string, data []byte) []byte {
		if kind != auditbundle.KindSignoffs {
			return data
		}
		var sf auditbundle.Signoff
		_ = json.Unmarshal(bytes.TrimSpace(data), &sf)
		var env attest.Envelope
		_ = json.Unmarshal(sf.Envelope, &env)
		vs, _ := attest.Verify(env, func(string) (ed25519.PublicKey, bool) { return f.op.Public().(ed25519.PublicKey), true })
		stmt := vs[0].Statement
		stmt.ChainHead = oldHead
		resigned, _ := attest.Sign(f.op, stmt)
		sf.Statement, _ = stmt.Canonical()
		sf.Envelope, _ = json.Marshal(resigned)
		out, _ := json.Marshal(sf)
		return append(out, '\n')
	}
	return f.bundle()
}

// A witness copy of a checkpoint taken before history was rewritten exposes
// the rewrite, even though the rewritten bundle is otherwise consistent.
func TestWitnessDetectsARewrite(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	entries, _ := f.chain()
	witness := f.checkpointAt(entries)
	if r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID(), Witnesses: []attest.Envelope{witness}}); !r.OK() {
		t.Fatalf("an honest bundle against its witness: %+v", r)
	}

	f.rows[3].payload = `{"roe_id":10,"signoff_id":20,"target":"not what happened"}`
	rewritten := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID()})
	if !rewritten.OK() {
		t.Fatalf("the rewrite should be consistent on its own: %+v", rewritten)
	}
	r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID(), Witnesses: []attest.Envelope{witness}})
	check(t, r, "checkpoints", Fail, "history was rewritten after the witness was taken")

	forged := witness
	forged.Signatures = []attest.Signature{{KeyID: witness.Signatures[0].KeyID, Sig: "AAAA"}}
	r = Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID(), Witnesses: []attest.Envelope{forged}})
	check(t, r, "checkpoints", Fail, "witness 1 does not verify")

	beyond := f.checkpointAt(append(entries, auditchain.Entry{RowID: 99, Hash: "h"}))
	r = Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID(), Witnesses: []attest.Envelope{beyond}})
	check(t, r, "checkpoints", Pass, "outside the segment: not compared")
}

// A bundle that is not its manifest's is refused before any check, and the
// refusal says so.
func TestAFlippedByteIsAMismatch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var out bytes.Buffer
	b := f.bundle()
	members := make([]auditbundle.Content, 0, len(b.Manifest.Members))
	for _, m := range b.Manifest.Members {
		members = append(members, auditbundle.Content{Kind: m.Kind, Data: b.Members[m.Path], Records: m.Records})
	}
	if _, err := auditbundle.Write(&out, b.Manifest, members, keySigner{f.inst}); err != nil {
		t.Fatal(err)
	}
	raw := out.Bytes()
	i := bytes.Index(raw, []byte(`"stub":true`))
	raw[i+8] = 'T'
	if _, err := auditbundle.Read(bytes.NewReader(raw), auditbundle.DefaultLimits); !errors.Is(err, auditbundle.ErrMismatch) {
		t.Errorf("a flipped byte = %v, want ErrMismatch", err)
	}
}

// An offline verifier must not pull in a database, network or harness package.
func TestImportsStayOffline(t *testing.T) {
	t.Parallel()
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"tester-harness/internal/attest": true, "tester-harness/internal/auditbundle": true,
		"tester-harness/internal/auditchain": true, "tester-harness/internal/subject": true}
	for _, path := range pkg.Imports {
		if !allowed[path] && (strings.Contains(path, ".") || strings.HasPrefix(path, "tester-harness/") || strings.HasPrefix(path, "net")) {
			t.Errorf("imports %q", path)
		}
	}
}

func ndjson(t *testing.T, records ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, r := range records {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(raw, '\n'))
	}
	return b.Bytes()
}

func hexSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// A full bundle's evidence: each blob is kept at its address, and every
// address the index or a finding cites is held or listed as no longer
// stored. The authorization's document is the one its record names.
func TestFullBundleEvidence(t *testing.T) {
	t.Parallel()
	blob, doc := []byte("a screenshot"), []byte("%PDF the signed statement of work")
	held, pruned := hexSum(blob), strings.Repeat("e", 64)
	full := func(f *fixture, findingCites ...string) {
		f.evidence = []auditbundle.Evidence{
			{SHA256: held, Kind: "screenshot", RefTable: "vulnerabilities", RefID: "5", Basis: "cited", CreatedAt: "2026-01-02T03:00:00Z"},
			{SHA256: pruned, Kind: "tool_output", RefTable: "tool_runs", RefID: "r1", Basis: "produced", CreatedAt: "2026-01-02T03:00:00Z"},
		}
		auth, _ := json.Marshal(auditbundle.Authorization{ID: 2, Title: "SOW", DocumentSHA256: hexSum(doc)})
		f.extra = []auditbundle.Content{
			{Kind: auditbundle.KindEvidenceBlob, Path: auditbundle.BlobPath(held), Data: blob},
			{Kind: auditbundle.KindEvidenceMissing, Data: ndjson(t, auditbundle.EvidenceMissing{SHA256: pruned, Reason: "not stored"}), Records: 1},
			{Kind: auditbundle.KindFindings, Data: ndjson(t, auditbundle.Finding{ID: 5, Evidence: findingCites}), Records: 1},
			{Kind: auditbundle.KindHTTPExchanges, Data: ndjson(t, auditbundle.HTTPExchange{ID: 1, CaptureID: "cap-1", ExecutionMatch: "none",
				Protocol: "HTTP/2.0", ConnID: "conn-1", Host: "api.example.com", StartedAt: "2026-01-02T03:00:00Z", EvidenceSHA256: held}), Records: 1},
			{Kind: auditbundle.KindAuthorization, Data: auth, Records: 1},
			{Kind: auditbundle.KindAuthorizationDocument, Data: doc, Records: 1},
		}
	}
	f := newFixture(t)
	full(f, held)
	r := Verify(f.bundle(), Options{InstanceKeyID: f.instanceKeyID()})
	if !r.OK() {
		t.Fatalf("an honest full bundle = %+v", r)
	}
	check(t, r, "evidence blobs", Pass, "1 cited blobs were no longer stored")
	check(t, r, "authorization document", Pass, "the one authorization.json records")

	f = newFixture(t)
	full(f, held, strings.Repeat("f", 64))
	check(t, Verify(f.bundle(), Options{}), "evidence blobs", Fail, "finding 5 cites "+strings.Repeat("f", 64))

	// A captured exchange's document is cited like any other evidence.
	f = newFixture(t)
	full(f, held)
	for i, c := range f.extra {
		if c.Kind == auditbundle.KindHTTPExchanges {
			f.extra[i].Data = ndjson(t, auditbundle.HTTPExchange{ID: 2, CaptureID: "cap-2", ExecutionMatch: "none",
				Host: "api.example.com", StartedAt: "2026-01-02T03:00:00Z", EvidenceSHA256: strings.Repeat("d", 64)})
		}
	}
	check(t, Verify(f.bundle(), Options{}), "evidence blobs", Fail, "HTTP exchange cap-2 cites "+strings.Repeat("d", 64))

	f = newFixture(t)
	full(f, held)
	b := f.bundle()
	for i, m := range b.Manifest.Members {
		if m.Kind == auditbundle.KindEvidenceBlob {
			b.Manifest.Members[i].Path = auditbundle.BlobPath(pruned)
		}
	}
	check(t, Verify(b, Options{}), "evidence blobs", Fail, "does not hash to its name")

	for name, edit := range map[string]struct {
		edit           func(kind string, data []byte) []byte
		check, mention string
	}{
		"an altered document": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindAuthorizationDocument {
				return []byte("%PDF another statement")
			}
			return data
		}, "authorization document", "not the one"},
		"an unreadable authorization": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindAuthorization {
				return []byte("{")
			}
			return data
		}, "authorization document", "not readable"},
		"an unreadable missing list": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindEvidenceMissing {
				return []byte("{")
			}
			return data
		}, "evidence blobs", "evidence_missing.ndjson"},
		"unreadable findings": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindFindings {
				return []byte("{")
			}
			return data
		}, "evidence blobs", "findings.ndjson"},
		"unreadable exchanges": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindHTTPExchanges {
				return []byte("{")
			}
			return data
		}, "evidence blobs", "http_exchanges.ndjson"},
		"an unreadable index": {func(kind string, data []byte) []byte {
			if kind == auditbundle.KindEvidence {
				return []byte("{")
			}
			return data
		}, "evidence blobs", "evidence.ndjson"},
	} {
		f := newFixture(t)
		full(f, held)
		f.edit = edit.edit
		r := Verify(f.bundle(), Options{})
		for _, c := range r.Checks {
			if c.Name == edit.check && (c.Outcome != Fail || !strings.Contains(c.Detail+strings.Join(c.Notes, " "), edit.mention)) {
				t.Errorf("%s: %s = %s %q %v", name, c.Name, c.Outcome, c.Detail, c.Notes)
			}
		}
	}
}
