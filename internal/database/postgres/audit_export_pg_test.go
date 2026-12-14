package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/auditverify"
	"tester-harness/internal/events"
)

// Two engagements interleave on the one chain. Alpha's bundle carries its
// own rows and record in full and bravo's rows only as row ids and leaves,
// its chain segment verifies end to end, and exporting it again gives the
// same bytes.
func TestAuditExportOfInterleavedEngagements(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "alpha")
	bravo := f.start(t, "bravo", EngagementInProgress)
	key := testInstanceKey(t)
	act := func(eng int64, title, conn string) {
		t.Helper()
		if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeToolCall, Source: events.SourceAgent,
			EngagementID: eng, ConnID: conn, Title: title, Payload: map[string]any{"note": title}}); err != nil {
			t.Fatal(err)
		}
	}

	// Alpha's client key and session, and their records with no engagement.
	if err := NewAPIKeys(f.pool).Insert(ctx, APIKeyInsert{ID: "k-alpha", Name: "alpha agent", KeyPrefix: "th_alpha", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeConnectionConnected, Source: events.SourceSystem,
		ConnID: "c-alpha", Title: "alpha agent"}); err != nil {
		t.Fatal(err)
	}
	act(f.eng.ID, "alpha-1", "c-alpha")
	act(bravo.ID, "bravo-secret-1", "c-bravo")
	act(f.eng.ID, "alpha-2", "c-alpha")
	act(bravo.ID, "bravo-secret-2", "c-bravo")
	f.seal(t)
	signed := f.signedRoE(t)

	auth, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("%PDF signed"),
		ContentType: "application/pdf", Filename: "sow.pdf", AttestedBy: "alice", Attestation: "reviewed"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeAuthorizationRecorded, Source: events.SourceOperator,
		Title: "SOW", Payload: map[string]any{"authorization_id": auth.ID}}); err != nil {
		t.Fatal(err)
	}
	approval, err := NewApprovals(f.pool).Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap",
		Reason: "active scan", ExpiresAt: time.Now().Add(time.Hour), ConnID: "c-alpha", APIKeyID: "k-alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCheckpoints(f.pool).Open(ctx, OpenCheckpointInput{EngagementID: f.eng.ID, ConnID: "c-alpha", Title: "Pivot", Question: "Go deeper?"}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO harness.evidence_blobs (sha256, bytes, media_type) VALUES ($1, 12, 'text/plain')`, strings.Repeat("a", 64))
	f.exec(t, `INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
		VALUES ($1, $2, 'tool_output', 'tool_runs', 'r1', 'produced')`, strings.Repeat("a", 64), f.eng.ID)
	// One operator's decision under a quorum, and a gap the log recorded.
	f.exec(t, `INSERT INTO harness.approval_decisions (approval_id, operator_id, key_id, approved, note, signoff_id)
		VALUES ($1, $2, $3, true, 'in scope', $4)`, approval.ID, f.op.ID, f.keyID, signed)
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeAuditGap, Source: events.SourceSystem,
		Payload: map[string]any{"dropped": 3, "reason": "queue_full"}}); err != nil {
		t.Fatal(err)
	}

	act(bravo.ID, "bravo-secret-3", "c-bravo")
	act(f.eng.ID, "alpha-3", "c-alpha")
	sealAll(t, f.acts)
	cp, err := f.acts.WriteCheckpoint(ctx, key, 0, time.Now())
	if err != nil || cp == nil {
		t.Fatalf("WriteCheckpoint = %+v, %v", cp, err)
	}
	act(bravo.ID, "bravo-after-the-checkpoint", "c-bravo")
	sealAll(t, f.acts)

	opts := AuditExportOptions{Harness: "test", ExportedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Settings: map[string]bool{"REQUIRE_ROE": true},
		InstanceKey: key.Public}
	export := func() []byte {
		t.Helper()
		m, members, err := NewAuditExports(f.pool).Record(ctx, f.eng.ID, opts)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := auditbundle.Write(&b, m, members, key); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	first := export()
	act(bravo.ID, "bravo-later-still", "c-bravo")
	sealAll(t, f.acts)
	if !bytes.Equal(first, export()) {
		t.Fatal("exporting the same record again gave different bytes")
	}

	b, err := auditbundle.Read(bytes.NewReader(first), auditbundle.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifySignature(key.Public); err != nil {
		t.Fatal(err)
	}
	// The offline verifier, trusting only the pinned instance key, passes it.
	if r := auditverify.Verify(b, auditverify.Options{InstanceKeyID: key.ID}); !r.OK() {
		t.Fatalf("the offline verifier refused an honest export: %+v", r)
	}
	m := b.Manifest
	if m.Engagement != (auditbundle.Engagement{ID: f.eng.ID, Name: "alpha"}) || m.Segment.CheckpointID != cp.ID ||
		m.Segment.LastRowID != cp.RowID || m.Segment.HeadHash != cp.HeadHash || !m.Assurance.Settings["REQUIRE_ROE"] || m.Assurance.Unsealed != 0 ||
		m.Assurance.Gaps != 1 || m.Assurance.Dropped != 3 {
		t.Fatalf("manifest = %+v", m)
	}

	// Nothing of bravo appears but row ids and leaves.
	for path, data := range b.Members {
		if bytes.Contains(data, []byte("bravo")) {
			t.Errorf("%s discloses bravo: %s", path, data)
		}
	}
	entries, err := auditbundle.ChainEntries(b.Members["chain.ndjson"], m.Segment.FirstPrevHash)
	if err != nil {
		t.Fatal(err)
	}
	if res := auditchain.Verify(slices.Values(entries)); !res.Intact || res.Head != cp.HeadHash || res.LastID != cp.RowID {
		t.Fatalf("chain = %+v", res)
	}
	full := map[int64]auditchain.Entry{}
	for _, e := range entries {
		if e.Row != nil {
			full[e.RowID] = e
		}
	}
	var bravoRows, alphaRows int
	for _, e := range entries {
		switch {
		case e.Row == nil:
		case e.Row.EngagementID == bravo.ID:
			bravoRows++
		case e.Row.EngagementID == f.eng.ID:
			alphaRows++
		}
	}
	if bravoRows != 0 || alphaRows != 3 {
		t.Errorf("rows in full: %d of bravo, %d of alpha", bravoRows, alphaRows)
	}
	var connected, authorized bool
	for _, e := range full {
		connected = connected || e.Row.EventType == events.TypeConnectionConnected && e.Row.ConnID == "c-alpha"
		authorized = authorized || e.Row.EventType == events.TypeAuthorizationRecorded
	}
	if !connected || !authorized {
		t.Errorf("rows the record refers to: session %v, authorization %v", connected, authorized)
	}

	// The record: sign-off and its operator's public key, RoE, authorization,
	// approval, checkpoint, client and evidence.
	var signoff auditbundle.Signoff
	mustJSON(t, b.Members["signoffs.ndjson"], &signoff)
	var ops auditbundle.Operators
	mustJSON(t, b.Members["operators.json"], &ops)
	var roe auditbundle.RoE
	mustJSON(t, b.Members["roe.ndjson"], &roe)
	var a auditbundle.Authorization
	mustJSON(t, b.Members["authorization.json"], &a)
	var ap auditbundle.Approval
	mustJSON(t, b.Members["approvals.ndjson"], &ap)
	var clients auditbundle.Clients
	mustJSON(t, b.Members["clients.json"], &clients)
	switch {
	case signoff.ID != signed || len(signoff.Statement) == 0 || signoff.ChainRowID == 0:
		t.Errorf("sign-off = %+v", signoff)
	case len(ops.Operators) != 1 || ops.Operators[0].Handle != "alice" || len(ops.Operators[0].Keys) != 1 || ops.Operators[0].Keys[0].KeyID != f.keyID:
		t.Errorf("operators = %+v", ops)
	case roe.SignoffID != signed || roe.Status != RoESigned:
		t.Errorf("roe = %+v", roe)
	case a.ID != auth.ID || a.AttestedBy != "alice" || a.DocumentSHA256 == "":
		t.Errorf("authorization = %+v", a)
	case ap.ID != approval.ID || ap.APIKeyID != "k-alpha" || ap.ConnID != "c-alpha" ||
		len(ap.Decisions) != 1 || ap.Decisions[0].SignoffID != signed || ap.Decisions[0].Note != "in scope":
		t.Errorf("approval = %+v", ap)
	case len(clients.Clients) != 1 || clients.Clients[0].ID != "k-alpha" || bytes.Contains(b.Members["clients.json"], []byte("th_alpha")):
		t.Errorf("clients = %s", b.Members["clients.json"])
	case !bytes.Contains(b.Members["operator_checkpoints.ndjson"], []byte("Go deeper?")) || !bytes.Contains(b.Members["evidence.ndjson"], []byte("tool_runs")):
		t.Errorf("checkpoints %s, evidence %s", b.Members["operator_checkpoints.ndjson"], b.Members["evidence.ndjson"])
	}
}

func mustJSON(t *testing.T, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(bytes.SplitN(data, []byte("\n"), 2)[0], v); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
}

func TestAuditExportRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var none *AuditExports
	if _, _, err := none.Record(ctx, 1, AuditExportOptions{}); err == nil {
		t.Error("a nil store exported")
	}
	if NewAuditExports(nil) != nil {
		t.Error("a store without a pool")
	}
	f := newRoEFixture(t)
	s := NewAuditExports(f.pool)
	if _, _, err := s.Record(ctx, 1<<40, AuditExportOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown engagement = %v", err)
	}
	// An engagement with no sealed history exports an empty segment.
	quiet := f.start(t, "quiet", EngagementPlanned)
	m, members, err := s.Record(ctx, quiet.ID, AuditExportOptions{ExportedAt: time.Unix(0, 0)})
	if err != nil || m.Segment != (auditbundle.Segment{}) || len(members) != 8 {
		t.Errorf("a quiet engagement = %+v, %d members, %v", m, len(members), err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := s.Record(cancelled, quiet.ID, AuditExportOptions{}); err == nil {
		t.Error("exported under a cancelled context")
	}
}
