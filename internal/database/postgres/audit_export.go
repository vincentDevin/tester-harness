package postgres

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/events"
)

// AuditExportOptions is what an export records beyond the database.
type AuditExportOptions struct {
	// Depth is auditbundle.DepthAudit, the default, or DepthFull, which
	// only a finished engagement can be exported at.
	Depth      string
	Harness    string
	ExportedAt time.Time
	// Settings are the enforcement settings in force.
	Settings map[string]bool
	// InstanceKey is the public half of the key that signs the bundle, which
	// the bundle carries for a verifier to pin.
	InstanceKey ed25519.PublicKey
	// Blob reads an evidence blob by address; an error wrapping
	// fs.ErrNotExist is a blob no longer stored. With it, a full export
	// holds every blob the engagement's evidence index cites.
	Blob func(sha string) ([]byte, error)
	// AuthorizationDocument puts the attached authorization's document in a
	// full export.
	AuthorizationDocument bool
}

// AuditExports reads an engagement's accountability record for an audit
// bundle.
type AuditExports struct{ pool *Pool }

// NewAuditExports returns the store, or nil without a pool.
func NewAuditExports(pool *Pool) *AuditExports {
	if pool == nil {
		return nil
	}
	return &AuditExports{pool: pool}
}

// Record reads engagement id's record in one consistent snapshot: the
// bundle's manifest (auditbundle.Write lists the members in it) and its
// members, every list in id order, so the same record reads the same. A full
// export adds the engagement's findings and working record; the report is
// the caller's to add.
func (s *AuditExports) Record(ctx context.Context, id int64, opts AuditExportOptions) (auditbundle.Manifest, []auditbundle.Content, error) {
	if s == nil {
		return auditbundle.Manifest{}, nil, errors.New("audit export: postgres not configured")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return auditbundle.Manifest{}, nil, fmt.Errorf("audit export: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	x := &exporter{ctx: ctx, tx: tx, id: id}

	depth := cmp.Or(opts.Depth, auditbundle.DepthAudit)
	if depth != auditbundle.DepthAudit && depth != auditbundle.DepthFull {
		return auditbundle.Manifest{}, nil, fmt.Errorf("audit export: no depth %q", depth)
	}
	m := auditbundle.Manifest{Harness: opts.Harness, Depth: depth, ExportedAt: opts.ExportedAt.UTC().Format(time.RFC3339),
		Assurance: auditbundle.Assurance{Settings: opts.Settings}}
	var (
		authID *int64
		status string
	)
	err = tx.QueryRow(ctx, `SELECT name, authorization_id, status FROM harness.engagements WHERE id = $1`, id).Scan(&m.Engagement.Name, &authID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return auditbundle.Manifest{}, nil, fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return auditbundle.Manifest{}, nil, fmt.Errorf("audit export: engagement: %w", err)
	}
	if depth == auditbundle.DepthFull && status != "complete" && status != EngagementAborted {
		return auditbundle.Manifest{}, nil, fmt.Errorf("engagement %d %w: a full export is of a finished engagement", id, ErrNotFinished)
	}
	m.Engagement.ID = id

	signoffs := x.signoffs(authID)
	approvals := x.approvals()
	operators := x.operators(signoffs, approvals)
	clients := x.clients()
	refs := chainRefs{authID: authID, clients: clientIDs(clients), conns: x.sessions()}
	for _, op := range operators {
		refs.handles = append(refs.handles, op.Handle)
		for _, k := range op.Keys {
			refs.keys = append(refs.keys, k.KeyID)
		}
	}
	chain, segment, checkpoints := x.chain(refs, signoffs)
	m.Segment = segment
	x.assurance(&m.Assurance, segment)

	members := []auditbundle.Content{
		exportLines(auditbundle.KindChain, chain),
		exportLines(auditbundle.KindChainCheckpoints, checkpoints),
		exportLines(auditbundle.KindSignoffs, signoffs),
		exportLines(auditbundle.KindRoE, x.roes()),
		exportLines(auditbundle.KindApprovals, approvals),
		exportLines(auditbundle.KindOperatorCheckpoints, x.checkpoints()),
		exportDocument(auditbundle.KindOperators, auditbundle.Operators{Operators: operators}),
		exportDocument(auditbundle.KindClients, auditbundle.Clients{Clients: clients}),
	}
	if len(opts.InstanceKey) > 0 {
		members = append(members, exportDocument(auditbundle.KindInstance, auditbundle.Instance{
			KeyID: attest.KeyID(opts.InstanceKey), Algorithm: "ed25519", PublicKey: opts.InstanceKey}))
	}
	if a := x.authorization(authID); a != nil {
		members = append(members, exportDocument(auditbundle.KindAuthorization, a))
	}
	if ev := x.evidence(); len(ev) > 0 {
		members = append(members, exportLines(auditbundle.KindEvidence, ev))
	}
	if depth == auditbundle.DepthFull {
		members = append(members, x.full()...)
		if opts.Blob != nil {
			members = append(members, x.blobs(opts.Blob)...)
		}
		if opts.AuthorizationDocument && authID != nil {
			members = append(members, x.authorizationDocument(*authID))
		}
	}
	if x.err != nil {
		return auditbundle.Manifest{}, nil, fmt.Errorf("audit export: %w", x.err)
	}
	return m, members, nil
}

// exporter reads within one snapshot, keeping the first error.
type exporter struct {
	ctx context.Context
	tx  pgx.Tx
	id  int64
	err error
}

// exportRows runs q and scans each row with scan, unless an earlier read failed.
func exportRows[T any](x *exporter, scan func(pgx.CollectableRow) (T, error), q string, args ...any) []T {
	if x.err != nil {
		return nil
	}
	rows, err := x.tx.Query(x.ctx, q, args...)
	if err == nil {
		var out []T
		if out, err = pgx.CollectRows(rows, scan); err == nil {
			return out
		}
	}
	x.err = err
	return nil
}

// exportTime is a time as a bundle records it: RFC 3339 in UTC, or "".
func exportTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func exportAt(t time.Time) string { return exportTime(&t) }

func (x *exporter) signoffs(authID *int64) []auditbundle.Signoff {
	return exportRows(x, func(r pgx.CollectableRow) (s auditbundle.Signoff, err error) {
		var created time.Time
		err = r.Scan(&s.ID, &s.Kind, &s.EngagementID, &s.Statement, &s.Envelope, &s.OperatorID, &s.KeyID, &s.ChainRowID, &s.ChainHead, &created)
		s.CreatedAt = exportAt(created)
		return s, err
	}, `SELECT id, kind, COALESCE(engagement_id, 0), statement, envelope::text, operator_id, key_id,
		COALESCE(chain_row_id, 0), COALESCE(chain_head, ''), created_at
		FROM harness.signoffs
		WHERE engagement_id = $1 OR id IN (SELECT attest_signoff_id FROM harness.authorizations WHERE id = $2
			UNION SELECT scope_signoff_id FROM harness.authorizations WHERE id = $2)
		ORDER BY id`, x.id, authID)
}

func (x *exporter) approvals() []auditbundle.Approval {
	out := exportRows(x, func(r pgx.CollectableRow) (a auditbundle.Approval, err error) {
		var requested, expires time.Time
		var decided *time.Time
		err = r.Scan(&a.ID, &a.ToolName, &a.Args, &a.Reason, &a.Rule, &a.Deviation, &a.Status, &requested, &expires,
			&a.DecidedBy, &a.DecisionNote, &decided, &a.ConnID, &a.APIKeyID, &a.RoEID, &a.SignoffID, &a.DecisionSignoffID,
			&a.RequiredApprovals, &a.ExcludedOperatorID, &a.RequestedByOperatorID)
		a.RequestedAt, a.ExpiresAt, a.DecidedAt = exportAt(requested), exportAt(expires), exportTime(decided)
		return a, err
	}, `SELECT id, tool_name, COALESCE(args, '{}'::jsonb)::text, COALESCE(reason, ''), COALESCE(rule, ''),
		COALESCE(deviation, ''), status, requested_at, expires_at, COALESCE(decided_by, ''), COALESCE(decision_note, ''),
		decided_at, COALESCE(conn_id, ''), COALESCE(api_key_id, ''), COALESCE(roe_id, 0), COALESCE(signoff_id, 0),
		COALESCE(decision_signoff_id, 0), required_approvals, COALESCE(excluded_operator_id, 0),
		COALESCE(requested_by_operator_id, 0)
		FROM harness.approval_requests WHERE engagement_id = $1 ORDER BY id`, x.id)
	type decision struct {
		approvalID int64
		auditbundle.ApprovalDecision
	}
	decisions := exportRows(x, func(r pgx.CollectableRow) (d decision, err error) {
		var decided time.Time
		err = r.Scan(&d.approvalID, &d.OperatorID, &d.KeyID, &d.Approved, &d.Note, &d.SignoffID, &decided)
		d.DecidedAt = exportAt(decided)
		return d, err
	}, `SELECT d.approval_id, d.operator_id, d.key_id, d.approved, COALESCE(d.note, ''), d.signoff_id, d.decided_at
		FROM harness.approval_decisions d JOIN harness.approval_requests r ON r.id = d.approval_id
		WHERE r.engagement_id = $1 ORDER BY d.approval_id, d.id`, x.id)
	for _, d := range decisions {
		if i := slices.IndexFunc(out, func(a auditbundle.Approval) bool { return a.ID == d.approvalID }); i >= 0 {
			out[i].Decisions = append(out[i].Decisions, d.ApprovalDecision)
		}
	}
	return out
}

// operators are the operators who signed or decided anything in the record,
// each with the keys they used.
func (x *exporter) operators(signoffs []auditbundle.Signoff, approvals []auditbundle.Approval) []auditbundle.Operator {
	var ids []int64
	var keys []string
	for _, s := range signoffs {
		ids, keys = append(ids, s.OperatorID), append(keys, s.KeyID)
	}
	for _, a := range approvals {
		for _, d := range a.Decisions {
			ids, keys = append(ids, d.OperatorID), append(keys, d.KeyID)
		}
	}
	ops := exportRows(x, func(r pgx.CollectableRow) (o auditbundle.Operator, err error) {
		var created time.Time
		var disabled *time.Time
		err = r.Scan(&o.ID, &o.Handle, &o.DisplayName, &created, &disabled)
		o.CreatedAt, o.DisabledAt, o.Keys = exportAt(created), exportTime(disabled), []auditbundle.OperatorKey{}
		return o, err
	}, `SELECT id, handle, display_name, created_at, disabled_at FROM harness.operators WHERE id = ANY($1) ORDER BY id`, ids)
	type ownedKey struct {
		operatorID int64
		auditbundle.OperatorKey
	}
	owned := exportRows(x, func(r pgx.CollectableRow) (k ownedKey, err error) {
		var enrolled time.Time
		var revoked, compromised *time.Time
		var proof *string
		err = r.Scan(&k.operatorID, &k.KeyID, &k.Algorithm, &k.PublicKey, &k.Label, &enrolled, &revoked, &k.RevokeReason, &compromised, &proof)
		k.EnrolledAt, k.RevokedAt, k.CompromisedSince = exportAt(enrolled), exportTime(revoked), exportTime(compromised)
		if proof != nil {
			k.EnrolEnvelope = json.RawMessage(*proof)
		}
		return k, err
	}, `SELECT operator_id, key_id, alg, public_key, COALESCE(label, ''), enrolled_at, revoked_at,
		COALESCE(revoke_reason, ''), compromised_since, enrol_envelope::text
		FROM harness.operator_keys WHERE key_id = ANY($1) ORDER BY operator_id, key_id`, keys)
	for _, k := range owned {
		if i := slices.IndexFunc(ops, func(o auditbundle.Operator) bool { return o.ID == k.operatorID }); i >= 0 {
			ops[i].Keys = append(ops[i].Keys, k.OperatorKey)
		}
	}
	return ops
}

// clients are the client keys that acted in the engagement.
func (x *exporter) clients() []auditbundle.Client {
	return exportRows(x, func(r pgx.CollectableRow) (c auditbundle.Client, err error) {
		var created time.Time
		var expires, revoked *time.Time
		err = r.Scan(&c.ID, &c.Name, &c.Role, &created, &expires, &revoked, &c.AgentModel, &c.PromptVersion)
		c.CreatedAt, c.ExpiresAt, c.RevokedAt = exportAt(created), exportTime(expires), exportTime(revoked)
		return c, err
	}, `SELECT id, name, COALESCE(role, ''), created_at, expires_at, revoked_at, COALESCE(agent_model, ''),
		COALESCE(prompt_version, '')
		FROM harness.api_keys WHERE id IN (
			SELECT api_key_id FROM harness.tool_executions WHERE engagement_id = $1
			UNION SELECT api_key_id FROM harness.mcp_sessions WHERE id IN (
				SELECT conn_id FROM harness.activity_events WHERE engagement_id = $1)
			UNION SELECT api_key_id FROM harness.approval_requests WHERE engagement_id = $1
			UNION SELECT api_key_id FROM harness.operator_checkpoints WHERE engagement_id = $1
			UNION SELECT recorded_by_key FROM harness.vulnerabilities WHERE engagement_id = $1
			UNION SELECT agent_id FROM harness.exploit_attempts WHERE engagement_id = $1)
		ORDER BY id`, x.id)
}

func clientIDs(clients []auditbundle.Client) []string {
	out := make([]string, 0, len(clients))
	for _, c := range clients {
		out = append(out, c.ID)
	}
	return out
}

// sessions are the MCP sessions that acted in the engagement.
func (x *exporter) sessions() []string {
	return exportRows(x, pgx.RowTo[string], `SELECT DISTINCT conn_id FROM (
			SELECT conn_id FROM harness.activity_events WHERE engagement_id = $1
			UNION SELECT conn_id FROM harness.tool_executions WHERE engagement_id = $1
			UNION SELECT conn_id FROM harness.approval_requests WHERE engagement_id = $1
			UNION SELECT conn_id FROM harness.operator_checkpoints WHERE engagement_id = $1) c
		WHERE conn_id IS NOT NULL AND conn_id <> '' ORDER BY conn_id`, x.id)
}

// chainRefs are what rows recorded with no engagement may concern for the
// bundle to carry them in full.
type chainRefs struct {
	authID         *int64
	clients, conns []string
	keys, handles  []string
}

// chain renders the engagement's segment of the audit chain: its rows, and
// rows the record refers to, in full; every other row as a stub. The segment
// runs from the earliest of those rows and the sign-offs' anchors to the
// first signed checkpoint at or after the last of them, so exporting a
// finished engagement again reads the same rows.
func (x *exporter) chain(refs chainRefs, signoffs []auditbundle.Signoff) ([][]byte, auditbundle.Segment, []auditbundle.ChainCheckpoint) {
	var auth string
	if refs.authID != nil {
		auth = strconv.FormatInt(*refs.authID, 10)
	}
	included := exportRows(x, pgx.RowTo[int64], `SELECT id FROM harness.activity_events WHERE hash IS NOT NULL AND (
			engagement_id = $1 OR (engagement_id IS NULL AND (
				(event_type = ANY($2) AND payload->>'authorization_id' = NULLIF($3, ''))
				OR (event_type = $4 AND payload->>'api_key_id' = ANY($5))
				OR (event_type = ANY($6) AND payload->>'key_id' = ANY($7))
				OR (event_type = ANY($8) AND payload->>'handle' = ANY($9))
				OR (event_type = ANY($10) AND conn_id = ANY($11)))))
		ORDER BY id`, x.id,
		[]string{events.TypeAuthorizationRecorded, events.TypeAuthorizationScope}, auth,
		events.TypeClientKeyDeclared, refs.clients,
		[]string{events.TypeOperatorKeyEnrolled, events.TypeOperatorKeyRevoked}, refs.keys,
		[]string{events.TypeOperatorCreated, events.TypeOperatorDisabled}, refs.handles,
		[]string{events.TypeConnectionConnected, events.TypeConnectionDisconnected}, refs.conns)
	bounds := slices.Clone(included)
	for _, s := range signoffs {
		if s.ChainRowID > 0 {
			bounds = append(bounds, s.ChainRowID)
		}
	}
	if len(bounds) == 0 || x.err != nil {
		return nil, auditbundle.Segment{}, nil
	}
	first, last := slices.Min(bounds), slices.Max(bounds)
	var seg auditbundle.Segment
	err := x.tx.QueryRow(x.ctx, `SELECT id, row_id FROM harness.chain_checkpoints WHERE row_id >= $1
		ORDER BY row_id, id LIMIT 1`, last).Scan(&seg.CheckpointID, &last)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		x.err = err
		return nil, auditbundle.Segment{}, nil
	}

	full := make(map[int64]bool, len(included))
	for _, id := range included {
		full[id] = true
	}
	var out [][]byte
	rows := exportRows(x, func(r pgx.CollectableRow) (chainedRow, error) { return scanChainedRow(r) },
		`SELECT `+chainSelectColumns+` FROM harness.activity_events
		WHERE hash IS NOT NULL AND id BETWEEN $1 AND $2 ORDER BY id`, first, last)
	for i, r := range rows {
		if i == 0 {
			seg.FirstRowID, seg.FirstPrevHash = r.ID, r.PrevHash
		}
		seg.LastRowID, seg.HeadHash = r.ID, r.Hash
		var line any = auditbundle.StubLine{RowID: r.ID, Version: r.Version, Stub: true, Leaf: r.Leaf}
		switch {
		case full[r.ID]:
			l, err := auditchain.LineOf(r.entry())
			if err != nil {
				x.err = err
				return nil, auditbundle.Segment{}, nil
			}
			line = l
		case r.Version == auditchain.V1:
			line = auditbundle.StubLine{RowID: r.ID, Version: r.Version, Stub: true, Hash: r.Hash}
		}
		out = append(out, exportRecord(x, line))
	}
	checkpoints := exportRows(x, func(r pgx.CollectableRow) (c auditbundle.ChainCheckpoint, err error) {
		var created time.Time
		err = r.Scan(&c.ID, &c.RowID, &c.HeadHash, &c.SealedRows, &c.KeyID, &created, &c.Envelope)
		c.CreatedAt = exportAt(created)
		return c, err
	}, `SELECT id, row_id, head_hash, sealed_rows, key_id, created_at, envelope::text
		FROM harness.chain_checkpoints WHERE row_id BETWEEN $1 AND $2 ORDER BY id`, seg.FirstRowID, seg.LastRowID)
	return out, seg, checkpoints
}

// assurance records what the log may lack: the gaps within the segment and
// the engagement's rows not yet sealed.
func (x *exporter) assurance(a *auditbundle.Assurance, seg auditbundle.Segment) {
	if x.err != nil {
		return
	}
	x.err = x.tx.QueryRow(x.ctx, `SELECT
		(SELECT count(*) FROM harness.activity_events WHERE event_type = $1 AND id BETWEEN $2 AND $3),
		(SELECT COALESCE(sum((payload->>'dropped')::bigint), 0) FROM harness.activity_events
			WHERE event_type = $1 AND id BETWEEN $2 AND $3),
		(SELECT count(*) FROM harness.activity_events WHERE engagement_id = $4 AND hash IS NULL)`,
		events.TypeAuditGap, seg.FirstRowID, seg.LastRowID, x.id).Scan(&a.Gaps, &a.Dropped, &a.Unsealed)
}

func (x *exporter) roes() []auditbundle.RoE {
	return exportRows(x, func(r pgx.CollectableRow) (d auditbundle.RoE, err error) {
		var signed *time.Time
		err = r.Scan(&d.ID, &d.Version, &d.Status, &d.Document, &d.Narrative, &d.ContentHash, &d.SignedBy, &d.Attestation, &signed, &d.SignoffID)
		d.SignedAt = exportTime(signed)
		return d, err
	}, `SELECT id, version, status, document::text, COALESCE(narrative, ''), COALESCE(content_hash, ''),
		COALESCE(signed_by, ''), COALESCE(attestation, ''), signed_at, COALESCE(signoff_id, 0)
		FROM harness.roe_documents WHERE engagement_id = $1 AND status <> 'draft' ORDER BY version`, x.id)
}

func (x *exporter) checkpoints() []auditbundle.OperatorCheckpoint {
	return exportRows(x, func(r pgx.CollectableRow) (c auditbundle.OperatorCheckpoint, err error) {
		var created time.Time
		var answered *time.Time
		err = r.Scan(&c.ID, &c.Kind, &c.Blocking, &c.Title, &c.Question, &c.Context, &c.Options, &c.Status, &c.Answer,
			&c.AnswerChoice, &c.AnsweredBy, &answered, &c.SignoffID, &c.ConnID, &c.APIKeyID, &created)
		c.CreatedAt, c.AnsweredAt = exportAt(created), exportTime(answered)
		return c, err
	}, `SELECT id, kind, blocking, title, question, context::text, options::text, status, COALESCE(answer, ''),
		COALESCE(answer_choice, ''), COALESCE(answered_by, ''), answered_at, COALESCE(signoff_id, 0),
		COALESCE(conn_id, ''), COALESCE(api_key_id, ''), created_at
		FROM harness.operator_checkpoints WHERE engagement_id = $1 ORDER BY id`, x.id)
}

func (x *exporter) authorization(authID *int64) *auditbundle.Authorization {
	if authID == nil || x.err != nil {
		return nil
	}
	var a auditbundle.Authorization
	var from, until, attested, recorded *time.Time
	var scope *string
	err := x.tx.QueryRow(x.ctx, `SELECT id, COALESCE(title, ''), COALESCE(client_name, ''), document_sha256,
		COALESCE(content_type, ''), COALESCE(filename, ''), COALESCE(size_bytes, 0), valid_from, valid_until,
		COALESCE(attested_by, ''), attested_at, COALESCE(attestation, ''), COALESCE(attest_signoff_id, 0), scope::text,
		COALESCE(scope_sha256, ''), COALESCE(scope_source, ''), COALESCE(scope_attested_by, ''), scope_recorded_at,
		COALESCE(scope_signoff_id, 0)
		FROM harness.authorizations WHERE id = $1`, *authID).Scan(&a.ID, &a.Title, &a.ClientName, &a.DocumentSHA256,
		&a.ContentType, &a.Filename, &a.SizeBytes, &from, &until, &a.AttestedBy, &attested, &a.Attestation,
		&a.AttestSignoffID, &scope, &a.ScopeSHA256, &a.ScopeSource, &a.ScopeAttestedBy, &recorded, &a.ScopeSignoffID)
	if err != nil {
		x.err = err
		return nil
	}
	a.ValidFrom, a.ValidUntil, a.AttestedAt, a.ScopeRecordedAt = exportTime(from), exportTime(until), exportTime(attested), exportTime(recorded)
	if scope != nil {
		a.Scope = json.RawMessage(*scope)
	}
	return &a
}

func (x *exporter) evidence() []auditbundle.Evidence {
	return exportRows(x, func(r pgx.CollectableRow) (e auditbundle.Evidence, err error) {
		var created time.Time
		err = r.Scan(&e.SHA256, &e.Kind, &e.RefTable, &e.RefID, &e.Basis, &e.Bytes, &e.MediaType, &e.Truncated, &e.Redacted, &created)
		e.CreatedAt = exportAt(created)
		return e, err
	}, `SELECT r.sha256, r.kind, r.ref_table, r.ref_id, r.basis, COALESCE(b.bytes, 0), COALESCE(b.media_type, ''),
		COALESCE(b.truncated, false), COALESCE(b.redacted, false), r.created_at
		FROM harness.evidence_refs r JOIN harness.evidence_blobs b ON b.sha256 = r.sha256
		WHERE r.engagement_id = $1 ORDER BY r.id`, x.id)
}

// exportRecord is v's JSON, or nil with the error kept.
func exportRecord(x *exporter, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil && x.err == nil {
		x.err = err
	}
	return b
}

// exportLines is a member of newline-delimited JSON records.
func exportLines[T any](kind string, records []T) auditbundle.Content {
	var out []byte
	for _, r := range records {
		var b []byte
		switch v := any(r).(type) {
		case []byte:
			b = v
		default:
			b, _ = json.Marshal(v)
		}
		out = append(append(out, b...), '\n')
	}
	return auditbundle.Content{Kind: kind, Data: out, Records: len(records)}
}

// exportDocument is a member holding one JSON document.
func exportDocument(kind string, v any) auditbundle.Content {
	b, _ := json.Marshal(v)
	return auditbundle.Content{Kind: kind, Data: append(b, '\n'), Records: 1}
}
