package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/auditbundle"
)

// full reads a full bundle's members besides the report: the findings with
// their priority, history and evidence, the attempts, the retests, the
// persistence tests, the hosts and the asset classes in force. Every member
// is present, empty when the engagement has none of its records.
func (x *exporter) full() []auditbundle.Content {
	return []auditbundle.Content{
		exportLines(auditbundle.KindFindings, x.findings()),
		exportLines(auditbundle.KindAttempts, x.attempts()),
		exportLines(auditbundle.KindDetectionResults, x.detectionResults()),
		exportLines(auditbundle.KindHTTPExchanges, x.httpExchanges()),
		exportLines(auditbundle.KindRetests, x.retests()),
		exportLines(auditbundle.KindPersistenceTests, x.persistenceTests()),
		exportLines(auditbundle.KindHosts, x.hosts()),
		exportLines(auditbundle.KindAssetClasses, x.assetClasses()),
	}
}

// httpExchanges are the engagement's captured HTTP exchanges, by connection
// and then in the order they started, so an HTTP/2 connection's streams read
// together. Each names its evidence document, which the bundle carries.
func (x *exporter) httpExchanges() []auditbundle.HTTPExchange {
	return exportRows(x, func(r pgx.CollectableRow) (e auditbundle.HTTPExchange, err error) {
		var started time.Time
		err = r.Scan(&e.ID, &e.CaptureID, &e.ExecutionID, &e.ExecutionMatch, &e.Protocol, &e.ConnID, &e.Method,
			&e.Host, &e.Path, &e.Status, &e.GRPCStatus, &started, &e.DurationMS, &e.Tunnelled, &e.Error, &e.EvidenceSHA256)
		e.StartedAt = exportAt(started)
		return e, err
	}, `SELECT id, capture_id, COALESCE(execution_id, ''), execution_match, protocol, conn_id, method,
		host, path, status, grpc_status, started_at, duration_ms, tunnelled, error, evidence_sha256
		FROM harness.http_exchanges WHERE engagement_id = $1 ORDER BY conn_id, started_at, id`, x.id)
}

// detectionResults are the engagement's SIEM adjudications, tying its attempts
// to whether a detection source saw them.
func (x *exporter) detectionResults() []auditbundle.DetectionResult {
	return exportRows(x, func(r pgx.CollectableRow) (d auditbundle.DetectionResult, err error) {
		var (
			executed           time.Time
			from, to, observed *time.Time
			latency            *int64
			created, updated   time.Time
		)
		err = r.Scan(&d.ID, &d.ExploitAttemptID, &executed, &d.ATTCKTechniqueID, &d.Source, &d.SourceVersion,
			&d.Verdict, &from, &to, &d.QueryStatus, &d.QueryError, &d.AlertRef, &d.AlertSeverity, &d.AlertCount,
			&observed, &latency, &d.EvidenceAddresses, &d.AdjudicatedBy, &d.Notes, &created, &updated)
		d.AttemptExecutedAt = exportAt(executed)
		d.QueryWindowFrom, d.QueryWindowTo, d.ObservedAt = exportTime(from), exportTime(to), exportTime(observed)
		d.CreatedAt, d.UpdatedAt = exportAt(created), exportAt(updated)
		if latency != nil {
			d.DetectionLatencyMS = *latency
		}
		d.EvidenceAddresses = nonNil(d.EvidenceAddresses)
		return d, err
	}, `SELECT id, exploit_attempt_id, attempt_executed_at, COALESCE(attck_technique_id, ''), source,
		COALESCE(source_version, ''), verdict, query_window_from, query_window_to, query_status,
		COALESCE(query_error, ''), COALESCE(alert_ref, ''), COALESCE(alert_severity, ''), alert_count,
		observed_at, detection_latency_ms, evidence_addresses, COALESCE(adjudicated_by, ''), COALESCE(notes, ''),
		created_at, updated_at
		FROM harness.detection_results WHERE engagement_id = $1 ORDER BY id`, x.id)
}

// exportID is an optional id as a bundle records it: 0 when there is none.
func exportID(id *int64) int64 {
	if id == nil {
		return 0
	}
	return *id
}

// nonNil is s, or an empty list for none, so a record lists none as [].
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// exportRaw is stored JSON as a bundle records it, null when there is none.
func exportRaw(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

func (x *exporter) findings() []auditbundle.Finding {
	findings := exportRows(x, func(r pgx.CollectableRow) (f auditbundle.Finding, err error) {
		var (
			due, verified    *time.Time
			created, updated time.Time
			details          []byte
		)
		err = r.Scan(&f.ID, &f.Fingerprint, &f.Title, &f.Severity, &f.Status, &f.CWE, &f.CVSSVector, &f.CVSSScore,
			&f.ATTCKTechniqueID, &f.Remediation, &f.AcceptedRiskRationale, &f.Owner, &due, &verified, &details, &created, &updated)
		if due != nil {
			f.DueDate = due.Format(time.DateOnly)
		}
		f.FixVerifiedAt, f.CreatedAt, f.UpdatedAt = exportTime(verified), exportAt(created), exportAt(updated)
		f.Details, f.History, f.Evidence, f.Tickets = exportRaw(details), []auditbundle.FindingEvent{}, []string{}, []auditbundle.Ticket{}
		return f, err
	}, `SELECT id, fingerprint, title, severity, status, COALESCE(cwe, ''), COALESCE(cvss_vector, ''), cvss_score,
		COALESCE(attck_technique_id, ''), COALESCE(remediation, ''), COALESCE(accepted_risk_rationale, ''), COALESCE(owner, ''),
		due_date, fix_verified_at, evidence, created_at, updated_at
		FROM harness.vulnerabilities WHERE engagement_id = $1 ORDER BY id`, x.id)
	byID := make(map[int64]*auditbundle.Finding, len(findings))
	for i := range findings {
		byID[findings[i].ID] = &findings[i]
	}

	type decided struct {
		id int64
		p  auditbundle.Priority
	}
	for _, d := range exportRows(x, func(r pgx.CollectableRow) (d decided, err error) {
		var (
			inputs []byte
			at     time.Time
		)
		err = r.Scan(&d.id, &d.p.Outcome, &inputs, &d.p.MatchedRule, &d.p.PolicyVersion, &at)
		d.p.Inputs, d.p.ComputedAt = exportRaw(inputs), exportAt(at)
		return d, err
	}, `SELECT DISTINCT ON (p.finding_id) p.finding_id, p.outcome, p.input_tuple, p.matched_rule, p.policy_version, p.computed_at
		FROM harness.finding_priority p JOIN harness.vulnerabilities v ON v.id = p.finding_id
		WHERE v.engagement_id = $1 ORDER BY p.finding_id, p.computed_at DESC, p.id DESC`, x.id) {
		byID[d.id].Priority = &d.p
	}

	type event struct {
		finding int64
		e       auditbundle.FindingEvent
	}
	for _, ev := range exportRows(x, func(r pgx.CollectableRow) (ev event, err error) {
		var (
			signoff, source *int64
			at              time.Time
		)
		err = r.Scan(&ev.finding, &ev.e.ID, &ev.e.Kind, &ev.e.FromStatus, &ev.e.ToStatus, &ev.e.FromValue, &ev.e.ToValue,
			&ev.e.ActorKind, &ev.e.Actor, &ev.e.Note, &signoff, &source, &at)
		ev.e.SignoffID, ev.e.SourceFindingID, ev.e.CreatedAt = exportID(signoff), exportID(source), exportAt(at)
		return ev, err
	}, `SELECT e.finding_id, e.id, e.kind, e.from_status, e.to_status, COALESCE(e.from_value, ''), COALESCE(e.to_value, ''),
		e.actor_kind, e.actor, e.note, e.signoff_id, e.source_finding_id, e.created_at
		FROM harness.finding_events e JOIN harness.vulnerabilities v ON v.id = e.finding_id
		WHERE v.engagement_id = $1 ORDER BY e.id`, x.id) {
		byID[ev.finding].History = append(byID[ev.finding].History, ev.e)
	}

	type cited struct {
		finding, sha string
	}
	for _, c := range exportRows(x, func(r pgx.CollectableRow) (c cited, err error) {
		err = r.Scan(&c.finding, &c.sha)
		return c, err
	}, `SELECT ref_id, sha256 FROM harness.evidence_refs
		WHERE engagement_id = $1 AND ref_table = $2 ORDER BY id`, x.id, EvidenceRefVulnerabilities) {
		if id, err := strconv.ParseInt(c.finding, 10, 64); err == nil && byID[id] != nil {
			byID[id].Evidence = append(byID[id].Evidence, c.sha)
		}
	}

	type filed struct {
		finding int64
		t       auditbundle.Ticket
	}
	for _, f := range exportRows(x, func(r pgx.CollectableRow) (f filed, err error) {
		var at time.Time
		err = r.Scan(&f.finding, &f.t.Tracker, &f.t.ExternalID, &f.t.URL, &f.t.CreatedBy, &at)
		f.t.CreatedAt = exportAt(at)
		return f, err
	}, `SELECT t.finding_id, t.tracker, t.external_id, t.url, t.created_by, t.created_at
		FROM harness.finding_tickets t JOIN harness.vulnerabilities v ON v.id = t.finding_id
		WHERE v.engagement_id = $1 ORDER BY t.finding_id, t.created_at, t.tracker`, x.id) {
		byID[f.finding].Tickets = append(byID[f.finding].Tickets, f.t)
	}
	return findings
}

func (x *exporter) attempts() []auditbundle.Attempt {
	return exportRows(x, func(r pgx.CollectableRow) (a auditbundle.Attempt, err error) {
		var (
			finding, auth, approval *int64
			params                  []byte
			created                 time.Time
			finished                *time.Time
		)
		err = r.Scan(&a.ID, &finding, &a.TargetAsset, &a.Technique, &a.Catalogue, &a.CatalogueVersion, &a.ATTCKTechniqueID,
			&params, &auth, &approval, &a.PolicyDecision, &a.Mode, &a.Outcome, &a.PredicateKind, &a.PredicateMarker,
			&a.FailureCause, &a.FailureBasis, &a.SignatureSet, &a.Evidence, &a.Operator, &a.AgentID, &a.Notes, &a.Vantage,
			&created, &finished)
		a.FindingID, a.AuthorizationID, a.ApprovalRequestID = exportID(finding), exportID(auth), exportID(approval)
		a.Params, a.CreatedAt, a.FinishedAt = exportRaw(params), exportAt(created), exportTime(finished)
		a.Evidence = nonNil(a.Evidence)
		return a, err
	}, `SELECT id, finding_id, target_asset, technique, catalogue, catalogue_version, COALESCE(attck_technique_id, ''),
		params, authorization_id, approval_request_id, policy_decision, mode, outcome, predicate_kind, predicate_marker,
		failure_cause, failure_basis, signature_set, evidence_addresses, operator, agent_id, notes, vantage,
		created_at, finished_at
		FROM harness.exploit_attempts WHERE engagement_id = $1 ORDER BY id`, x.id)
}

func (x *exporter) retests() []auditbundle.Retest {
	runs := exportRows(x, func(r pgx.CollectableRow) (t auditbundle.Retest, err error) {
		var (
			created           time.Time
			started, finished *time.Time
		)
		err = r.Scan(&t.ID, &t.BaselineEngagementID, &t.RetestEngagementID, &t.Status, &t.RequestedBy, &t.FindingIDs,
			&created, &started, &finished)
		t.CreatedAt, t.StartedAt, t.FinishedAt = exportAt(created), exportTime(started), exportTime(finished)
		t.FindingIDs, t.Results = nonNil(t.FindingIDs), []auditbundle.RetestResult{}
		return t, err
	}, `SELECT id, baseline_engagement_id, retest_engagement_id, status, requested_by, finding_ids, created_at, started_at, finished_at
		FROM harness.retest_runs WHERE baseline_engagement_id = $1 OR retest_engagement_id = $1 ORDER BY id`, x.id)
	byID := make(map[int64]*auditbundle.Retest, len(runs))
	for i := range runs {
		byID[runs[i].ID] = &runs[i]
	}
	type checked struct {
		run int64
		r   auditbundle.RetestResult
	}
	for _, c := range exportRows(x, func(r pgx.CollectableRow) (c checked, err error) {
		var (
			proof []byte
			at    time.Time
		)
		err = r.Scan(&c.run, &c.r.FindingID, &c.r.Outcome, &c.r.Answered, &c.r.Detail, &proof, &c.r.ExecutionIDs, &at)
		if len(proof) > 0 {
			c.r.Proof = proof
		}
		c.r.ExecutionIDs, c.r.CheckedAt = nonNil(c.r.ExecutionIDs), exportAt(at)
		return c, err
	}, `SELECT s.retest_run_id, s.finding_id, s.outcome, s.answered, s.detail, s.proof, s.execution_ids, s.checked_at
		FROM harness.retest_results s JOIN harness.retest_runs r ON r.id = s.retest_run_id
		WHERE r.baseline_engagement_id = $1 OR r.retest_engagement_id = $1 ORDER BY s.retest_run_id, s.finding_id`, x.id) {
		byID[c.run].Results = append(byID[c.run].Results, c.r)
	}
	return runs
}

func (x *exporter) persistenceTests() []auditbundle.PersistenceTest {
	return exportRows(x, func(r pgx.CollectableRow) (p auditbundle.PersistenceTest, err error) {
		var (
			created, expires           time.Time
			deployed, proven, tornDown *time.Time
		)
		err = r.Scan(&p.ID, &p.Box, &p.Target, &p.TechniqueID, &p.ATTCK, &p.Kind, &p.Marker, &p.TeardownCmd, &p.VerifyCmd,
			&p.DeployCmd, &p.Interpreter, &p.Files, &p.Status, &deployed, &expires, &proven, &tornDown, &p.Note, &created)
		if len(p.Files) == 0 {
			p.Files = nil
		}
		p.DeployedAt, p.ExpiresAt, p.ProvenAt = exportTime(deployed), exportAt(expires), exportTime(proven)
		p.TornDownAt, p.CreatedAt = exportTime(tornDown), exportAt(created)
		return p, err
	}, `SELECT id, box, target, technique_id, attck, kind, marker, teardown_cmd, verify_cmd,
		deploy_cmd, interpreter, files, status, deployed_at, expires_at, proven_at, torn_down_at, note, created_at
		FROM harness.persistence_tests WHERE engagement_id = $1 ORDER BY id`, x.id)
}

func (x *exporter) hosts() []auditbundle.Host {
	hosts := exportRows(x, func(r pgx.CollectableRow) (h auditbundle.Host, err error) {
		var first, last time.Time
		err = r.Scan(&h.ID, &h.Address, &h.Hostname, &h.Source, &first, &last)
		h.FirstSeen, h.LastSeen, h.Services = exportAt(first), exportAt(last), []auditbundle.Service{}
		return h, err
	}, `SELECT id, address, hostname, source, first_seen, last_seen
		FROM harness.discovered_hosts WHERE engagement_id = $1 ORDER BY id`, x.id)
	byID := make(map[int64]*auditbundle.Host, len(hosts))
	for i := range hosts {
		byID[hosts[i].ID] = &hosts[i]
	}
	type found struct {
		host int64
		s    auditbundle.Service
	}
	for _, f := range exportRows(x, func(r pgx.CollectableRow) (f found, err error) {
		var last time.Time
		err = r.Scan(&f.host, &f.s.Port, &f.s.Proto, &f.s.Service, &f.s.Version, &f.s.Product, &f.s.ProductVersion,
			&f.s.ProductDistro, &f.s.Banner, &last)
		f.s.LastSeen = exportAt(last)
		return f, err
	}, `SELECT s.host_id, s.port, s.proto, s.service, s.version, s.product, s.product_version, s.product_distro, s.banner, s.last_seen
		FROM harness.discovered_services s JOIN harness.discovered_hosts h ON h.id = s.host_id
		WHERE h.engagement_id = $1 ORDER BY s.host_id, s.port, s.proto`, x.id) {
		byID[f.host].Services = append(byID[f.host].Services, f.s)
	}
	return hosts
}

// assetClasses are the classes in force for the engagement: its own, then
// its target's.
func (x *exporter) assetClasses() []auditbundle.AssetClass {
	return exportRows(x, func(r pgx.CollectableRow) (c auditbundle.AssetClass, err error) {
		var (
			match            []byte
			created, updated time.Time
		)
		err = r.Scan(&c.ID, &c.Owner, &match, &c.Criticality, &c.DataClasses, &c.AvailabilitySensitive, &c.Note, &c.CreatedBy,
			&created, &updated)
		c.Match, c.CreatedAt, c.UpdatedAt = exportRaw(match), exportAt(created), exportAt(updated)
		c.DataClasses = nonNil(c.DataClasses)
		return c, err
	}, `SELECT a.id, CASE WHEN a.engagement_id IS NULL THEN 'target' ELSE 'engagement' END, a.match, a.criticality,
		a.data_classes, a.availability_sensitive, a.note, a.created_by, a.created_at, a.updated_at
		FROM harness.asset_classes a JOIN harness.engagements e ON e.id = $1
		WHERE a.engagement_id = e.id OR (a.target_id IS NOT NULL AND a.target_id = e.target_id)
		ORDER BY a.engagement_id NULLS LAST, a.id`, x.id)
}

// blobs are the evidence blobs the engagement's evidence index cites, in
// address order, and the list of those no longer stored.
func (x *exporter) blobs(read func(sha string) ([]byte, error)) []auditbundle.Content {
	cited := exportRows(x, func(r pgx.CollectableRow) (sha string, err error) {
		err = r.Scan(&sha)
		return sha, err
	}, `SELECT DISTINCT sha256 FROM harness.evidence_refs WHERE engagement_id = $1 ORDER BY sha256`, x.id)
	var (
		out     []auditbundle.Content
		missing []auditbundle.EvidenceMissing
	)
	for _, sha := range cited {
		data, err := read(sha)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = append(missing, auditbundle.EvidenceMissing{SHA256: sha, Reason: "not stored"})
		case err != nil:
			if x.err == nil {
				x.err = fmt.Errorf("evidence blob %s: %w", sha, err)
			}
			return nil
		default:
			out = append(out, auditbundle.Content{Kind: auditbundle.KindEvidenceBlob, Path: auditbundle.BlobPath(sha), Data: data})
		}
	}
	return append(out, exportLines(auditbundle.KindEvidenceMissing, missing))
}

// authorizationDocument is the attached authorization's document, as
// uploaded; authorization.json records its digest.
func (x *exporter) authorizationDocument(authID int64) auditbundle.Content {
	var doc []byte
	if x.err == nil {
		x.err = x.tx.QueryRow(x.ctx, `SELECT document FROM harness.authorizations WHERE id = $1`, authID).Scan(&doc)
	}
	return auditbundle.Content{Kind: auditbundle.KindAuthorizationDocument, Data: doc, Records: 1}
}
