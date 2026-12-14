package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tester-harness/internal/assetgraph"
	"tester-harness/internal/sandbox"
)

// AssetGraph derives the engagement's asset graph from its records, read in
// one snapshot: the domains its scope names, what OSINT and discovery found,
// its findings and attempts, the links operators declared between findings,
// and the asset classes in force.
func (e *Engagements) AssetGraph(ctx context.Context, id int64) (assetgraph.Graph, error) {
	if e == nil {
		return assetgraph.Graph{}, errors.New("engagements store: postgres not configured")
	}
	tx, err := e.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return assetgraph.Graph{}, fmt.Errorf("asset graph: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		scope  []byte
		target uuid.NullUUID
	)
	err = tx.QueryRow(ctx, `SELECT COALESCE(scope, '{}'::jsonb), target_id FROM harness.engagements WHERE id = $1`, id).Scan(&scope, &target)
	if errors.Is(err, pgx.ErrNoRows) {
		return assetgraph.Graph{}, fmt.Errorf("engagement %d %w", id, ErrNotFound)
	}
	if err != nil {
		return assetgraph.Graph{}, fmt.Errorf("asset graph: engagement: %w", err)
	}
	f := assetgraph.Facts{EngagementID: id}
	var sc sandbox.Scope
	if json.Unmarshal(scope, &sc) == nil {
		for _, h := range sc.Hostnames {
			f.Domains = append(f.Domains, strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(h), "*"), "."))
		}
	}
	x := &exporter{ctx: ctx, tx: tx, id: id}
	for _, a := range exportRows(x, func(r pgx.CollectableRow) (a [2]string, err error) {
		err = r.Scan(&a[0], &a[1])
		return a, err
	}, `SELECT kind, value FROM harness.osint_assets WHERE engagement_id = $1 AND kind IN ('subdomain', 'url') ORDER BY id`, id) {
		if a[0] == "subdomain" {
			f.Subdomains = append(f.Subdomains, a[1])
		} else {
			f.URLs = append(f.URLs, a[1])
		}
	}
	f.Hosts = graphHosts(x)
	f.Findings = exportRows(x, func(r pgx.CollectableRow) (fi assetgraph.Finding, err error) {
		err = r.Scan(&fi.ID, &fi.Title, &fi.Severity, &fi.Status, &fi.Target)
		fi.Target = strings.TrimSpace(fi.Target)
		return fi, err
	}, `SELECT id, title, severity, status, COALESCE(evidence->>'target', '') FROM harness.vulnerabilities
		WHERE engagement_id = $1 ORDER BY id`, id)
	f.Attempts = exportRows(x, func(r pgx.CollectableRow) (at assetgraph.Attempt, err error) {
		var finding *int64
		err = r.Scan(&at.ID, &finding, &at.Target, &at.Technique, &at.Outcome)
		at.FindingID, at.Proven = exportID(finding), at.Outcome == OutcomeSucceeded
		return at, err
	}, `SELECT id, finding_id, target_asset, technique, outcome FROM harness.exploit_attempts WHERE engagement_id = $1 ORDER BY id`, id)
	f.Links = exportRows(x, func(r pgx.CollectableRow) (l assetgraph.Link, err error) {
		err = r.Scan(&l.From, &l.To, &l.Relation, &l.Note)
		return l, err
	}, `SELECT from_finding_id, to_finding_id, relation, COALESCE(notes, '') FROM harness.kill_chain_edges
		WHERE engagement_id = $1 ORDER BY id`, id)
	if x.err == nil {
		var rows pgx.Rows
		if rows, x.err = tx.Query(ctx, `SELECT `+assetClassColumns+` FROM harness.asset_classes
			WHERE engagement_id = $1 OR (target_id IS NOT NULL AND target_id = $2)
			ORDER BY engagement_id NULLS LAST, id`, id, target); x.err == nil {
			var classes []AssetClass
			classes, x.err = scanAssetClasses(rows)
			f.Classes = Classes(classes)
		}
	}
	if x.err != nil {
		return assetgraph.Graph{}, fmt.Errorf("asset graph: %w", x.err)
	}
	return assetgraph.Derive(f), nil
}

// graphHosts are the engagement's discovered hosts with their services.
func graphHosts(x *exporter) []assetgraph.Host {
	hosts := exportRows(x, func(r pgx.CollectableRow) (h assetgraph.Host, err error) {
		err = r.Scan(&h.ID, &h.Address, &h.Hostname)
		return h, err
	}, `SELECT id, address, hostname FROM harness.discovered_hosts WHERE engagement_id = $1 ORDER BY id`, x.id)
	index := make(map[int64]int, len(hosts))
	for i, h := range hosts {
		index[h.ID] = i
	}
	type found struct {
		host int64
		s    assetgraph.Service
	}
	for _, f := range exportRows(x, func(r pgx.CollectableRow) (f found, err error) {
		err = r.Scan(&f.host, &f.s.Port, &f.s.Proto, &f.s.Name, &f.s.Version)
		return f, err
	}, `SELECT s.host_id, s.port, s.proto, s.service, s.version FROM harness.discovered_services s
		JOIN harness.discovered_hosts h ON h.id = s.host_id WHERE h.engagement_id = $1 ORDER BY s.host_id, s.port, s.proto`, x.id) {
		hosts[index[f.host]].Services = append(hosts[index[f.host]].Services, f.s)
	}
	return hosts
}
