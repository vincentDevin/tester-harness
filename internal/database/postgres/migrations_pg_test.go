package postgres

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/testkit/pgtest"
)

// wantMigrations is the HARDCODED authoritative list: adding migration 0031
// must consciously touch this test — that is the point.
var wantMigrations = []string{
	"0001_init.sql",
	"0002_knowledge.sql",
	"0003_legacy.sql",
	"0004_batch_task_role.sql",
	"0005_backend_secret_events.sql",
	"0006_targets.sql",
	"0007_targets_backfill_orphans.sql",
	"0008_backend_context_budgets.sql",
	"0009_target_notes_and_pins.sql",
	"0010_target_id_not_null.sql",
	"0011_hosts.sql",
	"0012_agents.sql",
	"0013_activity_events.sql",
	"0014_mcp_sessions.sql",
	"0015_api_keys.sql",
	"0016_alert_webhooks.sql",
	"0017_alert_webhooks_discord.sql",
	"0018_batch_task_member_results.sql",
	"0019_target_notes_engagement_id.sql",
	"0020_targets_dedupe_and_unique.sql",
	"0021_batch_tasks_position.sql",
	"0022_findings_model.sql",
	"0023_drop_legacy_vulnerabilities.sql",
	"0024_approval_requests.sql",
	"0025_authorizations.sql",
	"0026_activity_hash_chain.sql",
	"0027_exploit_attempts.sql",
	"0028_exploit_catalogue.sql",
	"0029_catalogue_session_types.sql",
	"0030_payload_artifacts.sql",
	"0031_detection_results.sql",
	"0032_detection_results_one_per_source.sql",
	"0033_campaign_techniques.sql",
	"0034_exploit_attempts_vantage_salt.sql",
	"0035_scheduled_jobs.sql",
	"0036_discovered_hosts.sql",
	"0037_persistence_tests.sql",
	"0038_osint_research.sql",
	"0039_engagement_opsec.sql",
	"0040_drop_unused_tables.sql",
	"0041_tool_run_execution_id.sql",
	"0042_drop_knowledge_retrieval_logs.sql",
	"0043_intercept_rules.sql",
	"0044_roe_documents.sql",
	"0045_exploit_attempt_predicate.sql",
	"0046_finding_priority.sql",
	"0047_operator_registry.sql",
	"0048_roe_signoff.sql",
	"0049_authorization_signoff.sql",
	"0050_approval_context.sql",
	"0051_approval_decision_signoff.sql",
	"0052_engagement_hold.sql",
	"0053_authorization_scope.sql",
	"0054_asset_classes.sql",
	"0055_approval_deviation.sql",
	"0056_operator_checkpoints.sql",
	"0057_approval_policy.sql",
	"0058_approval_decisions.sql",
	"0059_alert_target_formats.sql",
	"0060_evidence_index.sql",
	"0061_payload_digest_basis.sql",
	"0062_finding_events.sql",
	"0063_findings_dedupe.sql",
	"0064_finding_events_signoff.sql",
	"0065_finding_events_assignment.sql",
	"0066_activity_chain_v2.sql",
	"0067_client_attribution.sql",
	"0068_actor_columns.sql",
	"0069_chain_checkpoints.sql",
	"0070_chain_checkpoint_delivery.sql",
	"0071_operator_key_enrol_proof.sql",
	"0072_http_exchanges.sql",
	"0073_attempt_failure_cause.sql",
	"0074_retest_recipes.sql",
	"0075_retest_runs.sql",
	"0076_retest_engagements.sql",
	"0077_cve_records.sql",
	"0078_cve_matches.sql",
	"0079_exploit_intel_sources.sql",
	"0080_cve_match_triage.sql",
	"0081_authorization_program.sql",
	"0082_finding_tickets.sql",
	"0083_alert_target_options.sql",
	"0084_approval_requester.sql",
	"0085_http_exchange_protocol.sql",
	"0086_protocol_probe_results.sql",
	"0087_technique_observations.sql",
	"0088_detection_packs.sql",
	"0089_detection_result_rule.sql",
	"0090_generated_rules.sql",
	"0091_validation_runs.sql",
	"0092_job_runs_keep_on_delete.sql",
	"0093_http_exchange_conn.sql",
	"0094_persistence_test_record.sql",
	"0095_engagement_outcomes.sql",
	"0096_feed_fetches.sql",
	"0097_poc_artifacts.sql",
	"0098_poc_evidence.sql",
	"0099_outcome_recompute.sql",
	"0100_cve_source_ecosystems.sql",
	"0101_knowledge_item_provenance.sql",
	"0102_priority_provenance.sql",
	"0103_benchmark_runs.sql",
	"0104_mitigations.sql",
	"0105_outcome_mitigations.sql",
	"0106_methodology.sql",
	"0107_lessons.sql",
	"0108_activity_fk_restrict.sql",
	"0109_vantage_artifacts.sql",
	"0110_created_artifacts.sql",
	"0111_captured_secrets.sql",
	"0112_evidence_grade.sql",
	"0113_capability_revisions.sql",
}

// droppedTables are removed by 0040 and 0042; no code path reads or writes them.
var droppedTables = []string{
	"process_details", "conversation_group_mappings", "attack_chain_edges",
	"attack_chain_nodes", "messages", "conversation_groups", "conversations",
	"batch_task_member_results", "batch_tasks", "batch_task_queues",
	"agent_group_members", "agent_groups", "agents", "sandbox_hosts",
	"backend_context_budgets", "backend_secret_events", "traces",
	"engagement_context_pins", "target_notes", "knowledge_retrieval_logs",
}

// TestMigrationsFromZero pins the from-zero boot path: postgres.New against
// an empty database applies every embedded migration exactly once (in
// filename order, one tx per file), nothing is pre-populated, and the dropped
// tables no longer exist.
func TestMigrationsFromZero(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()

	rows, err := pool.Query(ctx, "SELECT name FROM harness.schema_migrations ORDER BY name")
	if err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	var applied []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		applied = append(applied, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	if len(applied) != len(wantMigrations) {
		t.Fatalf("applied %d migrations (%v), want %d — a new migration must update wantMigrations consciously", len(applied), applied, len(wantMigrations))
	}
	for i, want := range wantMigrations {
		if applied[i] != want {
			t.Errorf("migration[%d] = %q, want %q", i, applied[i], want)
		}
	}

	for _, table := range droppedTables {
		var exists bool
		if err := pool.QueryRow(ctx, "SELECT to_regclass('harness."+table+"') IS NOT NULL").Scan(&exists); err != nil {
			t.Errorf("check %s: %v", table, err)
			continue
		}
		if exists {
			t.Errorf("table harness.%s still exists after its drop migration", table)
		}
	}

	for _, table := range []string{"targets", "engagements", "vulnerabilities", "activity_events", "api_keys"} {
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM harness."+table).Scan(&n); err != nil {
			t.Errorf("count %s: %v", table, err)
			continue
		}
		if n != 0 {
			t.Errorf("table %s has %d rows on a fresh database, want 0", table, n)
		}
	}
}

// TestMigrationsIdempotent pins the bookkeeping: running postgres.New a
// second time against an already-migrated database is a no-op (the
// schema_migrations names gate each file).
func TestMigrationsIdempotent(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	first, err := New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("first New = %v, want nil", err)
	}
	first.Close()

	second, err := New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("second New = %v, want nil (re-running migrations must be a no-op)", err)
	}
	defer second.Close()

	var n int
	if err := second.QueryRow(ctx, "SELECT count(*) FROM harness.schema_migrations").Scan(&n); err != nil {
		t.Fatalf("count schema_migrations: %v", err)
	}
	if n != len(wantMigrations) {
		t.Errorf("schema_migrations rows = %d after second New, want %d", n, len(wantMigrations))
	}
}
