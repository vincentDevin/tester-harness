package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditchain"
	"tester-harness/internal/events"
)

// audExpect checks a fail-in-turn run failed at least one statement of each
// kind named.
func audExpect(t *testing.T, got map[string]int, kinds ...string) {
	t.Helper()
	for _, k := range kinds {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
}

// audExec runs q on the pool, past the fault hook.
func audExec(t *testing.T, p *Pool, q string, args ...any) {
	t.Helper()
	if _, err := p.Pool.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// A full export of a finished engagement with a record in every table reads
// it in one transaction, and a failure of any read, in either depth, comes
// back as an error.
func TestAudExportFailsOnEveryRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "faulty")
	other := f.start(t, "other", EngagementInProgress)
	key := testInstanceKey(t)
	act := func(eng int64, title, conn string) {
		t.Helper()
		if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeToolCall, Source: events.SourceAgent,
			EngagementID: eng, ConnID: conn, Title: title, Payload: map[string]any{"note": title}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewAPIKeys(f.pool).Insert(ctx, APIKeyInsert{ID: "k-faulty", Name: "agent", KeyPrefix: "th_faulty", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeConnectionConnected, Source: events.SourceSystem,
		ConnID: "c-faulty", Title: "agent"}); err != nil {
		t.Fatal(err)
	}
	act(f.eng.ID, "mine-1", "c-faulty")
	act(other.ID, "theirs-1", "c-other")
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
		Reason: "active scan", ExpiresAt: time.Now().Add(time.Hour), ConnID: "c-faulty", APIKeyID: "k-faulty"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCheckpoints(f.pool).Open(ctx, OpenCheckpointInput{EngagementID: f.eng.ID, ConnID: "c-faulty", Title: "Pivot", Question: "Go deeper?"}); err != nil {
		t.Fatal(err)
	}
	audExec(t, f.pool, `INSERT INTO harness.approval_decisions (approval_id, operator_id, key_id, approved, note, signoff_id)
		VALUES ($1, $2, $3, true, 'in scope', $4)`, approval.ID, f.op.ID, f.keyID, signed)
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeAuditGap, Source: events.SourceSystem,
		Payload: map[string]any{"dropped": 2, "reason": "queue_full"}}); err != nil {
		t.Fatal(err)
	}
	act(f.eng.ID, "mine-2", "c-faulty")
	audExec(t, f.pool, `UPDATE harness.operator_keys SET enrol_envelope = '{"proof": true}' WHERE key_id = $1`, f.keyID)
	audExec(t, f.pool, `UPDATE harness.authorizations SET scope = '{"hostnames": ["agent.example.com", "faulty.example.com"]}', scope_source = 'late' WHERE id = $1`, auth.ID)
	sealAll(t, f.acts)
	audExec(t, f.pool, `UPDATE harness.activity_events SET chain_version = 1 WHERE title = 'theirs-1'`)
	if cp, err := f.acts.WriteCheckpoint(ctx, key, 0, time.Now()); err != nil || cp == nil {
		t.Fatalf("WriteCheckpoint = %+v, %v", cp, err)
	}

	// The full-depth tables.
	shot := []byte("a screenshot's bytes")
	sum := sha256.Sum256(shot)
	sha, pruned := hex.EncodeToString(sum[:]), strings.Repeat("e", 64)
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	id, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: f.eng.ID, TargetID: f.eng.TargetID, Title: "Stored XSS",
		Severity: "HIGH", Fingerprint: "fp-xss", Owner: "web team", DueDate: &due, Remediation: "Encode output.",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Evidence: map[string]any{"impact": "session theft"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewFindingPriority(f.pool).Recompute(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engs.ChangeFinding(ctx, id, FindingChange{Status: "confirmed", By: "alice", Note: "reproduced"}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range [][2]string{{sha, "vulnerabilities"}, {pruned, "tool_runs"}} {
		audExec(t, f.pool, `INSERT INTO harness.evidence_blobs (sha256, bytes, media_type) VALUES ($1, 10, 'image/png')`, ref[0])
		audExec(t, f.pool, `INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
			VALUES ($1, $2, 'screenshot', $3, $4, 'cited')`, ref[0], f.eng.ID, ref[1], strconv.FormatInt(id, 10))
	}
	if _, _, err := NewFindingTickets(f.pool).File(ctx, id, "servicedesk", "alice", func(context.Context) (string, string, error) {
		return "INC-7", "https://tickets.example.com/INC-7", nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewExploitAttempts(f.pool).Record(ctx, RecordAttemptInput{EngagementID: f.eng.ID, FindingID: &id,
		TargetAsset: "app.example.com:443", Technique: "xss/stored", Mode: AttemptModeDryRun, Outcome: OutcomePlanned}); err != nil {
		t.Fatal(err)
	}
	var run int64
	if err := f.pool.Pool.QueryRow(ctx, `INSERT INTO harness.retest_runs (baseline_engagement_id, retest_engagement_id, status, requested_by, finding_ids)
		VALUES ($1, $2, 'finished', 'alice', ARRAY[$3::bigint]) RETURNING id`, f.eng.ID, other.ID, id).Scan(&run); err != nil {
		t.Fatal(err)
	}
	audExec(t, f.pool, `INSERT INTO harness.retest_results (retest_run_id, finding_id, outcome, answered, detail, proof) VALUES ($1, $2, 'fixed', true, 'no script ran', '{"ok": true}')`, run, id)
	audExec(t, f.pool, `INSERT INTO harness.persistence_tests (engagement_id, box, technique_id, kind, marker, teardown_cmd, status, expires_at)
		VALUES ($1, 'sandbox-1', 'beacon/http', 'beacon', 'm-1', 'rm /tmp/m-1', 'torn_down', $2)`, f.eng.ID, due)
	var host int64
	if err := f.pool.Pool.QueryRow(ctx, `INSERT INTO harness.discovered_hosts (engagement_id, address, hostname, source)
		VALUES ($1, '192.0.2.10', 'app.example.com', 'nmap') RETURNING id`, f.eng.ID).Scan(&host); err != nil {
		t.Fatal(err)
	}
	audExec(t, f.pool, `INSERT INTO harness.discovered_services (host_id, port, service, product, product_version) VALUES ($1, 443, 'https', 'nginx', '1.27.3')`, host)
	audExec(t, f.pool, `INSERT INTO harness.asset_classes (engagement_id, match, criticality, created_by) VALUES ($1, '{"hosts": ["app.example.com"]}', 'crown_jewel', 'alice')`, f.eng.ID)
	if _, err := f.engs.Finish(ctx, f.eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}

	s := NewAuditExports(f.pool)
	fl := withFaults(f.pool)
	blob := func(want string) ([]byte, error) {
		if want == sha {
			return shot, nil
		}
		return nil, fmt.Errorf("blob %s: %w", want, fs.ErrNotExist)
	}
	t.Run("audit depth", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fl, false, func(int) error {
			_, _, err := s.Record(ctx, f.eng.ID, AuditExportOptions{Harness: "test", InstanceKey: key.Public})
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("full depth", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fl, false, func(int) error {
			_, _, err := s.Record(ctx, f.eng.ID, AuditExportOptions{Depth: auditbundle.DepthFull, Harness: "test", InstanceKey: key.Public,
				Blob: blob, AuthorizationDocument: true})
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtQuery, stmtQuery+" read")
	})
}

// The audit chain's seal and the read paths over it fail as errors, and a
// seal that fails leaves nothing sealed.
func TestAudChainFailsOnEveryStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	acts := NewActivityEvents(p)
	insert := func(n int) {
		t.Helper()
		for i := range n {
			if err := acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeToolCall, Source: events.SourceAgent,
				Title: fmt.Sprintf("row %d", i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert(2)
	sealAll(t, acts)
	insert(2)
	f := withFaults(p)

	t.Run("seal", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := acts.SealChain(ctx, 0)
			return err
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtRow, stmtQuery, stmtQuery+" read", stmtCommit)
	})
	insert(2)
	t.Run("seal with a limit", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := acts.SealChain(ctx, 1)
			return err
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtQuery)
	})
	t.Run("verify", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			_, err := acts.VerifyChain(ctx)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("stream", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			return acts.StreamChain(ctx, 0, 0, func(auditchain.Entry) error { return nil })
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("stream stops at the callback's error", func(t *testing.T) {
		stop := errors.New("stop")
		if err := acts.StreamChain(ctx, 0, 0, func(auditchain.Entry) error { return stop }); !errors.Is(err, stop) {
			t.Errorf("StreamChain = %v, want the callback's error", err)
		}
		var none *ActivityEvents
		if err := none.StreamChain(ctx, 0, 0, nil); err == nil {
			t.Error("StreamChain on no store succeeded")
		}
	})
	t.Run("anchor and sealed row", func(t *testing.T) {
		var id int64
		if err := p.Pool.QueryRow(ctx, `SELECT id FROM harness.activity_events WHERE hash IS NOT NULL ORDER BY id LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		got := failEachStatement(t, p, f, false, func(int) error {
			if _, err := newestChainAnchor(ctx, p); err != nil {
				return err
			}
			_, err := sealedRowHash(ctx, p, id)
			return err
		})
		audExpect(t, got, stmtRow)
	})
}

// Every change to who may sign writes its audit record in its own
// transaction: a failure of the change or of its record comes back as an
// error and leaves nothing behind.
func TestAudOperatorsFailOnEveryStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	ops := NewOperators(p)
	ops.SetAudit(func(events.ActivityEvent) {})
	pub := func(seed byte) (ed25519.PublicKey, string) {
		priv, id := testSignerKey(seed)
		return priv.Public().(ed25519.PublicKey), id
	}
	owner, err := ops.Create(ctx, "owner", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	// Keys enrolled and operators made outside the hook, for the changes below.
	for i := range 3 {
		key, id := pub(byte(10 + i))
		if _, err := ops.EnrolKey(ctx, owner.ID, "ed25519", key, id, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	_, revokable := pub(10)
	_, resolvable := pub(11)
	victim, err := ops.Create(ctx, "victim", "")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := ops.Create(ctx, "gone", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Disable(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("create", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, err := ops.Create(ctx, fmt.Sprintf("op-%d", run), "")
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtExec, stmtBatch, stmtCommit)
	})
	t.Run("enrol", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			key := make([]byte, ed25519.PublicKeySize)
			key[0] = byte(run)
			_, err := ops.EnrolKey(ctx, owner.ID, "ed25519", key, fmt.Sprintf("enrolled-%d", run), "laptop", json.RawMessage(`{"proof": true}`))
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtCommit)
	})
	t.Run("revoke", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return ops.RevokeKey(ctx, revokable, "rotated", nil)
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("disable", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return ops.Disable(ctx, victim.ID)
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtCommit)
	})
	t.Run("disable of one already disabled", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return ops.Disable(ctx, gone.ID)
		})
		audExpect(t, got, stmtRow, stmtQuery)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := ops.Get(ctx, owner.ID); err != nil {
				return err
			}
			if _, err := ops.List(ctx); err != nil {
				return err
			}
			_, _, err := ops.ResolveKey(ctx, resolvable)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("a key with no id", func(t *testing.T) {
		if _, err := ops.EnrolKey(ctx, owner.ID, "ed25519", make([]byte, ed25519.PublicKeySize), " ", "", nil); err == nil {
			t.Error("a key with no id was enrolled")
		}
	})
	t.Run("resolve the key of a disabled operator", func(t *testing.T) {
		key, id := pub(20)
		if _, err := ops.EnrolKey(ctx, gone.ID, "ed25519", key, id, "", nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ops.ResolveKey(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ResolveKey of a disabled operator's key = %v", err)
		}
	})
}

// A checkpoint is written, read and verified through statements that each
// surface their failure; a checkpoint that fails to write leaves none.
func TestAudChainCheckpointsFailOnEveryStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	acts := NewActivityEvents(p)
	key := testInstanceKey(t)
	acts.SetInstanceKey(key.Public)
	seedActivity(t, acts, 3)
	sealAll(t, acts)
	if cp, err := acts.WriteCheckpoint(ctx, key, 0, time.Now()); err != nil || cp == nil {
		t.Fatalf("WriteCheckpoint = %+v, %v", cp, err)
	}
	seedActivity(t, acts, 2)
	sealAll(t, acts)
	f := withFaults(p)

	t.Run("write", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			cp, err := acts.WriteCheckpoint(ctx, key, 0, time.Now())
			if err == nil && cp == nil {
				return errors.New("no checkpoint written")
			}
			return err
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtRow, stmtCommit)
	})
	t.Run("verify", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			v, err := acts.VerifyChain(ctx)
			if err == nil && !v.Intact {
				return fmt.Errorf("chain broken: %+v", v.Break)
			}
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery)
	})
	t.Run("series start, undelivered and delivered", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			if _, _, err := acts.CheckpointSeriesStart(ctx, key.ID); err != nil {
				return err
			}
			list, err := acts.UndeliveredCheckpoints(ctx, 10)
			if err != nil {
				return err
			}
			return acts.MarkCheckpointDelivered(ctx, list[0].ID, time.Now())
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read", stmtExec)
	})
}
