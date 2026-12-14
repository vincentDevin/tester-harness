package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"tester-harness/internal/assets"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// audEngagement starts an in-progress engagement with a target.
func audEngagement(t *testing.T, p *Pool, name string) Engagement {
	t.Helper()
	engs := NewEngagements(p)
	engs.SetTargets(NewTargets(p))
	eng, err := engs.Start(context.Background(), Engagement{Name: name, Target: name + ".example.com", Status: EngagementInProgress,
		Scope: []byte(`{"hostnames":["` + name + `.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// audSHA is the nth blob address.
func audSHA(n int) string { return fmt.Sprintf("%064x", n) }

// New names the step that failed.
func TestAudNewFailsAtEachStep(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for name, c := range map[string]struct{ dsn, want string }{
		"a malformed dsn":     {"postgres://user@host:notaport/db", "bootstrap connect"},
		"a port nothing uses": {"postgres://127.0.0.1:1/harness?connect_timeout=2", "bootstrap connect"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := New(ctx, c.dsn, zap.NewNop())
			if err == nil || p != nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("New = %v, %v; want an error naming %q", p, err, c.want)
			}
		})
	}
}

// A second run over a migrated schema applies nothing; a schema the
// migrations cannot run over fails, naming the step.
func TestAudMigrationsReportEachStep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	if err := p.runMigrations(ctx); err != nil {
		t.Fatalf("a second run over a migrated schema = %v", err)
	}
	var last string
	if err := p.Pool.QueryRow(ctx, `SELECT name FROM harness.schema_migrations ORDER BY name DESC LIMIT 1`).Scan(&last); err != nil {
		t.Fatal(err)
	}

	t.Run("the record cannot be written", func(t *testing.T) {
		audExec(t, p, `DELETE FROM harness.schema_migrations WHERE name = $1`, last)
		audExec(t, p, `CREATE FUNCTION harness.aud_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
		audExec(t, p, `CREATE TRIGGER aud_refuse BEFORE INSERT ON harness.schema_migrations FOR EACH ROW EXECUTE FUNCTION harness.aud_refuse()`)
		if err := p.runMigrations(ctx); err == nil || !strings.Contains(err.Error(), "record "+last) {
			t.Errorf("runMigrations = %v, want a failure to record %s", err, last)
		}
		audExec(t, p, `DROP TRIGGER aud_refuse ON harness.schema_migrations`)
	})
	t.Run("a migration cannot be applied", func(t *testing.T) {
		audExec(t, p, `DELETE FROM harness.schema_migrations WHERE name = (SELECT min(name) FROM harness.schema_migrations)`)
		if err := p.runMigrations(ctx); err == nil || !strings.Contains(err.Error(), "apply ") {
			t.Errorf("runMigrations = %v, want a failure to apply", err)
		}
	})
	t.Run("the ledger cannot be read", func(t *testing.T) {
		audExec(t, p, `ALTER TABLE harness.schema_migrations RENAME COLUMN name TO label`)
		if err := p.runMigrations(ctx); err == nil || !strings.Contains(err.Error(), "check migration") {
			t.Errorf("runMigrations = %v, want a failure to check", err)
		}
	})
	t.Run("the database is gone", func(t *testing.T) {
		p.Close()
		if err := p.runMigrations(ctx); err == nil || !strings.Contains(err.Error(), "bootstrap") {
			t.Errorf("runMigrations on a closed pool = %v, want a bootstrap failure", err)
		}
	})
}

// Every method of the tool execution store surfaces a failed statement; a
// store that skips a row it cannot scan is the one deliberate exception.
func TestAudToolExecutionsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	s := NewToolExecutions(p)
	s.SetArgRedactor(func(_ string, a map[string]any) map[string]any { return a })
	s.SetResultRedactor(func(v string) string { return v })
	started := time.Now().Add(-time.Minute)
	ended := started.Add(time.Second)
	exec := func(id string) *toolapi.ToolExecution {
		return &toolapi.ToolExecution{ID: id, ToolName: "nmap", Arguments: map[string]any{"host": "app.example.com"}, Status: "failed",
			Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "done"}}}, Error: "boom",
			StartTime: started, EndTime: &ended, Duration: time.Second, ConnID: "c1", APIKeyID: "", EngagementID: 0}
	}
	for _, id := range []string{"seed-1", "seed-2", "gone-1", "gone-2", "gone-3"} {
		if err := s.SaveToolExecution(ctx, exec(id)); err != nil {
			t.Fatal(err)
		}
	}
	seen := time.Now()
	for _, name := range []string{"nmap", "ffuf"} {
		if err := s.SaveToolStats(ctx, name, &toolapi.ToolStats{TotalCalls: 2, SuccessCalls: 1, FailedCalls: 1, LastCallTime: &seen}); err != nil {
			t.Fatal(err)
		}
	}
	f := withFaults(p)

	t.Run("save", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			return s.SaveToolExecution(ctx, exec(fmt.Sprintf("run-%d", run)))
		})
		audExpect(t, got, stmtExec)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatementExcept(t, p, f, true, []string{"FROM harness.tool_executions\n\t\tWHERE id = ANY", "ORDER BY start_time"}, func(int) error {
			if _, err := s.CountToolExecutions(ctx, "failed", "nmap"); err != nil {
				return err
			}
			if _, err := s.LoadToolExecutions(ctx); err != nil {
				return err
			}
			if _, err := s.LoadToolExecutionsWithPagination(ctx, 0, 20000, "failed", "nm"); err != nil {
				return err
			}
			if _, err := s.GetToolExecution(ctx, "seed-1"); err != nil {
				return err
			}
			_, err := s.GetToolExecutionsByIDs(ctx, []string{"seed-1", "seed-2"})
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("deletes", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			if err := s.DeleteToolExecution(ctx, "gone-1"); err != nil {
				return err
			}
			return s.DeleteToolExecutions(ctx, []string{"gone-2", "gone-3"})
		})
		audExpect(t, got, stmtExec)
	})
	t.Run("statistics", func(t *testing.T) {
		got := failEachStatementExcept(t, p, f, false, []string{"FROM harness.tool_stats"}, func(int) error {
			if err := s.SaveToolStats(ctx, "nmap", &toolapi.ToolStats{TotalCalls: 3}); err != nil {
				return err
			}
			if err := s.UpdateToolStats(ctx, "nmap", 1, 1, 0, &seen); err != nil {
				return err
			}
			_, err := s.LoadToolStats(ctx)
			return err
		})
		audExpect(t, got, stmtExec, stmtQuery)
	})
	t.Run("a decrease to zero deletes the record in one transaction", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return s.DecreaseToolStats(ctx, "ffuf", 2, 1, 1)
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtRow, stmtCommit)
	})
	t.Run("a decrease of an unknown tool", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return s.DecreaseToolStats(ctx, "unknown", 1, 1, 0)
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtRow, stmtCommit)
	})
}

// A tool run and its evidence are recorded in one transaction.
func TestAudToolRunsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "runs")
	s := NewToolRuns(p)
	exit := 0
	id, err := s.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: "exec-1", Args: map[string]any{"host": "app.example.com"},
		StdoutAddress: "sha256:" + audSHA(1), StderrAddress: audSHA(2), ExitCode: &exit, DurationMS: 5})
	if err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("record", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, err := s.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExitCode: &exit,
				StdoutAddress: "sha256:" + audSHA(100+run), Stdout: &EvidenceBlob{SHA256: audSHA(100 + run), Bytes: 5, MediaType: "text/plain"}})
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.Get(ctx, id); err != nil {
				return err
			}
			if _, err := s.GetByExecutionID(ctx, "exec-1"); err != nil {
				return err
			}
			if _, err := s.ListForEngagement(ctx, eng.ID, 10); err != nil {
				return err
			}
			if _, err := s.ReferencedEvidence(ctx); err != nil {
				return err
			}
			if _, err := s.LinkableRuns(ctx, LinkableRunsInput{EngagementID: eng.ID, Since: time.Now().Add(-time.Hour), Limit: 5, ExcludeTools: []string{"x"}}); err != nil {
				return err
			}
			_, err := s.ListForFinding(ctx, 7)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("link a finding", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			n, err := s.LinkFindingToRuns(ctx, 7, []int64{id})
			if err == nil && n == 0 {
				return errors.New("linked no run")
			}
			return err
		})
		audExpect(t, got, stmtExec)
	})
}

// Captured exchanges are indexed with their evidence in one transaction.
func TestAudHTTPExchangesFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "http")
	s := NewHTTPExchanges(p)
	status := 200
	in := func(capture string, n int) RecordHTTPExchangeInput {
		return RecordHTTPExchangeInput{
			HTTPExchange: HTTPExchange{EngagementID: eng.ID, CaptureID: capture, ExecutionID: "exec-1", ExecutionMatch: ExecutionMatchSole, Method: "GET",
				Host: "app.example.com", Path: "/login", Status: &status, StartedAt: time.Now(), DurationMS: 3, Error: strings.Repeat("e", 2000),
				EvidenceSHA256: audSHA(n)},
			Document: EvidenceBlob{SHA256: audSHA(n), Bytes: 9, MediaType: "application/json"},
			Bodies:   []EvidenceBlob{{SHA256: audSHA(n + 1000), Bytes: 4}},
		}
	}
	if ok, err := s.Record(ctx, in("seed", 1)); err != nil || !ok {
		t.Fatalf("Record = %v, %v", ok, err)
	}
	var seeded int64
	if err := p.Pool.QueryRow(ctx, `SELECT id FROM harness.http_exchanges`).Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("record", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			ok, err := s.Record(ctx, in(fmt.Sprintf("run-%d", run), 10+run))
			if err == nil && !ok {
				return errors.New("not recorded")
			}
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.List(ctx, ListHTTPExchangesInput{EngagementID: eng.ID, Host: "app.example.com", PathPrefix: "/", Status: 200, ExecutionID: "exec-1", Limit: 5}); err != nil {
				return err
			}
			if _, err := s.Of(ctx, eng.ID, []int64{seeded}); err != nil {
				return err
			}
			_, err := s.CitedBy(ctx, 7)
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("cite", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			n, err := s.Cite(ctx, eng.ID, 7, []int64{seeded})
			if err == nil && n == 0 {
				return errors.New("cited nothing")
			}
			return err
		})
		audExpect(t, got, stmtExec)
	})
}

// The evidence index records a blob and its reference together.
func TestAudEvidenceIndexFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "evidence")
	s := NewEvidenceIndex(p)
	cite := EvidenceRef{EngagementID: eng.ID, Kind: EvidenceKindProof, RefTable: EvidenceRefVulnerabilities, RefID: "7"}
	if err := s.Record(ctx, EvidenceBlob{SHA256: audSHA(1), Bytes: 12, MediaType: "text/plain"}, cite); err != nil {
		t.Fatal(err)
	}
	audExec(t, p, `INSERT INTO harness.evidence_blobs (sha256, bytes) VALUES ($1, 3)`, audSHA(2))
	f := withFaults(p)

	t.Run("record", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			return s.Record(ctx, EvidenceBlob{SHA256: audSHA(10 + run), Bytes: 1}, cite)
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.ForEngagement(ctx, eng.ID, 0); err != nil {
				return err
			}
			if _, err := s.ForFinding(ctx, 7, EvidenceKindProof); err != nil {
				return err
			}
			if _, _, err := s.Cited(ctx, audSHA(1)); err != nil {
				return err
			}
			if _, err := s.Sizes(ctx, []string{audSHA(1)}); err != nil {
				return err
			}
			_, err := s.CitedSet(ctx)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("forget", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.ForgetUncited(ctx, 0)
			return err
		})
		audExpect(t, got, stmtExec)
	})
}

// Asset classes are replaced in one transaction, and read back after it.
func TestAudAssetClassesFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "classes")
	s := NewAssetClasses(p)
	class := assets.Class{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}}, Criticality: assets.CrownJewel, DataClasses: []string{"pii"}}
	if _, err := s.ReplaceForEngagement(ctx, eng.ID, []assets.Class{class}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceForTarget(ctx, eng.TargetID.UUID, []assets.Class{class}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.ForEngagement(ctx, eng.ID); err != nil {
				return err
			}
			_, err := s.ForTarget(ctx, eng.TargetID.UUID)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	// A replace reads the classes back before it commits: a failure anywhere
	// leaves the classes as they were.
	t.Run("replace for an engagement", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.ReplaceForEngagement(ctx, eng.ID, []assets.Class{class, class})
			return err
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("replace for a target", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.ReplaceForTarget(ctx, eng.TargetID.UUID, []assets.Class{class, class})
			return err
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtRow, stmtCommit)
	})
	t.Run("replace validates before it writes", func(t *testing.T) {
		if _, err := s.ReplaceForTarget(ctx, eng.TargetID.UUID, []assets.Class{{Criticality: "bogus"}}); !errors.Is(err, ErrInvalidAssetClass) {
			t.Errorf("ReplaceForTarget = %v, want ErrInvalidAssetClass", err)
		}
		if _, err := s.ForTarget(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
			t.Errorf("ForTarget of an unknown target = %v, want ErrNotFound", err)
		}
	})
}

// A checkpoint's answer and its audit trail are written together.
func TestAudCheckpointsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "checkpoints")
	s := NewCheckpoints(p)
	open := func(title string) Checkpoint {
		t.Helper()
		c, err := s.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, ConnID: "c1", Title: title, Question: "Go on?", Options: []string{"yes", "no"},
			Context: map[string]any{"at": "step 2"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	answered, withdrawn := open("answer"), open("withdraw")
	f := withFaults(p)
	audit := func(c Checkpoint) []events.ActivityEvent {
		return []events.ActivityEvent{{Type: events.TypeToolCall, Source: events.SourceOperator, Title: c.Title}}
	}

	t.Run("open", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, err := s.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, Title: fmt.Sprintf("t%d", run), Question: "q"})
			return err
		})
		audExpect(t, got, stmtRow)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.Get(ctx, answered.ID); err != nil {
				return err
			}
			_, err := s.List(ctx, eng.ID, CheckpointOpen, 0)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("withdraw", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.Withdraw(ctx, withdrawn.ID, eng.ID)
			return err
		})
		audExpect(t, got, stmtRow)
	})
	t.Run("withdraw a closed checkpoint", func(t *testing.T) {
		// Matching nothing, Withdraw reads the checkpoint to say why: a failed
		// read is reported as itself, not as a missing checkpoint.
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.Withdraw(ctx, withdrawn.ID, eng.ID)
			if errors.Is(err, ErrCheckpointClosed) {
				return nil
			}
			return err
		})
		if got[stmtRow] < 2 {
			t.Errorf("failed %v, want the update and the read", got)
		}
	})
	t.Run("answer", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := s.Answer(ctx, AnswerCheckpointInput{ID: answered.ID, Choice: "yes", Answer: "go", AnsweredBy: "alice", Audit: audit})
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtExec, stmtBatch, stmtCommit)
	})
	t.Run("a closed checkpoint", func(t *testing.T) {
		if _, err := s.Answer(ctx, AnswerCheckpointInput{ID: answered.ID, Answer: "again", AnsweredBy: "alice"}); !errors.Is(err, ErrCheckpointClosed) {
			t.Errorf("Answer = %v, want ErrCheckpointClosed", err)
		}
	})
}

// Discovered hosts and their services are upserted and listed through
// statements that each surface their failure.
func TestAudDiscoveredHostsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "hosts")
	s := NewDiscoveredHosts(p)
	host, err := s.UpsertHost(ctx, eng.ID, "192.0.2.10", "app.example.com", "nmap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertService(ctx, host, 443, "tcp", "https", "nginx 1.27.3", "HTTP/1.1 200"); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("upserts", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			h, err := s.UpsertHost(ctx, eng.ID, "192.0.2.10", "", "")
			if err != nil {
				return err
			}
			_, err = s.UpsertService(ctx, h, 443, "", "https", "nginx 1.27.3", "")
			return err
		})
		audExpect(t, got, stmtRow)
	})
	t.Run("list", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			hosts, err := s.ListByEngagement(ctx, eng.ID)
			if err == nil && (len(hosts) != 1 || len(hosts[0].Services) != 1) {
				return fmt.Errorf("hosts = %+v", hosts)
			}
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
}

// The knowledge store's writes are single statements or one transaction, and
// its reads surface a failed read.
func TestAudKnowledgeFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	s := NewKnowledge(p)
	item := func(id, path, content string) KnowledgeItem {
		return KnowledgeItem{ID: id, Category: "web", Title: "notes " + id, FilePath: path, Content: content, ContentHash: "h-" + content}
	}
	seed := uuid.NewString()
	if err := s.CreateItem(ctx, item(seed, "web/seed.md", "seed")); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceChunks(ctx, seed, []ChunkInsert{{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "chunk", Embedding: unitVec(0)}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateItem(ctx, item(uuid.NewString(), "web/bare.md", "bare")); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("create and upsert", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(run int) error {
			if err := s.CreateItem(ctx, item(uuid.NewString(), fmt.Sprintf("web/created-%d.md", run), "c")); err != nil {
				return err
			}
			_, _, err := s.UpsertItemByPath(ctx, item(uuid.NewString(), fmt.Sprintf("web/new-%d.md", run), "n"))
			return err
		})
		audExpect(t, got, stmtExec, stmtRow)
	})
	t.Run("upsert of a changed item", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, changed, err := s.UpsertItemByPath(ctx, item(seed, "web/seed.md", fmt.Sprintf("edit-%d", run)))
			if err == nil && !changed {
				return errors.New("not changed")
			}
			return err
		})
		audExpect(t, got, stmtExec, stmtRow)
	})
	t.Run("replace chunks", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return s.ReplaceChunks(ctx, seed, []ChunkInsert{
				{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "one", Embedding: unitVec(0)},
				{ID: uuid.NewString(), ChunkIndex: 1, ChunkText: "two", Embedding: unitVec(1)},
			})
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := s.GetItem(ctx, seed); err != nil {
				return err
			}
			if _, _, err := s.ListItems(ctx, "web", 10, 1, true); err != nil {
				return err
			}
			if _, err := s.GetCategories(ctx); err != nil {
				return err
			}
			if _, err := s.UnindexedItemIDs(ctx); err != nil {
				return err
			}
			if _, err := s.LoadChunksForItem(ctx, seed); err != nil {
				return err
			}
			_, err := s.VectorSearch(ctx, unitVec(0), "web", 3)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("delete", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			return s.DeleteItem(ctx, seed)
		})
		audExpect(t, got, stmtExec)
	})
}

// The smaller stores surface a failure of any statement.
func TestAudSmallStoresFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "small")
	other := audEngagement(t, p, "small-other")
	engs := NewEngagements(p)
	for _, e := range []Engagement{eng, other} {
		if _, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: e.ID, TargetID: e.TargetID, Title: "XSS", Severity: "HIGH", Fingerprint: "fp-shared"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: other.ID, TargetID: other.TargetID, Title: "SQLi", Severity: "LOW", Fingerprint: "fp-other"}); err != nil {
		t.Fatal(err)
	}
	hooks := NewAlertWebhooks(p)
	if _, err := hooks.Create(ctx, uuid.NewString(), AlertWebhookInput{Name: "hook", URL: "https://hooks.example.com/x", Format: "generic", Enabled: true, Secret: "s",
		EventTypes: []string{"finding"}, MinSeverity: "low"}); err != nil {
		t.Fatal(err)
	}
	keys := NewAPIKeys(p)
	if err := keys.Insert(ctx, APIKeyInsert{ID: "k1", Name: "agent", KeyPrefix: "th_k1", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	osint := NewOSINTAssets(p)
	if _, err := osint.Upsert(ctx, eng.ID, "domain", "example.com", "crt"); err != nil {
		t.Fatal(err)
	}
	skills := NewSkillStatsStore(p)
	seen := time.Now()
	if err := skills.SaveSkillStats(ctx, "recon", &SkillStats{TotalCalls: 2, SuccessCalls: 1, FailedCalls: 1, LastCallTime: &seen}); err != nil {
		t.Fatal(err)
	}
	sessions := NewMCPSessions(p)
	if err := sessions.Insert(ctx, MCPSessionInsert{ID: "s1", Transport: "http", ClientName: "agent"}); err != nil {
		t.Fatal(err)
	}
	campaign := NewCampaignTechniques(p)
	if _, err := campaign.Add(ctx, eng.ID, []string{"T1595"}, "scan", "alice"); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("webhooks", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := hooks.List(ctx); err != nil {
				return err
			}
			_, err := hooks.ListEnabled(ctx)
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("api key declaration", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, err := keys.Declare(ctx, "k1", APIKeyDeclaration{AgentModel: fmt.Sprintf("model-%d", run), PromptVersion: "v1",
				Audit: func(r APIKeyRow) []events.ActivityEvent {
					return []events.ActivityEvent{{Type: events.TypeToolCall, Source: events.SourceOperator, Title: r.ID}}
				}})
			return err
		})
		audExpect(t, got, stmtBegin, stmtRow, stmtExec, stmtBatch, stmtCommit)
	})
	t.Run("osint assets", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := osint.CountsByKind(ctx, eng.ID)
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("skill statistics", func(t *testing.T) {
		got := failEachStatementExcept(t, p, f, true, []string{"FROM harness.skill_stats"}, func(int) error {
			_, err := skills.LoadSkillStats(ctx)
			return err
		})
		audExpect(t, got, stmtQuery)
	})
	t.Run("mcp sessions", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := sessions.List(ctx, true, 0, 0)
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("campaign techniques", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(int) error {
			_, err := campaign.Add(ctx, eng.ID, []string{"T1595"}, "again", "alice")
			return err
		})
		audExpect(t, got, stmtExec, stmtQuery, stmtQuery+" read")
	})
	t.Run("finding diff", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			d, err := engs.DiffEngagements(ctx, eng.ID, other.ID)
			if err == nil && len(d.Persisted) == 0 {
				return errors.New("nothing persisted")
			}
			return err
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
}

// Detection results are stored and listed through statements that each
// surface their failure.
func TestAudDetectionResultsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store, pool, eng, att, executedAt := seedDetectionFixture(t)
	in := baseDetection(eng, att, executedAt)
	if _, err := store.Record(ctx, in); err != nil {
		t.Fatal(err)
	}
	f := withFaults(pool)
	got := failEachStatement(t, pool, f, false, func(int) error {
		if _, err := store.Record(ctx, in); err != nil {
			return err
		}
		_, err := store.ListForEngagement(ctx, eng.ID, 10)
		return err
	})
	audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
}

// A checkpoint whose stored options are not a list is an error, not a
// checkpoint with none.
func TestAudCheckpointWithCorruptOptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	eng := audEngagement(t, p, "corrupt")
	s := NewCheckpoints(p)
	c, err := s.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, Title: "t", Question: "q"})
	if err != nil {
		t.Fatal(err)
	}
	audExec(t, p, `UPDATE harness.operator_checkpoints SET options = '{}' WHERE id = $1`, c.ID)
	if _, err := s.Get(ctx, c.ID); err == nil || !strings.Contains(err.Error(), "options") {
		t.Errorf("Get = %v, want an options error", err)
	}
}
