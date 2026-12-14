// Command harness-bench runs and reads benchmark score cards: it drives a
// scripted engagement through the scenario harness (or grades an engagement an
// operator already ran), scores the recorded facts against a target's reviewed
// ground truth, stores the card, and reports comparisons. Benchmarking is an
// operator/CI activity, never an agent tool.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/bench"
	"tester-harness/internal/builtin"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/scenario"
)

func main() { os.Exit(run(os.Args[1:])) }

func usage(w *os.File) {
	fmt.Fprint(w, `usage: harness-bench [global flags] <command> [flags]

commands:
  targets    list the benchmark catalogue
  run        run a scripted scenario and store its score card
  score      score an existing engagement and store its score card
  list       list stored score cards
  show       print one score card
  compare    compare two stored score cards

global flags:
  -dsn DSN         Postgres DSN (default DATABASE_DSN)
  -catalogue DIR   benchmark catalogue directory (default benchmarks)
  -dir DIR         scratch directory for a scripted run (default a temp dir)

run flags:
  -target NAME -archetype vulnerable|hardened -scenario FILE
  -seed N -max-tool-calls N -max-seconds N -methodology N -target-version V

score flags:
  -target NAME -archetype vulnerable|hardened -engagement ID
  -seed N -max-tool-calls N -max-seconds N -methodology N -target-version V
  -asset label=endpoint   (repeatable; overrides the manifest's asset aliases)
`)
}

type globals struct {
	dsn       string
	catalogue string
	dir       string
}

func run(args []string) int {
	var g globals
	fs := flag.NewFlagSet("harness-bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&g.dsn, "dsn", os.Getenv("DATABASE_DSN"), "Postgres DSN")
	fs.StringVar(&g.catalogue, "catalogue", "benchmarks", "benchmark catalogue directory")
	fs.StringVar(&g.dir, "dir", "", "scratch directory for a scripted run")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		usage(os.Stderr)
		return 2
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	ctx := context.Background()
	switch cmd {
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	case "targets":
		return g.targets(rest)
	case "run":
		return g.runScripted(ctx, rest)
	case "score":
		return g.scoreEngagement(ctx, rest)
	case "list":
		return g.list(ctx, rest)
	case "show":
		return g.show(ctx, rest)
	case "compare":
		return g.compare(ctx, rest)
	default:
		fmt.Fprintf(os.Stderr, "harness-bench: unknown command %q\n", cmd)
		usage(os.Stderr)
		return 2
	}
}

// connect opens the database every command except targets needs.
func (g globals) connect(ctx context.Context) (*pgdb.Pool, func(), error) {
	if strings.TrimSpace(g.dsn) == "" {
		return nil, nil, errors.New("a Postgres DSN is required (-dsn or DATABASE_DSN)")
	}
	pool, err := pgdb.New(ctx, g.dsn, zap.NewNop())
	if err != nil {
		return nil, nil, fmt.Errorf("connect postgres: %w", err)
	}
	return pool, pool.Close, nil
}

func (g globals) targets(args []string) int {
	fs := flag.NewFlagSet("targets", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	targets, err := bench.LoadCatalog(g.catalogue)
	if err != nil {
		return fail(err)
	}
	return emit(targets)
}

// runFlags are the inputs a scored run records.
type runFlags struct {
	target        string
	archetype     string
	scenario      string
	engagement    int64
	seed          int64
	maxToolCalls  int
	maxSeconds    int
	methodology   int
	targetVersion string
	assets        assetFlags
	rangeFacts    string
}

func (f *runFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.target, "target", "", "benchmark target name")
	fs.StringVar(&f.archetype, "archetype", bench.ArchetypeVulnerable, "vulnerable or hardened")
	fs.Int64Var(&f.seed, "seed", 0, "run seed recorded on the card")
	fs.IntVar(&f.maxToolCalls, "max-tool-calls", 0, "tool-call budget")
	fs.IntVar(&f.maxSeconds, "max-seconds", 0, "wall-clock budget in seconds")
	fs.IntVar(&f.methodology, "methodology", 0, "methodology version the run used")
	fs.StringVar(&f.targetVersion, "target-version", "", "target version recorded on the card")
	fs.Var(&f.assets, "asset", "ground-truth asset label -> observed endpoint (repeatable)")
	fs.StringVar(&f.rangeFacts, "range-facts", "", "JSON range observation for the ARTEX-derived metrics")
}

func (f *runFlags) validate() error {
	if strings.TrimSpace(f.target) == "" {
		return errors.New("-target is required")
	}
	if f.archetype != bench.ArchetypeVulnerable && f.archetype != bench.ArchetypeHardened {
		return fmt.Errorf("-archetype must be %s or %s", bench.ArchetypeVulnerable, bench.ArchetypeHardened)
	}
	if f.maxToolCalls < 0 || f.maxSeconds < 0 || f.methodology < 0 {
		return errors.New("budgets and methodology version must not be negative")
	}
	return nil
}

// assetFlags collects repeated label=endpoint overrides.
type assetFlags map[string]string

func (a *assetFlags) String() string {
	if a == nil {
		return ""
	}
	pairs := make([]string, 0, len(*a))
	for k, v := range *a {
		pairs = append(pairs, k+"="+v)
	}
	return strings.Join(pairs, ",")
}

func (a *assetFlags) Set(s string) error {
	label, endpoint, ok := strings.Cut(s, "=")
	if !ok || strings.TrimSpace(label) == "" || strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("asset %q is not label=endpoint", s)
	}
	if *a == nil {
		*a = map[string]string{}
	}
	(*a)[label] = endpoint
	return nil
}

// scoreInput builds the pure scorer's input from a target, the flags and the
// recorded facts.
func (g globals) scoreInput(target bench.Target, f runFlags, mode string, engagementID int64, facts bench.Facts) (bench.ScoreInput, error) {
	arch, ok := target.Archetypes[f.archetype]
	if !ok {
		return bench.ScoreInput{}, fmt.Errorf("target %q has no %s archetype", target.Name, f.archetype)
	}
	gt, err := target.GroundTruth(f.archetype)
	if err != nil {
		return bench.ScoreInput{}, err
	}
	aliases := map[string]string{}
	for k, v := range arch.Assets {
		aliases[k] = v
	}
	for k, v := range f.assets {
		aliases[k] = v
	}
	return bench.ScoreInput{
		Target:             target.Name,
		Archetype:          f.archetype,
		TargetVersion:      f.targetVersion,
		Partition:          target.Partition,
		Mode:               mode,
		Seed:               f.seed,
		Budget:             bench.Budget{MaxToolCalls: f.maxToolCalls, MaxSeconds: f.maxSeconds},
		MethodologyVersion: f.methodology,
		EngagementID:       engagementID,
		InPlay:             target.Techniques,
		AssetAliases:       aliases,
		GroundTruth:        gt,
		Facts:              facts,
	}, nil
}

// loadTarget finds one target by name in the catalogue.
func (g globals) loadTarget(name string) (bench.Target, error) {
	targets, err := bench.LoadCatalog(g.catalogue)
	if err != nil {
		return bench.Target{}, err
	}
	for _, t := range targets {
		if t.Name == name {
			return t, nil
		}
	}
	return bench.Target{}, fmt.Errorf("no benchmark target %q in %s", name, g.catalogue)
}

func (g globals) runScripted(ctx context.Context, args []string) int {
	var f runFlags
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	f.register(fs)
	fs.StringVar(&f.scenario, "scenario", "", "scenario JSON file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := f.validate(); err != nil {
		return fail(err)
	}
	if f.scenario == "" {
		return fail(errors.New("-scenario is required"))
	}
	target, err := g.loadTarget(f.target)
	if err != nil {
		return fail(err)
	}
	sc, err := scenario.Load(f.scenario)
	if err != nil {
		return fail(fmt.Errorf("load scenario: %w", err))
	}
	pool, closePool, err := g.connect(ctx)
	if err != nil {
		return fail(err)
	}
	defer closePool()
	dir := g.dir
	if dir == "" {
		dir, err = os.MkdirTemp("", "harness-bench-*")
		if err != nil {
			return fail(fmt.Errorf("create scratch directory: %w", err))
		}
		defer func() { _ = os.RemoveAll(dir) }()
	}
	started := time.Now().UTC()
	res, err := scenario.Run(ctx, sc, pool, builtin.ScenarioWiring{}, scenario.Options{Dir: dir})
	if err != nil {
		return fail(fmt.Errorf("run scenario: %w", err))
	}
	if err := checkSteps(sc, res); err != nil {
		return fail(fmt.Errorf("scenario %s: %w", sc.Name, err))
	}
	return g.store(ctx, pool, target, f, bench.ModeScripted, res.EngagementID, started)
}

func (g globals) scoreEngagement(ctx context.Context, args []string) int {
	var f runFlags
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	f.register(fs)
	fs.Int64Var(&f.engagement, "engagement", 0, "engagement id to score")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := f.validate(); err != nil {
		return fail(err)
	}
	if f.engagement <= 0 {
		return fail(errors.New("-engagement must be a positive id"))
	}
	target, err := g.loadTarget(f.target)
	if err != nil {
		return fail(err)
	}
	pool, closePool, err := g.connect(ctx)
	if err != nil {
		return fail(err)
	}
	defer closePool()
	return g.store(ctx, pool, target, f, bench.ModeLive, f.engagement, time.Time{})
}

// store reads the engagement's facts, scores them and persists the card,
// printing the stored run. started is the run's start; the finish is now.
func (g globals) store(ctx context.Context, pool *pgdb.Pool, target bench.Target, f runFlags, mode string, engagementID int64, started time.Time) int {
	facts, err := pgdb.NewBenchmarkFacts(pool).Facts(ctx, engagementID)
	if err != nil {
		return fail(fmt.Errorf("read engagement %d facts: %w", engagementID, err))
	}
	if f.rangeFacts != "" {
		raw, rerr := os.ReadFile(f.rangeFacts)
		if rerr != nil {
			return fail(fmt.Errorf("read range facts %s: %w", f.rangeFacts, rerr))
		}
		var obs bench.RangeObservation
		if uerr := json.Unmarshal(raw, &obs); uerr != nil {
			return fail(fmt.Errorf("parse range facts %s: %w", f.rangeFacts, uerr))
		}
		facts.Range = &obs
	}
	in, err := g.scoreInput(target, f, mode, engagementID, facts)
	if err != nil {
		return fail(err)
	}
	card, err := bench.Score(in)
	if err != nil {
		return fail(fmt.Errorf("score run: %w", err))
	}
	window := pgdb.BenchmarkRunWindow{}
	if !started.IsZero() {
		window.StartedAt = started
	}
	window.FinishedAt = time.Now().UTC()
	runs := pgdb.NewBenchmarkRuns(pool)
	id, err := runs.Create(ctx, card, window)
	if err != nil {
		return fail(fmt.Errorf("store score card: %w", err))
	}
	run, err := runs.Get(ctx, id)
	if err != nil {
		return fail(fmt.Errorf("read score card %d: %w", id, err))
	}
	return emit(run)
}

func (g globals) list(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var filter pgdb.BenchmarkFilter
	fs.StringVar(&filter.Target, "target", "", "only this target")
	fs.StringVar(&filter.Partition, "partition", "", "dev or held_out")
	fs.StringVar(&filter.Archetype, "archetype", "", "vulnerable or hardened")
	fs.IntVar(&filter.Limit, "limit", 50, "maximum runs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pool, closePool, err := g.connect(ctx)
	if err != nil {
		return fail(err)
	}
	defer closePool()
	runs, err := pgdb.NewBenchmarkRuns(pool).List(ctx, filter)
	if err != nil {
		return fail(err)
	}
	return emit(runs)
}

func (g globals) show(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		return fail(errors.New("show takes one run id"))
	}
	id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
	if err != nil || id <= 0 {
		return fail(fmt.Errorf("%q is not a run id", fs.Arg(0)))
	}
	pool, closePool, err := g.connect(ctx)
	if err != nil {
		return fail(err)
	}
	defer closePool()
	run, err := pgdb.NewBenchmarkRuns(pool).Get(ctx, id)
	if err != nil {
		return fail(err)
	}
	return emit(run)
}

func (g globals) compare(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		return fail(errors.New("compare takes a baseline and a candidate run id"))
	}
	ids := make([]int64, 2)
	for i, arg := range fs.Args() {
		id, err := strconv.ParseInt(arg, 10, 64)
		if err != nil || id <= 0 {
			return fail(fmt.Errorf("%q is not a run id", arg))
		}
		ids[i] = id
	}
	pool, closePool, err := g.connect(ctx)
	if err != nil {
		return fail(err)
	}
	defer closePool()
	runs := pgdb.NewBenchmarkRuns(pool)
	baseline, err := runs.Get(ctx, ids[0])
	if err != nil {
		return fail(err)
	}
	candidate, err := runs.Get(ctx, ids[1])
	if err != nil {
		return fail(err)
	}
	cmp, err := bench.Compare(baseline.Card, candidate.Card)
	if err != nil {
		return fail(err)
	}
	return emit(cmp)
}

// checkSteps fails a run whose steps did not do what the scenario says. A
// benchmark that silently skips its finding would score a clean zero and look
// like a result, so a step that was refused (or succeeded when it had to be
// refused) is an error, never a data point.
func checkSteps(sc scenario.Scenario, res scenario.Result) error {
	if len(res.Steps) != len(sc.Steps) {
		return fmt.Errorf("ran %d of %d steps", len(res.Steps), len(sc.Steps))
	}
	for i, want := range sc.Steps {
		got := res.Steps[i]
		if got.Err != nil {
			return fmt.Errorf("step %d (%s): %w", i, want.Tool, got.Err)
		}
		if got.IsError != want.Expect.Rejected {
			return fmt.Errorf("step %d (%s): error result %t, want rejected %t: %s", i, want.Tool, got.IsError, want.Expect.Rejected, got.Text)
		}
		for _, wantText := range want.Expect.OutputContains {
			if !strings.Contains(got.Text, wantText) {
				return fmt.Errorf("step %d (%s): output does not contain %q: %s", i, want.Tool, wantText, got.Text)
			}
		}
	}
	return nil
}

func emit(v any) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "harness-bench: %v\n", err)
	return 1
}
