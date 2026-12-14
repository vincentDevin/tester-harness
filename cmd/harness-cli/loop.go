package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// cmdLoop drives the research loop from a terminal: the lessons the loop
// proposes, the benchmark cards that gate them, and the signed adoption. It is
// the CLI half of #180's parity rule — anything a human must gate in the loop
// is operable here as well as in the console.
func (a *app) cmdLoop(rest []string) int {
	if len(rest) == 0 || rest[0] == "status" {
		ctx, cancel := a.timeout()
		defer cancel()
		return a.loopStatus(ctx)
	}
	sub, args := rest[0], rest[1:]
	ctx, cancel := a.timeout()
	defer cancel()
	switch sub {
	case "lessons", "list":
		fs := a.flags("loop lessons")
		status := fs.String("status", "", "candidate, proposed, adopted, rejected or rolled_back")
		surface := fs.String("surface", "", "a methodology surface")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		q := "?limit=100"
		if *status != "" {
			q += "&status=" + *status
		}
		if *surface != "" {
			q += "&surface=" + *surface
		}
		var out struct {
			Lessons []lessonRow `json:"lessons"`
		}
		if err := a.getJSON(ctx, "/api/lessons"+q, &out); err != nil {
			return a.fail("%v", err)
		}
		if len(out.Lessons) == 0 {
			a.ui.note("no lesson candidates; run `harness-cli loop derive` after closed engagements")
			return 0
		}
		rows := make([][]string, 0, len(out.Lessons))
		for _, l := range out.Lessons {
			rows = append(rows, []string{fmt.Sprint(l.ID), l.Surface, l.Status, l.Cue, l.Explanation})
		}
		a.ui.table([]string{"id", "surface", "status", "cue", "evidence"}, rows)
		return 0
	case "derive":
		var out struct {
			Count int `json:"count"`
		}
		if err := a.postJSON(ctx, "/api/lessons/derive", map[string]any{"by": a.operator}, &out); err != nil {
			return a.fail("%v", err)
		}
		a.ui.ok("derived %d candidate(s)", out.Count)
		return 0
	case "show", "lesson":
		if len(args) == 0 {
			a.ui.fail("usage: loop show <lesson id>")
			return 2
		}
		return a.loopShow(ctx, args[0])
	case "reject":
		if len(args) == 0 {
			a.ui.fail("usage: loop reject <lesson id> --why <reason>")
			return 2
		}
		fs := a.flags("loop reject")
		why := fs.String("why", "", "why the candidate is rejected (recorded)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*why) == "" {
			a.ui.fail("a rejection needs --why: the rationale is recorded")
			return 2
		}
		var l lessonRow
		if err := a.postJSON(ctx, "/api/lessons/"+args[0]+"/reject", map[string]any{"by": a.operator, "rationale": *why}, &l); err != nil {
			return a.fail("%v", err)
		}
		a.ui.ok("lesson #%s rejected", args[0])
		return 0
	case "rollback":
		if len(args) == 0 {
			a.ui.fail("usage: loop rollback <lesson id>")
			return 2
		}
		var l lessonRow
		if err := a.postJSON(ctx, "/api/lessons/"+args[0]+"/rollback", map[string]any{"by": a.operator}, &l); err != nil {
			return a.fail("%v", err)
		}
		a.ui.ok("lesson #%s rolled back to its baseline version", args[0])
		return 0
	case "adopt-prepare":
		return a.loopAdoptPrepare(ctx, args)
	case "adopt":
		return a.loopAdopt(ctx, args)
	case "targets":
		var out struct {
			Targets []targetRow `json:"targets"`
		}
		if err := a.getJSON(ctx, "/api/benchmarks/targets", &out); err != nil {
			return a.fail("%v", err)
		}
		rows := make([][]string, 0, len(out.Targets))
		for _, t := range out.Targets {
			rows = append(rows, []string{t.Name, t.Service, t.Partition, t.Tier, strings.Join(t.Techniques, ",")})
		}
		a.ui.table([]string{"target", "service", "partition", "tier", "att&ck"}, rows)
		return 0
	case "cards", "benchmarks":
		fs := a.flags("loop cards")
		target := fs.String("target", "", "only this target")
		partition := fs.String("partition", "", "dev or held_out")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		q := "?limit=50"
		if *target != "" {
			q += "&target=" + *target
		}
		if *partition != "" {
			q += "&partition=" + *partition
		}
		var out struct {
			Runs []runRow `json:"runs"`
		}
		if err := a.getJSON(ctx, "/api/benchmarks/runs"+q, &out); err != nil {
			return a.fail("%v", err)
		}
		rows := make([][]string, 0, len(out.Runs))
		for _, r := range out.Runs {
			rows = append(rows, []string{fmt.Sprint(r.ID), r.Card.Target, r.Card.Partition, r.Card.Archetype, fmt.Sprint(r.Card.MethodologyVersion), r.Card.Recall()})
		}
		a.ui.table([]string{"run", "target", "partition", "archetype", "methodology", "recall"}, rows)
		return 0
	case "card":
		if len(args) == 0 {
			a.ui.fail("usage: loop card <run id>")
			return 2
		}
		var run runRow
		if err := a.getJSON(ctx, "/api/benchmarks/runs/"+args[0], &run); err != nil {
			return a.fail("%v", err)
		}
		return a.printJSON(run)
	case "compare":
		if len(args) < 2 {
			a.ui.fail("usage: loop compare <baseline run id> <candidate run id>")
			return 2
		}
		var cmp struct {
			NonInferior bool       `json:"non_inferior"`
			Deltas      []deltaRow `json:"deltas"`
		}
		if err := a.postJSON(ctx, "/api/benchmarks/compare", map[string]any{
			"baseline_id": args[0], "candidate_id": args[1],
		}, &cmp); err != nil {
			return a.fail("%v", err)
		}
		rows := make([][]string, 0, len(cmp.Deltas))
		for _, d := range cmp.Deltas {
			verdict := "equal"
			if d.Worse {
				verdict = "worse"
			} else if d.Improved {
				verdict = "improved"
			}
			rows = append(rows, []string{d.Key, d.Baseline.Render(), d.Candidate.Render(), verdict})
		}
		a.ui.table([]string{"metric", "baseline", "candidate", "verdict"}, rows)
		if cmp.NonInferior {
			a.ui.ok("the candidate is non-inferior to the baseline")
		} else {
			a.ui.fail("the candidate is worse than the baseline")
		}
		return 0
	default:
		a.ui.fail("unknown loop subcommand %q (status|lessons|derive|show|reject|rollback|adopt-prepare|adopt|targets|cards|card|compare)", sub)
		return 2
	}
}

func (a *app) loopStatus(ctx context.Context) int {
	var m struct {
		Surfaces        map[string]methodologyRow `json:"surfaces"`
		Tunable         []string                  `json:"tunable"`
		Immutable       []string                  `json:"immutable"`
		LearningEnabled bool                      `json:"learning_enabled"`
	}
	if err := a.getJSON(ctx, "/api/methodology", &m); err != nil {
		return a.fail("%v", err)
	}
	state := "off"
	if m.LearningEnabled {
		state = "on"
	}
	a.ui.note("learning is %s; %d tunable surfaces; never in the search space: %s",
		state, len(m.Tunable), strings.Join(m.Immutable, ", "))
	rows := make([][]string, 0, len(m.Surfaces))
	for _, s := range m.Surfaces {
		rows = append(rows, []string{s.Surface, fmt.Sprint(s.Version), s.CreatedBy})
	}
	a.ui.table([]string{"surface", "active version", "adopted by"}, rows)
	return 0
}

func (a *app) loopShow(ctx context.Context, id string) int {
	var l lessonRow
	if err := a.getJSON(ctx, "/api/lessons/"+id, &l); err != nil {
		return a.fail("%v", err)
	}
	return a.printJSON(l)
}

// loopAdoptPrepare asks the server to build the statement an operator signs.
func (a *app) loopAdoptPrepare(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.ui.fail("usage: loop adopt-prepare <lesson id> --candidate <run> --baseline <run> --key <key id> [--attestation text]")
		return 2
	}
	lessonID, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || lessonID <= 0 {
		return a.fail("%q is not a lesson id", args[0])
	}
	fs := a.flags("loop adopt-prepare")
	candidate := fs.String("candidate", "", "held-out candidate benchmark run id")
	baseline := fs.String("baseline", "", "baseline benchmark run id")
	key := fs.String("key", "", "the operator key id that will sign")
	attestation := fs.String("attestation", "reviewed the held-out score card and adopt the change", "what was checked")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cand, err := strconv.ParseInt(*candidate, 10, 64)
	if err != nil || cand <= 0 {
		return a.fail("-candidate must be a benchmark run id")
	}
	base, err := strconv.ParseInt(*baseline, 10, 64)
	if err != nil || base <= 0 {
		return a.fail("-baseline must be a benchmark run id")
	}
	var prep json.RawMessage
	if err := a.postJSON(ctx, "/api/lessons/"+strconv.FormatInt(lessonID, 10)+"/adopt/prepare", map[string]any{
		"benchmark_run_id": cand, "baseline_run_id": base,
		"operator": a.operator, "key_id": *key, "attestation": *attestation,
	}, &prep); err != nil {
		return a.fail("%v", err)
	}
	// The prepared statement is exactly what harness-signoff signs. The file
	// name comes from the validated numeric id, never from the raw argument.
	path := fmt.Sprintf("lesson-%d-adoption-prep.json", lessonID)
	if err := os.WriteFile(path, prep, 0o600); err != nil {
		return a.fail("write %s: %v", path, err)
	}
	a.ui.note("saved %s; sign it with `harness-signoff sign -key <your key> -in %s`", path, path)
	return a.printJSON(prep)
}

// loopAdopt submits a signed envelope for a lesson adoption.
func (a *app) loopAdopt(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.ui.fail("usage: loop adopt <lesson id> --candidate <run> --baseline <run> --envelope <file>")
		return 2
	}
	fs := a.flags("loop adopt")
	candidate := fs.String("candidate", "", "held-out candidate benchmark run id")
	baseline := fs.String("baseline", "", "baseline benchmark run id")
	envelopePath := fs.String("envelope", "", "the DSSE envelope harness-signoff printed")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*envelopePath) == "" {
		return a.fail("-envelope is required: the signed envelope harness-signoff printed")
	}
	raw, err := os.ReadFile(*envelopePath)
	if err != nil {
		return a.fail("read envelope: %v", err)
	}
	var env json.RawMessage
	if err := json.Unmarshal(raw, &env); err != nil {
		return a.fail("envelope is not JSON: %v", err)
	}
	cand, err := strconv.ParseInt(*candidate, 10, 64)
	if err != nil || cand <= 0 {
		return a.fail("-candidate must be a benchmark run id")
	}
	base, err := strconv.ParseInt(*baseline, 10, 64)
	if err != nil || base <= 0 {
		return a.fail("-baseline must be a benchmark run id")
	}
	var l lessonRow
	if err := a.postJSON(ctx, "/api/lessons/"+args[0]+"/adopt", map[string]any{
		"benchmark_run_id": cand, "baseline_run_id": base, "envelope": env,
	}, &l); err != nil {
		return a.fail("%v", err)
	}
	a.ui.ok("lesson #%s adopted; %s is now at its next version", args[0], l.Surface)
	return 0
}

func (a *app) printJSON(v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return a.fail("%v", err)
	}
	fmt.Fprintln(a.ui.out, string(raw))
	return 0
}

func (a *app) fail(format string, args ...any) int {
	a.ui.fail(format, args...)
	return 1
}

type lessonRow struct {
	ID          int64           `json:"id"`
	Surface     string          `json:"surface"`
	Cue         string          `json:"cue"`
	Status      string          `json:"status"`
	ProposedBy  string          `json:"proposed_by"`
	Evidence    json.RawMessage `json:"evidence"`
	Explanation string          `json:"-"`
}

func (l *lessonRow) UnmarshalJSON(raw []byte) error {
	type alias lessonRow
	var tmp struct {
		alias
		Evidence struct {
			Explanation string `json:"explanation"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &tmp); err != nil {
		return err
	}
	*l = lessonRow(tmp.alias)
	l.Explanation = tmp.Evidence.Explanation
	return nil
}

type targetRow struct {
	Name       string   `json:"name"`
	Service    string   `json:"service"`
	Partition  string   `json:"partition"`
	Tier       string   `json:"tier"`
	Techniques []string `json:"techniques"`
}

type methodologyRow struct {
	Surface   string `json:"surface"`
	Version   int    `json:"version"`
	CreatedBy string `json:"created_by"`
}

type metricRow struct {
	Key         string  `json:"key"`
	Numerator   int     `json:"numerator"`
	Denominator int     `json:"denominator"`
	Value       float64 `json:"value"`
	Applicable  bool    `json:"applicable"`
}

func (m metricRow) Render() string {
	if !m.Applicable {
		return "n/a"
	}
	return fmt.Sprintf("%d/%d", m.Numerator, m.Denominator)
}

type cardRow struct {
	Target             string      `json:"target"`
	Partition          string      `json:"partition"`
	Archetype          string      `json:"archetype"`
	MethodologyVersion int         `json:"methodology_version"`
	Metrics            []metricRow `json:"metrics"`
}

func (c cardRow) Recall() string {
	for _, m := range c.Metrics {
		if m.Key == "recall" {
			return m.Render()
		}
	}
	return "—"
}

type runRow struct {
	ID   int64   `json:"id"`
	Card cardRow `json:"card"`
}

type deltaRow struct {
	Key       string    `json:"key"`
	Baseline  metricRow `json:"baseline"`
	Candidate metricRow `json:"candidate"`
	Worse     bool      `json:"worse"`
	Improved  bool      `json:"improved"`
}
