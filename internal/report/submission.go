package report

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
)

// ErrProgramSeverity is a program_severity the submission cannot use.
var ErrProgramSeverity = errors.New("report: program_severity")

// buildSubmission is what submitting one of the report's findings to the
// program takes: the asset as the program names it, the rating, the steps
// that reproduce it, and whether it was recorded before.
func (b *Builder) buildSubmission(ctx context.Context, eng pgdb.Engagement, program *bounty.Imported, rep Report,
	opts BuildOptions) (*Submission, error) {
	if opts.FindingID == 0 {
		return nil, fmt.Errorf("%w rates one finding: name it with finding_id", ErrProgramSeverity)
	}
	i := slices.IndexFunc(rep.Findings, func(f Finding) bool { return f.ID == opts.FindingID })
	if i < 0 {
		return nil, fmt.Errorf("report: finding %d is not in engagement %d: %w", opts.FindingID, eng.ID, pgdb.ErrNotFound)
	}
	f := rep.Findings[i]
	s := &Submission{FindingID: f.ID}
	var err error
	if s.Severity, s.SeverityBasis, err = rating(f, program, opts.ProgramSeverity); err != nil {
		return nil, err
	}
	if program != nil {
		s.Program, s.Platform = programOf(program, rep.Authorization)
		s.Asset, s.OutOfScope = program.Covering(f.Asset)
	}

	var runs []pgdb.ToolRun
	if b.toolRuns != nil {
		if runs, err = b.toolRuns.ListForFinding(ctx, f.ID); err != nil {
			return nil, fmt.Errorf("report: load tool runs for finding %d: %w", f.ID, err)
		}
	}
	s.Steps = steps(runs, f.Exchanges)

	if f.fingerprint != "" && eng.TargetID.Valid {
		same, _, err := b.engagements.SearchFindings(ctx, pgdb.FindingFilter{TargetID: &eng.TargetID.UUID, Fingerprint: f.fingerprint})
		if err != nil {
			return nil, fmt.Errorf("report: look up earlier findings: %w", err)
		}
		for _, e := range same {
			if e.ID != f.ID {
				s.Earlier = append(s.Earlier, EarlierFinding{ID: e.ID, EngagementID: e.EngagementID, Status: e.Status})
			}
		}
		slices.SortFunc(s.Earlier, func(a, b EarlierFinding) int { return cmp.Compare(a.ID, b.ID) })
	}
	return s, nil
}

// rating is the severity to submit: a rating from the program's rubric when
// the operator chose one, else the finding's own severity, labelled as such.
func rating(f Finding, program *bounty.Imported, chosen string) (string, string, error) {
	if chosen == "" {
		return nonEmpty(f.Severity, "unrated"), unrated, nil
	}
	if program == nil {
		return "", "", fmt.Errorf("%w: the engagement's authorization is not a bounty program", ErrProgramSeverity)
	}
	keys := slices.Sorted(maps.Keys(program.Rubric))
	for _, k := range keys {
		if strings.EqualFold(k, strings.TrimSpace(chosen)) {
			return k, "the program's rubric, as the operator rated it: " + program.Rubric[k], nil
		}
	}
	if len(keys) == 0 {
		return "", "", fmt.Errorf("%w: the program records no rubric to rate it in", ErrProgramSeverity)
	}
	return "", "", fmt.Errorf("%w %q is not one of the program's ratings (%s)", ErrProgramSeverity, chosen, strings.Join(keys, ", "))
}

// programOf names a program and its platform; an export that names no
// program is named by the authorization's client.
func programOf(p *bounty.Imported, a *AuthorizationSummary) (name, platform string) {
	name = p.Name
	if name == "" && a != nil {
		name = a.ClientName
	}
	return name, p.Platform
}

// steps reproduce a finding: each linked tool run, oldest first, with its
// masked arguments, then each HTTP exchange it cites.
func steps(runs []pgdb.ToolRun, exchanges []ExchangeRef) []string {
	out := []string{}
	slices.SortFunc(runs, func(a, b pgdb.ToolRun) int { return cmp.Compare(a.ID, b.ID) })
	for _, r := range runs {
		step := fmt.Sprintf("Run `%s`", r.ToolName)
		if args, err := json.Marshal(r.Args); len(r.Args) > 0 && err == nil {
			step += fmt.Sprintf(" with `%s`", args)
		}
		out = append(out, step+fmt.Sprintf(" (tool run #%d).", r.ID))
	}
	for _, x := range exchanges {
		out = append(out, fmt.Sprintf("Send %s (captured exchange #%d).", exchangeSummary(x), x.ID))
	}
	return out
}
