package report

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"tester-harness/internal/attck/grid"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/valdrift"
)

// ProfileDetection is the defensive view of an engagement: what exercised
// which ATT&CK technique, what the defender saw, how fast, the gaps, and how
// continuous validation moved since its previous run.
const ProfileDetection = "detection"

// DetectionSources are the records a report's detection section reads.
type DetectionSources struct {
	Grid        grid.Stores
	Validations *pgdb.ValidationRuns
	Jobs        *pgdb.ScheduledJobs
}

// DetectionSummary is the engagement's detection coverage.
type DetectionSummary struct {
	Grid grid.Grid `json:"grid"`
	// Verdicts counts every recorded verdict by outcome.
	Verdicts map[string]int `json:"verdicts"`
	// MedianLatencyMS is the median time from activity to alert over the
	// detected verdicts that carry one.
	MedianLatencyMS *int64 `json:"median_latency_ms,omitempty"`
	// Gaps are the techniques that were missed, and the planned ones nothing
	// exercised.
	Gaps []DetectionGap `json:"gaps"`
	// Validation is each validation job's latest run and its drift.
	Validation []scheduler.ValidationHistory `json:"validation,omitempty"`
}

// DetectionGap is one technique the defence did not cover.
type DetectionGap struct {
	Technique string         `json:"attck_technique_id"`
	Name      string         `json:"technique_name"`
	Tactic    string         `json:"tactics"`
	State     grid.CellState `json:"state"`
}

// SetDetection makes reports carry the engagement's detection coverage.
func (b *Builder) SetDetection(src DetectionSources) { b.detection = &src }

func (b *Builder) buildDetection(ctx context.Context, engagementID int64) (*DetectionSummary, error) {
	if b.detection == nil {
		return nil, nil
	}
	src := b.detection
	out := &DetectionSummary{Grid: grid.ForEngagement(ctx, src.Grid, engagementID), Verdicts: map[string]int{}, Gaps: []DetectionGap{}}
	if src.Grid.Detections != nil {
		results, err := src.Grid.Detections.ListForEngagement(ctx, engagementID, 5000)
		if err != nil {
			return nil, fmt.Errorf("report: load detection verdicts: %w", err)
		}
		var latencies []int64
		for _, r := range results {
			out.Verdicts[r.Verdict]++
			if r.Detected() && r.DetectionLatencyMS != nil {
				latencies = append(latencies, *r.DetectionLatencyMS)
			}
		}
		if len(latencies) > 0 {
			slices.Sort(latencies)
			m := latencies[len(latencies)/2]
			out.MedianLatencyMS = &m
		}
	}
	for _, r := range techniqueRows(out.Grid) {
		if r.State == grid.StateMissed || (r.State == grid.StateNotAttempted && r.Planned) {
			out.Gaps = append(out.Gaps, DetectionGap{Technique: r.ATTCKTechniqueID, Name: r.TechniqueName, Tactic: r.Tactic, State: r.State})
		}
	}
	if src.Validations == nil || src.Jobs == nil {
		return out, nil
	}
	jobs, err := src.Jobs.List(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("report: load validation jobs: %w", err)
	}
	for _, j := range jobs {
		if j.Kind != pgdb.JobKindValidation || j.EngagementID == nil || *j.EngagementID != engagementID {
			continue
		}
		h, err := scheduler.LoadValidationHistory(ctx, src.Validations, j.ID, 1)
		if err != nil {
			return nil, fmt.Errorf("report: load validation history: %w", err)
		}
		out.Validation = append(out.Validation, h)
	}
	return out, nil
}

// techniqueRows folds the grid's per-tactic cells into one row per technique,
// in first-seen order, its tactics joined. A technique's state is the same in
// every tactic it appears under.
func techniqueRows(g grid.Grid) []grid.Cell {
	var out []grid.Cell
	at := map[string]int{}
	for _, c := range g.Cells {
		if i, ok := at[c.ATTCKTechniqueID]; ok {
			out[i].Tactic += ", " + c.Tactic
			continue
		}
		at[c.ATTCKTechniqueID] = len(out)
		out = append(out, c)
	}
	return out
}

// detectionView keeps what the detection profile shows: who authorized the
// work and the detection coverage, no findings or evidence.
func detectionView(rep Report) Report {
	return Report{Engagement: rep.Engagement, Narrative: rep.Narrative, GeneratedAt: rep.GeneratedAt,
		Authorization: rep.Authorization, Detection: rep.Detection, Findings: []Finding{}}
}

const noDetection = "No detection data is recorded for this engagement.\n\n"

func writeDetectionSummary(b *strings.Builder, rep Report) {
	b.WriteString("## Detection summary\n\n")
	d := rep.Detection
	if d == nil {
		b.WriteString(noDetection)
		return
	}
	s := d.Grid.Summary
	fmt.Fprintf(b, "%d technique(s) in the campaign: %d detected, %d partial, %d missed, %d unknown, %d not attempted.\n\n",
		s.CampaignSize, s.Detected, s.Partial, s.Missed, s.Unknown, s.NotAttempted)
	b.WriteString("| Verdict | Count |\n|---|---|\n")
	for _, v := range slices.Sorted(maps.Keys(d.Verdicts)) {
		fmt.Fprintf(b, "| %s | %d |\n", cell(v), d.Verdicts[v])
	}
	b.WriteString("\n")
	if d.MedianLatencyMS != nil {
		fmt.Fprintf(b, "Median time to detect: **%.1f s**.\n\n", float64(*d.MedianLatencyMS)/1000)
	}
	b.WriteString("An unknown verdict means the detection source could not answer; it is never counted as a miss.\n\n")
}

func writeCoverage(b *strings.Builder, rep Report) {
	b.WriteString("## ATT&CK coverage\n\n")
	if rep.Detection == nil || len(rep.Detection.Grid.Cells) == 0 {
		b.WriteString(noDetection)
		return
	}
	b.WriteString("| Technique | Name | Tactics | State | Exercised by |\n|---|---|---|---|---|\n")
	for _, c := range techniqueRows(rep.Detection.Grid) {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", cell(c.ATTCKTechniqueID), cell(c.TechniqueName), cell(c.Tactic),
			cell(string(c.State)), cell(nonEmpty(strings.Join(c.Kinds, ", "), "—")))
	}
	fmt.Fprintf(b, "\nATT&CK Enterprise %s.\n\n", rep.Detection.Grid.DatasetVersion)
}

func writeDetectionGaps(b *strings.Builder, rep Report) {
	b.WriteString("## Gaps\n\n")
	if rep.Detection == nil || len(rep.Detection.Gaps) == 0 {
		b.WriteString("No missed or unexercised planned techniques.\n\n")
		return
	}
	for _, g := range rep.Detection.Gaps {
		what := "missed: exercised, not detected"
		if g.State == grid.StateNotAttempted {
			what = "planned, not yet exercised"
		}
		fmt.Fprintf(b, "- **%s** %s (%s) — %s\n", cell(g.Technique), cell(g.Name), cell(g.Tactic), what)
	}
	b.WriteString("\n")
}

func writeValidation(b *strings.Builder, rep Report) {
	if rep.Detection == nil || len(rep.Detection.Validation) == 0 {
		return
	}
	b.WriteString("## Continuous validation\n\n")
	for _, h := range rep.Detection.Validation {
		fmt.Fprintf(b, "### Job #%d\n\n", h.JobID)
		if len(h.Runs) == 0 {
			b.WriteString("No runs yet.\n\n")
			continue
		}
		run := h.Runs[0]
		fmt.Fprintf(b, "Latest run #%d, %s, started %s.\n\n", run.ID, run.Status, ts(run.StartedAt))
		b.WriteString("| Technique | Box | Verdict | Change |\n|---|---|---|---|\n")
		change := map[string]valdrift.Change{}
		for _, d := range h.Drift {
			change[d.TechniqueID+"\x00"+d.Box] = d.Change
		}
		for _, r := range run.Results {
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", cell(r.TechniqueID), cell(r.Box), cell(r.Verdict),
				cell(nonEmpty(string(change[r.TechniqueID+"\x00"+r.Box]), "—")))
		}
		if h.Regressions > 0 {
			fmt.Fprintf(b, "\n**%d detection(s) regressed since the previous run.**\n", h.Regressions)
		}
		b.WriteString("\n")
	}
}
