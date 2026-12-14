// Package report builds and renders engagement reports. Builder assembles a
// Report straight from the engagement record — scope, findings, evidence
// and authorization — and CoreReporter renders it to Markdown or JSON. Findings
// data is read directly from the store and renders identically every time; only
// the optional narrative prose is model-drafted, and it is marked as such.
package report

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"tester-harness/internal/assets"
	"tester-harness/internal/bounty"
	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/priority"
	"tester-harness/internal/proof"
)

type Builder struct {
	engagements    *pgdb.Engagements
	toolRuns       *pgdb.ToolRuns
	authorizations *pgdb.Authorizations
	roes           *pgdb.RoEs
	priority       *pgdb.FindingPriority
	cveMatches     *pgdb.CVEMatches
	assets         *pgdb.AssetClasses
	deviations     *pgdb.Deviations
	checkpoints    *pgdb.Checkpoints
	evidenceIndex  *pgdb.EvidenceIndex
	exchanges      *pgdb.HTTPExchanges
	attempts       *pgdb.ExploitAttempts
	retests        *pgdb.RetestRuns
	detection      *DetectionSources
	outcomes       *pgdb.EngagementOutcomes
}

func NewBuilder(engagements *pgdb.Engagements, toolRuns *pgdb.ToolRuns, authorizations *pgdb.Authorizations) *Builder {
	return &Builder{engagements: engagements, toolRuns: toolRuns, authorizations: authorizations}
}

// SetRoEs makes reports name the engagement's Rules of Engagement.
func (b *Builder) SetRoEs(roes *pgdb.RoEs) { b.roes = roes }

// SetEvidenceIndex makes reports give each evidence entry the size the
// evidence index recorded for it.
func (b *Builder) SetEvidenceIndex(x *pgdb.EvidenceIndex) { b.evidenceIndex = x }

// SetAttempts makes reports list the exploit attempts and why those that did
// not succeed failed.
func (b *Builder) SetAttempts(a *pgdb.ExploitAttempts) { b.attempts = a }

// SetRetests makes a retest report state what its retest run showed, rather
// than only match findings by fingerprint.
func (b *Builder) SetRetests(r *pgdb.RetestRuns) { b.retests = r }

// SetHTTPExchanges makes reports list the captured HTTP each finding cites.
func (b *Builder) SetHTTPExchanges(x *pgdb.HTTPExchanges) { b.exchanges = x }

// SetCVEMatches makes findings name the products and versions their
// promoted CVE matches found.
func (b *Builder) SetCVEMatches(m *pgdb.CVEMatches) { b.cveMatches = m }

// SetPriority makes reports show each finding's stored action priority and the
// one-line rationale behind it. Without it, findings render with no priority.
func (b *Builder) SetPriority(p *pgdb.FindingPriority) { b.priority = p }

// SetCheckpoints makes reports list the agent's questions to the operator
// and the answers.
func (b *Builder) SetCheckpoints(c *pgdb.Checkpoints) { b.checkpoints = c }

// SetDeviations makes reports list the off-script actions the operator
// approved, against the deviation budget of the Rules of Engagement in force.
func (b *Builder) SetDeviations(d *pgdb.Deviations) { b.deviations = d }

// SetAssetClasses makes reports show the operator-declared asset classes and
// the class each finding's asset matched.
func (b *Builder) SetAssetClasses(a *pgdb.AssetClasses) { b.assets = a }

// SetOutcomes makes the report read the engagement's stored outcome ledger
// when present instead of re-aggregating, so the report's numbers and the
// ledger cannot disagree. Without it (or without a ledger row) the report
// aggregates as it always has.
func (b *Builder) SetOutcomes(o *pgdb.EngagementOutcomes) { b.outcomes = o }

type BuildOptions struct {
	GeneratedAt time.Time

	Narrative Narrative

	// FindingID builds the report for one finding's submission, which
	// ProgramSeverity rates in the program's rubric.
	FindingID       int64
	ProgramSeverity string

	// Advisory is the operator's part of a disclosure advisory (NewAdvisory).
	Advisory *Advisory
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info", "informational":
		return 4
	default:
		return 5
	}
}

func (b *Builder) Build(ctx context.Context, engagementID int64, opts BuildOptions) (Report, error) {
	if b == nil || b.engagements == nil {
		return Report{}, errors.New("report: engagements store not configured")
	}

	eng, err := b.engagements.Get(ctx, engagementID)
	if err != nil {
		return Report{}, fmt.Errorf("report: load engagement: %w", err)
	}

	generatedAt := opts.GeneratedAt
	if generatedAt.IsZero() {
		generatedAt = time.Now()
	}

	rep := Report{
		Engagement:  engagementSummary(eng),
		Narrative:   opts.Narrative,
		GeneratedAt: generatedAt.UTC(),
		Advisory:    opts.Advisory,
	}

	var program *bounty.Imported
	if b.authorizations != nil && eng.AuthorizationID != nil {
		auth, aerr := b.authorizations.Get(ctx, *eng.AuthorizationID)
		if aerr != nil {

			return Report{}, fmt.Errorf("report: load authorization %d: %w", *eng.AuthorizationID, aerr)
		}
		rep.Authorization = &AuthorizationSummary{
			ID: auth.ID, Title: auth.Title, ClientName: auth.ClientName,
			DocumentSHA256: auth.DocumentSHA256, ValidFrom: auth.ValidFrom, ValidUntil: auth.ValidUntil,
			ScopeSummary: auth.ScopeSummary, AttestedBy: auth.AttestedBy, AttestedAt: auth.AttestedAt,
			Scope: auth.Scope, ScopeSHA256: auth.ScopeSHA256,
		}
		// The store reads an unattested document as attested; only an
		// attestation or a signature has an assurance.
		if auth.AttestedBy != "" || auth.SignoffID != nil {
			rep.Authorization.Assurance, rep.Authorization.KeyID = auth.Assurance, auth.KeyID
		}
		program = auth.Program
	}

	if rep.RoE, err = b.buildRoE(ctx, eng.ID); err != nil {
		return Report{}, err
	}
	if rep.Deviations, err = b.buildDeviations(ctx, eng); err != nil {
		return Report{}, err
	}
	if b.checkpoints != nil {
		list, cerr := b.checkpoints.List(ctx, eng.ID, "", 500)
		if cerr != nil {
			return Report{}, fmt.Errorf("report: load checkpoints: %w", cerr)
		}
		slices.Reverse(list)
		rep.Checkpoints = &CheckpointsSummary{Items: append([]pgdb.Checkpoint{}, list...)}
	}

	if rep.Attempts, err = b.buildAttempts(ctx, eng.ID); err != nil {
		return Report{}, err
	}
	if rep.Detection, err = b.buildDetection(ctx, eng.ID); err != nil {
		return Report{}, err
	}

	rep.Scope, err = b.buildScope(ctx, eng)
	if err != nil {
		return Report{}, err
	}
	var classes []assets.Class
	if b.assets != nil {
		rows, aerr := b.assets.ForEngagement(ctx, eng.ID)
		if aerr != nil {
			return Report{}, fmt.Errorf("report: load asset classes: %w", aerr)
		}
		rep.Assets = assetContext(rows)
		classes = pgdb.Classes(rows)
	}
	rep.Findings, err = b.buildFindings(ctx, eng)
	if err != nil {
		return Report{}, err
	}
	if rep.Assets != nil {
		for i := range rep.Findings {
			rep.Findings[i].AssetClass = assetClassOf(classes, rep.Findings[i].Asset)
		}
	}
	if err := b.attachAffected(ctx, eng.ID, rep.Findings); err != nil {
		return Report{}, err
	}
	graph, err := b.engagements.AssetGraph(ctx, eng.ID)
	if err != nil {
		return Report{}, fmt.Errorf("report: derive the asset graph: %w", err)
	}
	rep.AssetGraph = &graph
	if rep.Agents, err = b.engagements.Agents(ctx, eng.ID); err != nil {
		return Report{}, fmt.Errorf("report: load agents: %w", err)
	}
	names := map[string]string{}
	for _, a := range rep.Agents {
		names[a.KeyID] = nonEmpty(a.KeyName, a.KeyID)
	}
	for i := range rep.Findings {
		rep.Findings[i].RecordedBy = names[rep.Findings[i].recordedByKey]
	}
	if opts.FindingID != 0 || opts.ProgramSeverity != "" {
		if rep.Submission, err = b.buildSubmission(ctx, eng, program, rep, opts); err != nil {
			return Report{}, err
		}
	}
	if err := b.attachOutcome(ctx, eng, &rep); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// attachOutcome reads the engagement's stored outcome ledger when the builder
// has an outcomes store and the engagement has a row, so the report's headline
// numbers and the ledger cannot disagree; an engagement closed before the
// ledger landed (no row) falls back to the report's own aggregation.
func (b *Builder) attachOutcome(ctx context.Context, eng pgdb.Engagement, rep *Report) error {
	if b.outcomes == nil {
		return nil
	}
	o, err := b.outcomes.Get(ctx, eng.ID)
	if errors.Is(err, pgdb.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("report: load outcome ledger: %w", err)
	}
	rep.Outcome = &o
	// The report's attempt roll-up reads the ledger, not a re-aggregation: a
	// succeeded or planned attempt counts exactly as the ledger counted it.
	if rep.Attempts == nil {
		rep.Attempts = &AttemptsSummary{Items: []AttemptLine{}}
	}
	rep.Attempts.Succeeded = o.Attempts.ByOutcome[pgdb.OutcomeSucceeded]
	rep.Attempts.Planned = o.Attempts.ByOutcome[pgdb.OutcomePlanned]
	return nil
}

func assetContext(rows []pgdb.AssetClass) *AssetContext {
	out := &AssetContext{Classes: make([]AssetClassSummary, 0, len(rows))}
	for _, r := range rows {
		out.Classes = append(out.Classes, AssetClassSummary{
			Criticality: string(r.Criticality),
			Matches:     slices.Concat(r.Match.CIDRs, r.Match.Hostnames, r.Match.URLGlobs),
			DataClasses: r.DataClasses, AvailabilitySensitive: r.AvailabilitySensitive, Note: r.Note,
			DeclaredBy: r.CreatedBy, Durable: r.EngagementID == nil,
		})
	}
	return out
}

// assetClassOf names the class an asset matched, or says it matched none.
func assetClassOf(classes []assets.Class, asset string) string {
	r := assets.Resolve(classes, asset)
	if !r.Known {
		return "unclassified"
	}
	return fmt.Sprintf("%s (%s)", r.Class.Criticality, r.MatchedBy)
}

// buildDeviations lists the engagement's approved deviations with the RoE
// version each strayed from; nil when the builder has no deviations reader.
func (b *Builder) buildDeviations(ctx context.Context, eng pgdb.Engagement) (*DeviationsSummary, error) {
	if b.deviations == nil {
		return nil, nil
	}
	reqs, err := b.deviations.ForEngagement(ctx, eng.ID)
	if err != nil {
		return nil, fmt.Errorf("report: load deviations: %w", err)
	}
	versions := map[int64]int{}
	if b.roes != nil {
		docs, err := b.roes.Versions(ctx, eng.ID)
		if err != nil {
			return nil, fmt.Errorf("report: load rules of engagement: %w", err)
		}
		for _, d := range docs {
			versions[d.ID] = d.Version
		}
	}
	out := &DeviationsSummary{Items: make([]Deviation, 0, len(reqs))}
	for _, r := range reqs {
		d := Deviation{ApprovalID: r.ID, Category: r.Deviation, Tool: r.ToolName, Args: r.Args,
			ApprovedBy: r.DecidedBy, ApprovedAt: r.DecidedAt, Note: r.DecisionNote, Assurance: r.Assurance}
		if r.RoEID != nil {
			d.RoEVersion = versions[*r.RoEID]
		}
		out.Items = append(out.Items, d)
	}
	if eng.CurrentRoEID != nil {
		n, p, err := b.deviations.Budget(ctx, *eng.CurrentRoEID)
		if err != nil {
			return nil, fmt.Errorf("report: load deviation budget: %w", err)
		}
		out.InForce = &DeviationBudget{RoEVersion: versions[*eng.CurrentRoEID], Approved: n, Max: p.MaxApproved}
	}
	return out, nil
}

// buildRoE summarises the engagement's Rules of Engagement; nil when it has none.
func (b *Builder) buildRoE(ctx context.Context, engagementID int64) (*RoESummary, error) {
	if b.roes == nil {
		return nil, nil
	}
	versions, err := b.roes.Versions(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: load rules of engagement: %w", err)
	}
	if len(versions) == 0 {
		return nil, nil
	}
	out := &RoESummary{}
	for i := len(versions) - 1; i >= 0; i-- {
		v := versions[i]
		rv := RoEVersion{Version: v.Version, ContentHash: v.ContentHash, SignedBy: v.SignedBy, SignedAt: v.SignedAt,
			Attestation: v.Attestation, Assurance: v.Assurance, KeyID: v.KeyID}
		switch v.Status {
		case pgdb.RoESigned:
			out.Current = &rv
		case pgdb.RoESuperseded:
			out.Superseded = append(out.Superseded, rv)
		}
	}
	out.Drafted = out.Current == nil && len(out.Superseded) == 0
	if out.Current != nil {
		if out.ExploitPlan, err = b.roes.ExploitPlan(ctx, engagementID); err != nil {
			return nil, fmt.Errorf("report: load exploit plan: %w", err)
		}
	}
	return out, nil
}

func engagementSummary(eng pgdb.Engagement) EngagementSummary {
	out := EngagementSummary{
		ID:         eng.ID,
		Name:       eng.Name,
		Target:     eng.Target,
		Role:       eng.RoleID,
		Status:     eng.Status,
		StartedAt:  eng.StartedAt.UTC(),
		FinishedAt: eng.FinishedAt,
	}
	if eng.TargetID.Valid {
		out.TargetID = eng.TargetID.UUID.String()
	}
	if out.FinishedAt != nil {
		utc := out.FinishedAt.UTC()
		out.FinishedAt = &utc
	}
	return out
}

func (b *Builder) buildScope(ctx context.Context, eng pgdb.Engagement) (ScopeSummary, error) {
	var raw struct {
		CIDRs     []string `json:"cidrs"`
		Hostnames []string `json:"hostnames"`
		URLGlobs  []string `json:"url_globs"`
	}
	if len(eng.Scope) > 0 {

		_ = json.Unmarshal(eng.Scope, &raw)
	}

	out := ScopeSummary{
		Hostnames: sortedCopy(raw.Hostnames),
		CIDRs:     sortedCopy(raw.CIDRs),
		URLs:      sortedCopy(raw.URLGlobs),
		NotRun:    map[string]string{},
	}

	coverage, err := b.engagements.ListScopeCoverage(ctx, eng.ID, "")
	if err != nil {
		return ScopeSummary{}, fmt.Errorf("report: load scope coverage: %w", err)
	}
	for _, c := range coverage {
		switch c.State {
		case "out_of_scope":
			out.OutOfScope = append(out.OutOfScope, c.TestID+" — "+c.Reason)
		case "not_run":
			out.NotRun[c.TestID] = c.Reason
		}
	}
	sort.Strings(out.OutOfScope)
	return out, nil
}

func (b *Builder) buildFindings(ctx context.Context, eng pgdb.Engagement) ([]Finding, error) {
	engID := eng.ID
	stored, _, err := b.engagements.SearchFindings(ctx, pgdb.FindingFilter{EngagementID: &engID})
	if err != nil {
		return nil, fmt.Errorf("report: load findings: %w", err)
	}

	out := make([]Finding, 0, len(stored))
	for _, f := range stored {
		sf := Finding{
			ID:                    f.ID,
			Title:                 f.Title,
			Severity:              strings.ToUpper(f.Severity),
			CVSSVector:            f.CVSSVector,
			ATTCKTechniqueID:      f.ATTCKTechniqueID,
			Status:                f.Status,
			EvidenceGrade:         f.EvidenceGrade,
			Remediation:           f.Remediation,
			AcceptedRiskRationale: f.AcceptedRiskRationale,
			Owner:                 f.Owner,
			DueDate:               f.DueDate,
			FixVerifiedAt:         f.FixVerifiedAt,
			recordedByKey:         f.RecordedByKey,
			fingerprint:           f.Fingerprint,
		}
		if f.CVSSScore != nil {
			sf.CVSSScore = *f.CVSSScore
		}

		sf.Asset = f.Target()
		if f.Evidence != nil {
			if v, ok := f.Evidence["description"].(string); ok {
				sf.Description = v
			}
			sf.Proof, _ = f.Evidence["proof"].(string)
			sf.Impact, _ = f.Evidence["impact"].(string)
		}
		if sf.Asset == "" {
			sf.Asset = eng.Target
		}

		b.attachPriority(ctx, &sf)
		events, err := b.engagements.FindingEvents(ctx, f.ID)
		if err != nil {
			return nil, fmt.Errorf("report: load finding history: %w", err)
		}
		sf.InheritedFrom = inheritedFrom(events, f.Status)

		sf.Evidence, err = b.buildEvidence(ctx, f.ID)
		if err != nil {
			return nil, err
		}
		if sf.Exchanges, err = b.buildExchanges(ctx, f.ID); err != nil {
			return nil, err
		}
		if sf.Screenshots, err = b.buildScreenshots(ctx, f.ID); err != nil {
			return nil, err
		}
		out = append(out, sf)
	}

	sortFindings(out)
	return out, nil
}

func (b *Builder) buildEvidence(ctx context.Context, findingID int64) ([]EvidenceRef, error) {
	if b.toolRuns == nil {
		return nil, nil
	}
	runs, err := b.toolRuns.ListForFinding(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("report: load evidence for finding %d: %w", findingID, err)
	}

	out := make([]EvidenceRef, 0, len(runs))
	for _, r := range runs {
		ref := EvidenceRef{
			ToolRunID:  r.ID,
			Tool:       r.ToolName,
			CapturedAt: r.CreatedAt.UTC(),
		}

		if sha, ok := evidence.ParseAddress(r.StdoutAddress); ok {
			ref.SHA256 = sha
		}
		out = append(out, ref)
	}
	if b.evidenceIndex != nil {
		shas := make([]string, 0, len(out))
		for _, e := range out {
			if e.SHA256 != "" {
				shas = append(shas, e.SHA256)
			}
		}
		sizes, err := b.evidenceIndex.Sizes(ctx, shas)
		if err != nil {
			return nil, fmt.Errorf("report: evidence sizes for finding %d: %w", findingID, err)
		}
		for i := range out {
			out[i].Bytes = sizes[out[i].SHA256]
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ToolRunID < out[j].ToolRunID })
	return out, nil
}

// maxReportedAttempts bounds the attempts a report lists.
const maxReportedAttempts = 1000

func (b *Builder) buildAttempts(ctx context.Context, engagementID int64) (*AttemptsSummary, error) {
	if b.attempts == nil {
		return nil, nil
	}
	list, err := b.attempts.ListForEngagement(ctx, engagementID, maxReportedAttempts)
	if err != nil {
		return nil, fmt.Errorf("report: load exploit attempts: %w", err)
	}
	slices.Reverse(list)
	out := &AttemptsSummary{Items: []AttemptLine{}}
	for _, a := range list {
		line := AttemptLine{ID: a.ID, Technique: a.Technique, Target: a.TargetAsset, Outcome: a.Outcome,
			Cause: a.FailureCause, Basis: a.FailureBasis, At: a.CreatedAt.UTC()}
		if a.Outcome == pgdb.OutcomeSucceeded {
			line.Proof = string(proof.Kind(a.PredicateKind).Strength())
		}
		out.Items = append(out.Items, line)
		cause := proof.Cause(a.FailureCause)
		switch {
		case a.Outcome == pgdb.OutcomeSucceeded:
			out.Succeeded++
		case a.Outcome == pgdb.OutcomePlanned:
			out.Planned++
		case cause == "":
			out.Unattributed++
		case cause.BlockedByControls():
			out.BlockedByControls++
		case cause == proof.CauseNotVulnerable:
			out.NotVulnerable++
		default:
			out.ExecutionNoise++
		}
	}
	return out, nil
}

func (b *Builder) buildExchanges(ctx context.Context, findingID int64) ([]ExchangeRef, error) {
	if b.exchanges == nil {
		return nil, nil
	}
	cited, err := b.exchanges.CitedBy(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("report: captured HTTP for finding %d: %w", findingID, err)
	}
	var out []ExchangeRef
	for _, x := range cited {
		out = append(out, ExchangeRef{ID: x.ID, Method: x.Method, Host: x.Host, Path: x.Path, Status: x.Status,
			Tunnelled: x.Tunnelled, CapturedAt: x.StartedAt.UTC(), SHA256: x.EvidenceSHA256})
	}
	return out, nil
}

func (b *Builder) buildScreenshots(ctx context.Context, findingID int64) ([]ScreenshotRef, error) {
	if b.evidenceIndex == nil {
		return nil, nil
	}
	shots, err := b.evidenceIndex.ForFinding(ctx, findingID, pgdb.EvidenceKindScreenshot)
	if err != nil {
		return nil, fmt.Errorf("report: screenshots for finding %d: %w", findingID, err)
	}
	var out []ScreenshotRef
	for _, s := range shots {
		ref := ScreenshotRef{SHA256: s.SHA256, CapturedAt: s.CreatedAt.UTC()}
		if s.Bytes != nil {
			ref.Bytes = *s.Bytes
		}
		out = append(out, ref)
	}
	return out, nil
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

func (b *Builder) BuildRetest(ctx context.Context, baselineID, currentID int64, opts BuildOptions) (Report, error) {
	if b == nil || b.engagements == nil {
		return Report{}, errors.New("report: engagements store not configured")
	}

	rep, err := b.Build(ctx, currentID, opts)
	if err != nil {
		return Report{}, err
	}

	baseline, err := b.engagements.Get(ctx, baselineID)
	if err != nil {
		return Report{}, fmt.Errorf("report: load baseline engagement: %w", err)
	}

	diff, err := b.engagements.RetestDiff(ctx, baselineID, currentID)
	if err != nil {
		return Report{}, fmt.Errorf("report: retest diff: %w", err)
	}

	summary := &RetestSummary{
		BaselineEngagementID: baseline.ID,
		BaselineName:         baseline.Name,
		BaselineFinishedAt:   baseline.FinishedAt,
	}

	byID := make(map[int64]int, len(rep.Findings))
	for i, f := range rep.Findings {
		byID[f.ID] = i
	}

	run, found, err := b.retestRun(ctx, baselineID, currentID)
	if err != nil {
		return Report{}, err
	}
	if found {
		summary.Run = &RetestRun{ID: run.ID, Status: run.Status, StartedAt: run.StartedAt, FinishedAt: run.FinishedAt}
		checked, err := b.retestResults(ctx, run, baseline.Target, summary)
		if err != nil {
			return Report{}, err
		}
		rep.Findings = append(rep.Findings, checked...)
	}

	for _, rf := range diff {
		switch {
		case found && rf.Bucket != pgdb.RetestNew:
			// The run states the baseline's findings; the fingerprint
			// comparison adds only what is new.
			continue
		case rf.Bucket == pgdb.RetestNotReobserved:
			summary.NotReobserved++
			rep.Findings = append(rep.Findings, retestFinding(rf, baseline.Target))
			continue
		case rf.Bucket == pgdb.RetestRegressed:
			summary.Regressed++
		case rf.Bucket == pgdb.RetestStillOpen:
			summary.StillOpen++
		case rf.Bucket == pgdb.RetestNew:
			summary.New++
		}
		if i, ok := byID[rf.ID]; ok {
			rep.Findings[i].RetestStatus = rf.Bucket
		}
	}

	for i := range rep.Findings {
		if rep.Findings[i].Priority == "" {
			b.attachPriority(ctx, &rep.Findings[i])
		}
	}
	sortFindings(rep.Findings)
	rep.Retest = summary
	return rep, nil
}

// retestRun is the retest run of the baseline that ran in the current
// engagement, if there is one.
func (b *Builder) retestRun(ctx context.Context, baselineID, currentID int64) (pgdb.RetestRun, bool, error) {
	if b.retests == nil {
		return pgdb.RetestRun{}, false, nil
	}
	runs, err := b.retests.ForEngagement(ctx, currentID)
	if err != nil {
		return pgdb.RetestRun{}, false, fmt.Errorf("report: retest runs: %w", err)
	}
	for _, r := range runs {
		if r.RetestEngagementID == currentID && r.BaselineEngagementID == baselineID {
			return r, true, nil
		}
	}
	return pgdb.RetestRun{}, false, nil
}

// retestResults is each baseline finding the run re-checks, with what the
// run showed about it, counted into summary. A finding the run did not reach
// is unchecked.
func (b *Builder) retestResults(ctx context.Context, run pgdb.RetestRun, asset string, summary *RetestSummary) ([]Finding, error) {
	results, err := b.retests.Results(ctx, run.ID)
	if err != nil {
		return nil, fmt.Errorf("report: retest results: %w", err)
	}
	byFinding := make(map[int64]pgdb.RetestResult, len(results))
	for _, r := range results {
		byFinding[r.FindingID] = r
	}
	out := make([]Finding, 0, len(run.FindingIDs))
	for _, id := range run.FindingIDs {
		f, err := b.engagements.GetFinding(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("report: retested finding %d: %w", id, err)
		}
		res, ok := byFinding[id]
		if !ok {
			res.Outcome = retestUnchecked
		}
		rf := retestFinding(pgdb.RetestFinding{Finding: f, Bucket: res.Outcome}, asset)
		rf.RetestDetail, rf.RetestExecutions = res.Detail, res.ExecutionIDs
		out = append(out, rf)
		switch res.Outcome {
		case pgdb.RetestOutcomeFixed:
			summary.Fixed++
		case pgdb.RetestOutcomeStillVulnerable:
			summary.StillVulnerable++
		case pgdb.RetestOutcomeRegressed:
			summary.Regressed++
		case pgdb.RetestOutcomeInconclusive:
			summary.Inconclusive++
		case pgdb.RetestOutcomeRefused:
			summary.Refused++
		case pgdb.RetestOutcomeNotRetestable:
			summary.NotRetestable++
		default:
			summary.Unchecked++
		}
	}
	return out, nil
}

// retestUnchecked is a finding a retest run did not reach.
const retestUnchecked = "unchecked"

func retestFinding(rf pgdb.RetestFinding, fallbackAsset string) Finding {
	out := Finding{
		ID:               rf.ID,
		Title:            rf.Title,
		Severity:         strings.ToUpper(rf.Severity),
		Status:           rf.Status,
		EvidenceGrade:    rf.EvidenceGrade,
		CVSSVector:       rf.CVSSVector,
		ATTCKTechniqueID: rf.ATTCKTechniqueID,
		Remediation:      rf.Remediation,
		RetestStatus:     rf.Bucket,
		Owner:            rf.Owner,
		DueDate:          rf.DueDate,
		FixVerifiedAt:    rf.FixVerifiedAt,
	}
	if rf.CVSSScore != nil {
		out.CVSSScore = *rf.CVSSScore
	}
	out.Asset = cmp.Or(rf.Target(), fallbackAsset)
	return out
}

// sortFindings orders findings by their stored priority decision, act first
// and those with none last, then worst severity first, then by id.
func sortFindings(in []Finding) {
	sort.SliceStable(in, func(i, j int) bool {
		pi, pj := priority.Outcome(in[i].Priority).Rank(), priority.Outcome(in[j].Priority).Rank()
		if pi != pj {
			return pi > pj
		}
		ri, rj := severityRank(in[i].Severity), severityRank(in[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return in[i].ID < in[j].ID
	})
}

// attachPriority gives a finding its stored priority decision, when one
// exists. Best-effort: a missing or unreadable decision leaves it without one,
// and the report says the priority was not computed.
func (b *Builder) attachPriority(ctx context.Context, f *Finding) {
	if b.priority == nil {
		return
	}
	if rec, err := b.priority.LatestFor(ctx, f.ID); err == nil {
		f.Priority = string(rec.Outcome)
		f.PriorityRationale = rec.Decision().Explain()
	}
}

// inheritedFrom is the source a finding's status was carried over from, when
// the event that set its current status was an inherited dismissal.
func inheritedFrom(events []pgdb.FindingEvent, status string) string {
	for _, ev := range slices.Backward(events) {
		if ev.ToStatus != status || (ev.Kind != pgdb.FindingEventStatusChanged && ev.Kind != pgdb.FindingEventInherited) {
			continue
		}
		if ev.Kind == pgdb.FindingEventInherited {
			return ev.Note
		}
		return ""
	}
	return ""
}

// attachAffected gives each finding the products and versions of the CVE
// matches promoted to it.
func (b *Builder) attachAffected(ctx context.Context, engagementID int64, findings []Finding) error {
	if b.cveMatches == nil {
		return nil
	}
	matches, err := b.cveMatches.List(ctx, engagementID, pgdb.ListCVEMatches{MinConfidence: cve.VersionOutOfRange, Promoted: true})
	if err != nil {
		return fmt.Errorf("report: load CVE matches: %w", err)
	}
	byFinding := map[int64][]AffectedProduct{}
	for _, m := range matches {
		if m.FindingID != nil {
			byFinding[*m.FindingID] = append(byFinding[*m.FindingID], AffectedProduct{CVE: m.CVE, Product: m.Product, Version: m.ProductVersion})
		}
	}
	for i := range findings {
		findings[i].Affected = byFinding[findings[i].ID]
	}
	return nil
}
