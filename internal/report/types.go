package report

import (
	"context"
	"errors"
	"io"
	"tester-harness/internal/assetgraph"
	"time"

	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/outcome"
	"tester-harness/internal/sandbox"
)

// ErrUnsupportedFormat is returned when a Reporter is asked for a format it
// does not render.
var ErrUnsupportedFormat = errors.New("report: unsupported format")

type Reporter interface {
	Formats() []string
	Profiles() []string

	// Render writes rep in format, shaped for the named profile's audience;
	// no profile is ProfileTechnical.
	Render(ctx context.Context, w io.Writer, rep Report, format, profile string) error
}

type Report struct {
	Engagement  EngagementSummary `json:"engagement"`
	Scope       ScopeSummary      `json:"scope,omitzero"`
	Findings    []Finding         `json:"findings"`
	Narrative   Narrative         `json:"narrative"`
	GeneratedAt time.Time         `json:"generated_at"`

	Retest *RetestSummary `json:"retest,omitempty"`

	Authorization *AuthorizationSummary `json:"authorization,omitempty"`

	// RoE is the engagement's Rules of Engagement, when it has any.
	RoE *RoESummary `json:"roe,omitempty"`

	// Assets is what the operator declared the engagement's assets are
	// worth; nil when the report was built without asset classes.
	Assets *AssetContext `json:"asset_context,omitempty"`

	// Deviations are the off-script actions the operator approved; nil when
	// the report was built without them.
	Deviations *DeviationsSummary `json:"deviations,omitempty"`

	// Checkpoints are the questions the agent put to the operator, and the
	// answers; nil when the report was built without them.
	Checkpoints *CheckpointsSummary `json:"checkpoints,omitempty"`

	// Agents breaks the engagement's actions down by the client key behind
	// them; nil when the report was built without the breakdown.
	Agents []pgdb.AgentActivity `json:"agents,omitempty"`

	// Attempts are the engagement's exploit attempts and why each that did
	// not succeed failed; nil when the report was built without them.
	Attempts *AttemptsSummary `json:"attempts,omitempty"`

	// Submission is one finding as a bug-bounty program's report form asks
	// for it; nil unless the report was built for one finding.
	Submission *Submission `json:"submission,omitempty"`

	// Advisory is what a disclosure advisory states beyond the findings;
	// nil unless the report was built with it.
	Advisory *Advisory `json:"advisory,omitempty"`

	// AssetGraph is the engagement's asset graph, derived from its records;
	// nil when the report was built without it.
	AssetGraph *assetgraph.Graph `json:"asset_graph,omitempty"`

	// Detection is the engagement's detection coverage; nil when the report
	// was built without it.
	Detection *DetectionSummary `json:"detection,omitempty"`

	// Outcome is the engagement's stored outcome ledger, when the report was
	// built with an outcomes store and the engagement has one; nil otherwise
	// (the report then aggregates its numbers itself). The report's attempt
	// roll-up reads the ledger, so the two cannot disagree.
	Outcome *outcome.Outcome `json:"outcome,omitempty"`
}

// Advisory is the operator's part of a disclosure advisory: its timeline,
// its credits, and whether the proof of concept is withheld.
type Advisory struct {
	Timeline    []TimelineEntry `json:"timeline,omitempty"`
	Credits     string          `json:"credits,omitempty"`
	WithholdPoC bool            `json:"withhold_poc,omitempty"`
}

// TimelineEntry is one dated event of a disclosure, as the operator gives it.
type TimelineEntry struct {
	Date  string `json:"date"`
	Event string `json:"event"`
}

// AffectedProduct is a product and version a promoted CVE match ties a
// finding to.
type AffectedProduct struct {
	CVE     string `json:"cve_id"`
	Product string `json:"product"`
	Version string `json:"version,omitempty"`
}

// Submission is what submitting one finding to a bug-bounty program takes
// beyond the finding itself.
type Submission struct {
	FindingID int64 `json:"finding_id"`
	// Program names the program the engagement is authorized under; empty
	// when its authorization is not one.
	Program  string `json:"program,omitempty"`
	Platform string `json:"platform,omitempty"`
	// Asset is the in-scope asset the finding's target falls under, as the
	// program names it; OutOfScope is an out-of-scope one excluding it.
	Asset      *bounty.Asset `json:"asset,omitempty"`
	OutOfScope *bounty.Asset `json:"out_of_scope,omitempty"`
	// Severity is the rating to submit, and SeverityBasis where it came from.
	Severity      string `json:"severity"`
	SeverityBasis string `json:"severity_basis"`
	// Steps reproduce the finding: each linked tool run with its masked
	// arguments, then each HTTP exchange it cites.
	Steps []string `json:"steps"`
	// Earlier are the other findings with the same fingerprint on the target.
	Earlier []EarlierFinding `json:"earlier,omitempty"`
}

// EarlierFinding is a finding recorded before with the same fingerprint.
type EarlierFinding struct {
	ID           int64  `json:"id"`
	EngagementID int64  `json:"engagement_id"`
	Status       string `json:"status"`
}

// AttemptsSummary is every exploit attempt, oldest first, with how those that
// did not succeed divide: stopped by a control (a gate, an operator, the
// authorization, the plan, the target's defences), lost to execution noise
// (the agent's input, the tooling, reachability, or nothing the harness could
// read), or met a target that was not vulnerable.
type AttemptsSummary struct {
	Items             []AttemptLine `json:"items"`
	Succeeded         int           `json:"succeeded"`
	Planned           int           `json:"planned"`
	BlockedByControls int           `json:"blocked_by_controls"`
	ExecutionNoise    int           `json:"execution_noise"`
	NotVulnerable     int           `json:"not_vulnerable"`
	// Unattributed are failures recorded before causes were.
	Unattributed int `json:"unattributed,omitempty"`
}

// AttemptLine is one attempt as the report lists it.
type AttemptLine struct {
	ID        int64  `json:"id"`
	Technique string `json:"technique"`
	Target    string `json:"target"`
	Outcome   string `json:"outcome"`
	Cause     string `json:"cause,omitempty"`
	Basis     string `json:"basis,omitempty"`
	// Proof grades the predicate that held for a succeeded attempt (strong,
	// moderate or none); empty for any other outcome.
	Proof string    `json:"proof,omitempty"`
	At    time.Time `json:"at"`
}

// CheckpointsSummary is every checkpoint the agent raised, oldest first.
type CheckpointsSummary struct {
	Items []pgdb.Checkpoint `json:"items"`
}

// DeviationsSummary is every approved deviation and, under the Rules of
// Engagement in force, how many were approved against the cap.
type DeviationsSummary struct {
	Items []Deviation `json:"items"`
	// InForce is the count and cap under the version in force; nil without one.
	InForce *DeviationBudget `json:"in_force,omitempty"`
}

// DeviationBudget is the approved count against a version's cap (0: none).
type DeviationBudget struct {
	RoEVersion int `json:"roe_version"`
	Approved   int `json:"approved"`
	Max        int `json:"max"`
}

// Deviation is one approved off-script action.
type Deviation struct {
	ApprovalID int64          `json:"approval_id"`
	Category   string         `json:"category"`
	Tool       string         `json:"tool"`
	Args       map[string]any `json:"args,omitempty"`
	ApprovedBy string         `json:"approved_by"`
	ApprovedAt *time.Time     `json:"approved_at,omitempty"`
	Note       string         `json:"note,omitempty"`
	Assurance  string         `json:"assurance,omitempty"`
	RoEVersion int            `json:"roe_version,omitempty"`
}

// AssetContext is the operator-declared asset classes in force.
type AssetContext struct {
	Classes []AssetClassSummary `json:"classes"`
}

// AssetClassSummary is one asset class as the report shows it.
type AssetClassSummary struct {
	Criticality           string   `json:"criticality"`
	Matches               []string `json:"matches"`
	DataClasses           []string `json:"data_classes,omitempty"`
	AvailabilitySensitive bool     `json:"availability_sensitive,omitempty"`
	Note                  string   `json:"note,omitempty"`
	// DeclaredBy is operator, or roe:<id> for a signed RoE's; Durable marks
	// a target's class, which holds for every engagement on it.
	DeclaredBy string `json:"declared_by"`
	Durable    bool   `json:"durable,omitempty"`
}

// RoESummary names the signed Rules of Engagement in force and the signed
// versions it superseded. Drafted is true when a version exists but none was
// ever signed.
type RoESummary struct {
	Current    *RoEVersion  `json:"current,omitempty"`
	Superseded []RoEVersion `json:"superseded,omitempty"`
	Drafted    bool         `json:"drafted,omitempty"`

	// ExploitPlan is the planned exploits of the version in force, each
	// with the attempts executed against its cap.
	ExploitPlan []pgdb.PlannedExploit `json:"exploit_plan,omitempty"`
}

type RoEVersion struct {
	Version     int        `json:"version"`
	ContentHash string     `json:"content_hash"`
	SignedBy    string     `json:"signed_by"`
	SignedAt    *time.Time `json:"signed_at,omitempty"`
	Attestation string     `json:"attestation,omitempty"`
	// Assurance is "signed" (a verified operator signature, by KeyID) or
	// "attested" (a typed name, unsigned).
	Assurance string `json:"assurance,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
}

type AuthorizationSummary struct {
	ID             int64      `json:"id"`
	Title          string     `json:"title"`
	ClientName     string     `json:"client_name"`
	DocumentSHA256 string     `json:"document_sha256"`
	ValidFrom      *time.Time `json:"valid_from,omitempty"`
	ValidUntil     *time.Time `json:"valid_until,omitempty"`
	ScopeSummary   string     `json:"scope_summary,omitempty"`
	AttestedBy     string     `json:"attested_by,omitempty"`
	AttestedAt     *time.Time `json:"attested_at,omitempty"`
	// Assurance is how firmly the document is attested: signed, or attested
	// by a typed name. KeyID is the signing key of a signed one.
	Assurance string `json:"assurance,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	// Scope is the machine-checked scope; nil means nothing checked the
	// engagement's scope against what the client signed.
	Scope       *sandbox.TargetScope `json:"scope,omitempty"`
	ScopeSHA256 string               `json:"scope_sha256,omitempty"`
}

// RetestSummary compares the assessment with a baseline. With a retest run,
// each baseline finding's recorded check was re-run and its outcome is
// stated; without one, findings are only matched by fingerprint, and a
// baseline finding not recorded again is not re-observed, never fixed.
type RetestSummary struct {
	BaselineEngagementID int64      `json:"baseline_engagement_id"`
	BaselineName         string     `json:"baseline_name,omitempty"`
	BaselineFinishedAt   *time.Time `json:"baseline_finished_at,omitempty"`
	// Run is the retest run that re-ran the checks; nil for a fingerprint
	// comparison.
	Run *RetestRun `json:"run,omitempty"`

	// What a retest run showed.
	Fixed           int `json:"fixed"`
	StillVulnerable int `json:"still_vulnerable"`
	Inconclusive    int `json:"inconclusive"`
	Refused         int `json:"refused"`
	NotRetestable   int `json:"not_retestable"`
	Unchecked       int `json:"unchecked"`
	// What a fingerprint comparison showed.
	NotReobserved int `json:"not_reobserved"`
	StillOpen     int `json:"still_open"`
	// Either.
	Regressed int `json:"regressed"`
	New       int `json:"new"`
}

// RetestRun is the retest run a report states.
type RetestRun struct {
	ID         int64      `json:"id"`
	Status     string     `json:"status"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Unproven is how many baseline findings the run showed neither fixed nor
// still vulnerable.
func (r RetestSummary) Unproven() int {
	return r.Inconclusive + r.Refused + r.NotRetestable + r.Unchecked
}

type EngagementSummary struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Target     string     `json:"target"`
	TargetID   string     `json:"target_id,omitempty"`
	Role       string     `json:"role,omitempty"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

type ScopeSummary struct {
	Hostnames []string `json:"hostnames,omitempty"`
	CIDRs     []string `json:"cidrs,omitempty"`
	URLs      []string `json:"urls,omitempty"`

	OutOfScope []string `json:"out_of_scope,omitempty"`

	NotRun map[string]string `json:"not_run,omitempty"`
}

type Finding struct {
	ID               int64   `json:"id"`
	Title            string  `json:"title"`
	Severity         string  `json:"severity"`
	CVSSVector       string  `json:"cvss_vector,omitempty"`
	CVSSScore        float64 `json:"cvss_score,omitempty"`
	ATTCKTechniqueID string  `json:"attck_technique_id,omitempty"`
	Asset            string  `json:"asset,omitempty"`
	Status           string  `json:"status"`
	// EvidenceGrade describes how well established the finding is, independent
	// of severity and priority: verified, correlated, reported or
	// not_established.
	EvidenceGrade string `json:"evidence_grade,omitempty"`

	// Priority is the finding's action urgency (act / attend / track) and
	// PriorityRationale the one-line reason, both empty when none is stored.
	Priority          string `json:"priority,omitempty"`
	PriorityRationale string `json:"priority_rationale,omitempty"`
	Description       string `json:"description,omitempty"`
	// Proof and Impact are as recorded with the finding.
	Proof       string `json:"proof,omitempty"`
	Impact      string `json:"impact,omitempty"`
	Remediation string `json:"remediation,omitempty"`

	AcceptedRiskRationale string     `json:"accepted_risk_rationale,omitempty"`
	Owner                 string     `json:"owner,omitempty"`
	DueDate               *time.Time `json:"due_date,omitempty"`
	// FixVerifiedAt is when a retest verified the fix; a remediated finding
	// without it was only claimed fixed.
	FixVerifiedAt *time.Time `json:"fix_verified_at,omitempty"`
	// Affected are the products and versions promoted CVE matches tie the
	// finding to; nil when none does.
	Affected []AffectedProduct `json:"affected,omitempty"`
	// InheritedFrom names the earlier finding whose dismissal this finding's
	// status was carried over from; empty when it was set here.
	InheritedFrom string `json:"inherited_from,omitempty"`
	// RecordedBy names the client key that recorded the finding.
	RecordedBy    string `json:"recorded_by,omitempty"`
	recordedByKey string
	fingerprint   string
	Evidence      []EvidenceRef `json:"evidence,omitempty"`
	// Exchanges are the captured HTTP exchanges the finding cites.
	Exchanges []ExchangeRef `json:"http_exchanges,omitempty"`
	// Screenshots are the screenshots the finding cites, by address.
	Screenshots []ScreenshotRef `json:"screenshots,omitempty"`

	RetestStatus string `json:"retest_status,omitempty"`
	// RetestDetail is why a retest run reached its outcome, and
	// RetestExecutions the tool runs it ran for the finding.
	RetestDetail     string   `json:"retest_detail,omitempty"`
	RetestExecutions []string `json:"retest_executions,omitempty"`

	// AssetClass is the operator-declared class the asset matched, or
	// "unclassified"; empty when the report was built without classes.
	AssetClass string `json:"asset_class,omitempty"`
}

type EvidenceRef struct {
	ToolRunID  int64     `json:"tool_run_id"`
	Tool       string    `json:"tool,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	CapturedAt time.Time `json:"captured_at"`
}

// ExchangeRef is a captured HTTP exchange a finding cites; its request and
// response are the evidence document SHA256 names.
type ExchangeRef struct {
	ID         int64     `json:"id"`
	Method     string    `json:"method,omitempty"`
	Host       string    `json:"host"`
	Path       string    `json:"path,omitempty"`
	Status     *int      `json:"status,omitempty"`
	Tunnelled  bool      `json:"tunnelled,omitempty"`
	CapturedAt time.Time `json:"captured_at"`
	SHA256     string    `json:"sha256"`
}

// ScreenshotRef is a screenshot a finding cites. The report names it by
// address; the image travels in the engagement package.
type ScreenshotRef struct {
	SHA256     string    `json:"sha256"`
	Bytes      int64     `json:"bytes,omitempty"`
	CapturedAt time.Time `json:"captured_at"`
}

type Narrative struct {
	ExecutiveSummary string `json:"executive_summary,omitempty"`
	Methodology      string `json:"methodology,omitempty"`
	Conclusion       string `json:"conclusion,omitempty"`
	Edited           bool   `json:"edited"`

	Model string `json:"model,omitempty"`
}
