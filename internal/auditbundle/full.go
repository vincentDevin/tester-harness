package auditbundle

import "encoding/json"

// The records of a full bundle's members, besides the report: what the
// engagement found and did, as recorded. Text was masked when it was
// recorded; the export masks nothing again.

// Finding is a line of findings.ndjson: a finding as recorded, its latest
// priority decision, its history, the evidence it cites by address, and the
// tickets it was filed as.
type Finding struct {
	ID                    int64           `json:"id"`
	Fingerprint           string          `json:"fingerprint"`
	Title                 string          `json:"title"`
	Severity              string          `json:"severity"`
	Status                string          `json:"status"`
	CWE                   string          `json:"cwe,omitempty"`
	CVSSVector            string          `json:"cvss_vector,omitempty"`
	CVSSScore             *float64        `json:"cvss_score,omitempty"`
	ATTCKTechniqueID      string          `json:"attck_technique_id,omitempty"`
	Remediation           string          `json:"remediation,omitempty"`
	AcceptedRiskRationale string          `json:"accepted_risk_rationale,omitempty"`
	Owner                 string          `json:"owner,omitempty"`
	DueDate               string          `json:"due_date,omitempty"`
	FixVerifiedAt         string          `json:"fix_verified_at,omitempty"`
	Details               json.RawMessage `json:"details"`
	CreatedAt             string          `json:"created_at"`
	UpdatedAt             string          `json:"updated_at"`
	Priority              *Priority       `json:"priority,omitempty"`
	History               []FindingEvent  `json:"history"`
	Evidence              []string        `json:"evidence"`
	Tickets               []Ticket        `json:"tickets"`
}

// Ticket is a ticket a finding was filed as, and the tracker's reference.
type Ticket struct {
	Tracker    string `json:"tracker"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url,omitempty"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
}

// Priority is a finding's priority decision: the outcome, the inputs it was
// made from and the rule that matched, under a policy version.
type Priority struct {
	Outcome       string          `json:"outcome"`
	Inputs        json.RawMessage `json:"inputs"`
	MatchedRule   string          `json:"matched_rule"`
	PolicyVersion string          `json:"policy_version"`
	ComputedAt    string          `json:"computed_at"`
}

// FindingEvent is one change on a finding's history.
type FindingEvent struct {
	ID              int64  `json:"id"`
	Kind            string `json:"kind"`
	FromStatus      string `json:"from_status"`
	ToStatus        string `json:"to_status"`
	FromValue       string `json:"from_value,omitempty"`
	ToValue         string `json:"to_value,omitempty"`
	ActorKind       string `json:"actor_kind"`
	Actor           string `json:"actor"`
	Note            string `json:"note,omitempty"`
	SignoffID       int64  `json:"signoff_id,omitempty"`
	SourceFindingID int64  `json:"source_finding_id,omitempty"`
	CreatedAt       string `json:"created_at"`
}

// Attempt is a line of attempts.ndjson: an exploit attempt, what proved or
// failed it, and the approval and authorization it ran under.
type Attempt struct {
	ID                int64           `json:"id"`
	FindingID         int64           `json:"finding_id,omitempty"`
	TargetAsset       string          `json:"target_asset"`
	Technique         string          `json:"technique"`
	Catalogue         string          `json:"catalogue,omitempty"`
	CatalogueVersion  string          `json:"catalogue_version,omitempty"`
	ATTCKTechniqueID  string          `json:"attck_technique_id,omitempty"`
	Params            json.RawMessage `json:"params"`
	AuthorizationID   int64           `json:"authorization_id,omitempty"`
	ApprovalRequestID int64           `json:"approval_request_id,omitempty"`
	PolicyDecision    string          `json:"policy_decision,omitempty"`
	Mode              string          `json:"mode"`
	Outcome           string          `json:"outcome"`
	PredicateKind     string          `json:"predicate_kind,omitempty"`
	PredicateMarker   string          `json:"predicate_marker,omitempty"`
	FailureCause      string          `json:"failure_cause,omitempty"`
	FailureBasis      string          `json:"failure_basis,omitempty"`
	SignatureSet      string          `json:"signature_set,omitempty"`
	Evidence          []string        `json:"evidence"`
	Operator          string          `json:"operator,omitempty"`
	AgentID           string          `json:"agent_id,omitempty"`
	Notes             string          `json:"notes,omitempty"`
	Vantage           string          `json:"vantage,omitempty"`
	CreatedAt         string          `json:"created_at"`
	FinishedAt        string          `json:"finished_at,omitempty"`
}

// DetectionResult is one SIEM adjudication of an attempt: whether a detection
// source saw it, over which window, and the alert it matched. It ties the
// engagement's offensive record to its blue-team outcome.
type DetectionResult struct {
	ID                 int64    `json:"id"`
	ExploitAttemptID   int64    `json:"exploit_attempt_id"`
	AttemptExecutedAt  string   `json:"attempt_executed_at"`
	ATTCKTechniqueID   string   `json:"attck_technique_id,omitempty"`
	Source             string   `json:"source"`
	SourceVersion      string   `json:"source_version,omitempty"`
	Verdict            string   `json:"verdict"`
	QueryWindowFrom    string   `json:"query_window_from,omitempty"`
	QueryWindowTo      string   `json:"query_window_to,omitempty"`
	QueryStatus        string   `json:"query_status"`
	QueryError         string   `json:"query_error,omitempty"`
	AlertRef           string   `json:"alert_ref,omitempty"`
	AlertSeverity      string   `json:"alert_severity,omitempty"`
	AlertCount         int      `json:"alert_count"`
	ObservedAt         string   `json:"observed_at,omitempty"`
	DetectionLatencyMS int64    `json:"detection_latency_ms,omitempty"`
	EvidenceAddresses  []string `json:"evidence_addresses"`
	AdjudicatedBy      string   `json:"adjudicated_by,omitempty"`
	Notes              string   `json:"notes,omitempty"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
}

// HTTPExchange is a line of http_exchanges.ndjson: one captured request and
// response, indexed. Its full document (headers, bodies, trailers, the gRPC
// reading) is the evidence blob it names; the exchanges of one HTTP/2
// connection share a conn_id and are listed in the order they started.
type HTTPExchange struct {
	ID             int64  `json:"id"`
	CaptureID      string `json:"capture_id"`
	ExecutionID    string `json:"execution_id,omitempty"`
	ExecutionMatch string `json:"execution_match"`
	Protocol       string `json:"protocol,omitempty"`
	ConnID         string `json:"conn_id,omitempty"`
	Method         string `json:"method,omitempty"`
	Host           string `json:"host"`
	Path           string `json:"path,omitempty"`
	Status         *int   `json:"status,omitempty"`
	GRPCStatus     *int   `json:"grpc_status,omitempty"`
	StartedAt      string `json:"started_at"`
	DurationMS     int    `json:"duration_ms"`
	Tunnelled      bool   `json:"tunnelled"`
	Error          string `json:"error,omitempty"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// Retest is a line of retests.ndjson: a retest run the engagement is the
// baseline or the retest of, and what it showed for each finding.
type Retest struct {
	ID                   int64          `json:"id"`
	BaselineEngagementID int64          `json:"baseline_engagement_id"`
	RetestEngagementID   int64          `json:"retest_engagement_id"`
	Status               string         `json:"status"`
	RequestedBy          string         `json:"requested_by,omitempty"`
	FindingIDs           []int64        `json:"finding_ids"`
	CreatedAt            string         `json:"created_at"`
	StartedAt            string         `json:"started_at,omitempty"`
	FinishedAt           string         `json:"finished_at,omitempty"`
	Results              []RetestResult `json:"results"`
}

// RetestResult is what re-running a finding's check showed.
type RetestResult struct {
	FindingID    int64           `json:"finding_id"`
	Outcome      string          `json:"outcome"`
	Answered     bool            `json:"answered"`
	Detail       string          `json:"detail,omitempty"`
	Proof        json.RawMessage `json:"proof,omitempty"`
	ExecutionIDs []string        `json:"execution_ids"`
	CheckedAt    string          `json:"checked_at"`
}

// PersistenceTest is a line of persistence_tests.ndjson: an artifact the
// engagement placed on a target to test detection, and its teardown.
type PersistenceTest struct {
	ID          int64  `json:"id"`
	Box         string `json:"box"`
	Target      string `json:"target,omitempty"`
	TechniqueID string `json:"technique_id"`
	ATTCK       string `json:"attck,omitempty"`
	Kind        string `json:"kind"`
	Marker      string `json:"marker"`
	TeardownCmd string `json:"teardown_cmd"`
	VerifyCmd   string `json:"verify_cmd,omitempty"`
	// DeployCmd, Interpreter and Files are what the test ran and wrote on the
	// box; empty for a test recorded before they were kept.
	DeployCmd   string   `json:"deploy_cmd,omitempty"`
	Interpreter string   `json:"interpreter,omitempty"`
	Files       []string `json:"files,omitempty"`
	Status      string   `json:"status"`
	DeployedAt  string   `json:"deployed_at,omitempty"`
	ExpiresAt   string   `json:"expires_at"`
	ProvenAt    string   `json:"proven_at,omitempty"`
	TornDownAt  string   `json:"torn_down_at,omitempty"`
	Note        string   `json:"note,omitempty"`
	CreatedAt   string   `json:"created_at"`
}

// Host is a line of hosts.ndjson: a host the engagement discovered and its
// services.
type Host struct {
	ID        int64     `json:"id"`
	Address   string    `json:"address"`
	Hostname  string    `json:"hostname,omitempty"`
	Source    string    `json:"source,omitempty"`
	FirstSeen string    `json:"first_seen"`
	LastSeen  string    `json:"last_seen"`
	Services  []Service `json:"services"`
}

// Service is a service found on a host.
type Service struct {
	Port           int    `json:"port"`
	Proto          string `json:"proto"`
	Service        string `json:"service,omitempty"`
	Version        string `json:"version,omitempty"`
	Product        string `json:"product,omitempty"`
	ProductVersion string `json:"product_version,omitempty"`
	ProductDistro  string `json:"product_distro,omitempty"`
	Banner         string `json:"banner,omitempty"`
	LastSeen       string `json:"last_seen"`
}

// AssetClass is a line of asset_classes.ndjson: an asset class in force for
// the engagement, its own or its target's.
type AssetClass struct {
	ID                    int64           `json:"id"`
	Owner                 string          `json:"owner"`
	Match                 json.RawMessage `json:"match"`
	Criticality           string          `json:"criticality"`
	DataClasses           []string        `json:"data_classes"`
	AvailabilitySensitive bool            `json:"availability_sensitive,omitempty"`
	Note                  string          `json:"note,omitempty"`
	CreatedBy             string          `json:"created_by"`
	CreatedAt             string          `json:"created_at"`
	UpdatedAt             string          `json:"updated_at"`
}

// EvidenceMissing is a line of evidence_missing.ndjson: a blob the evidence
// index cites that was no longer stored when the bundle was exported.
type EvidenceMissing struct {
	SHA256 string `json:"sha256"`
	Reason string `json:"reason"`
}
