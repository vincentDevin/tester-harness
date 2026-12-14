package opsecprofile

// ToolScopeIndicator is one Tool-scope indicator the harness itself can emit:
// a thing the tool layer (not the operator's infrastructure) puts on the wire
// or on a target. This is the inventory that feeds the tool-scope catalog
// (#135) and the self-correlation benchmark (#128/#241).
type ToolScopeIndicator struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Signal  string `json:"signal"`
	Default string `json:"default"`
	// Control is how the value is chosen or neutralised. Every entry says
	// whether it is per-engagement, operator-chosen, tool-defined or opt-in.
	Control string `json:"control"`
	Code    string `json:"code"`
}

var toolScopeIndicators = []ToolScopeIndicator{
	{
		ID: "web-tool-user-agent", Kind: IndicatorUserAgent,
		Signal:  "A web tool's default User-Agent names the tool (sqlmap, nuclei, ffuf, ...).",
		Default: "per-engagement-vantage",
		Control: "A normalizing posture injects the per-engagement, per-vantage footprint identity instead of a fixed built-in string; an explicit -user-agent/additional_args chosen by the caller is never overridden. Header-style UA templates use the per-vantage header casing.",
		Code:    "internal/opsecprofile/fingerprint.go; internal/opsecprofile/vantage.go; internal/execgate/executor.go (applyOpsecUserAgent); tools/*.yaml opsec.ua_flag",
	},
	{
		ID: "native-grpc-probe-user-agent", Kind: IndicatorUserAgent,
		Signal:  "grpc-probe sends a User-Agent header on every HTTP/2 probe.",
		Default: "per-engagement",
		Control: "The executor injects no fixed string; the probe uses the operator's HARNESS_OPSEC_USER_AGENT or a per-engagement/random browser identity and accepts -user-agent for an explicit value.",
		Code:    "cmd/grpc-probe/probe.go; cmd/grpc-probe/main.go",
	},
	{
		ID: "native-grpc-probe-method", Kind: IndicatorURIPath,
		Signal:  "grpc-probe calls a deliberately nonexistent gRPC method.",
		Default: "random-per-process",
		Control: "The package/service/method path is generated from random bytes for each process, so it is not a shared fixed URI tell.",
		Code:    "cmd/grpc-probe/probe.go (randomProbeMethod)",
	},
	{
		ID: "screenshot-browser-user-agent", Kind: IndicatorUserAgent,
		Signal:  "capture_screenshot renders in headless Chrome, whose browser User-Agent and client hints are observable.",
		Default: "per-engagement",
		Control: "capture_screenshot passes the per-engagement footprint identity (or the operator's override) as the browser User-Agent; the remaining headless/browser fingerprint is reported honestly here.",
		Code:    "internal/builtin/screenshot_tools.go; cmd/screenshot-probe/main.go",
	},
	{
		ID: "native-h2-engine-fingerprint", Kind: IndicatorH2Fingerprint,
		Signal:  "The native HTTP/2 engine's SETTINGS and pseudo-header order produce one Akamai-format fingerprint.",
		Default: "documented-fixed",
		Control: "Published in the opsec profile and the own detection pack (no silent tell). Per-vantage profiles vary SETTINGS, initial WINDOW_UPDATE, pseudo-header order and regular-header order via HARNESS_OPSEC_H2_PROFILE / HARNESS_OPSEC_HEADER_ORDER.",
		Code:    "internal/h2engine/engine.go (ClientFingerprint, fingerprintProfiles); internal/opsecprofile/vantage.go",
	},
	{
		ID: "http-deconfliction-header", Kind: IndicatorHeader,
		Signal:  "Opt-in X-Harness-Deconfliction header on captured HTTP when the operator configures a marker.",
		Default: "opt-in",
		Control: "Off by default; the marker value is operator-chosen (CAPTURE_DECONFLICTION_MARKER) and never auto-populated with an internal id, salt or engagement number.",
		Code:    "internal/capture/mitm/proxy.go; cmd/capture-proxy/main.go",
	},
	{
		ID: "beacon-callback-marker", Kind: IndicatorArtifactName,
		Signal:  "A beacon/persistence test plants a marker in callback URLs and artifact names.",
		Default: "per-test-random",
		Control: "The marker is opcode-free random hex with no engagement id, target id, correlation salt or planner id; two engagements share no marker.",
		Code:    "internal/beacontest/engine.go (newMarker)",
	},
	{
		ID: "beacon-artifact-names", Kind: IndicatorArtifactName,
		Signal:  "Beacon artifacts name themselves in crontabs, shell rc files, systemd units, registry keys, scheduled tasks, LaunchAgents and cache files.",
		Default: "per-test-random",
		Control: "No fixed HARNESS/harness string is rendered by default: the artifact name defaults to the random marker, and HARNESS_ARTIFACT_PREFIX can give it an operator-chosen prefix.",
		Code:    "internal/beacontest/catalog.go; internal/beacontest/engine.go (SetArtifactPrefix)",
	},
	{
		ID: "payload-artifact-names", Kind: IndicatorArtifactName,
		Signal:  "Generated payloads carry tool defaults (Metasploit/Meterpreter names and staging patterns) and a temp output path.",
		Default: "operator-chosen",
		Control: "The payload and format are the caller's choice; the temporary output filename is a per-engagement/random ArtifactName, never a fixed harness path or internal id.",
		Code:    "internal/builtin/payload_tools.go; tools/msfvenom.yaml; internal/opsecprofile/fingerprint.go (ArtifactName)",
	},
	{
		ID: "poc-temp-path", Kind: IndicatorArtifactName,
		Signal:  "A signed PoC is written to a temporary file in the sandbox before it runs.",
		Default: "per-engagement",
		Control: "The temporary path uses the configurable/per-engagement random ArtifactName prefix and carries no engagement/attempt/PoC id in the filename.",
		Code:    "internal/builtin/exploit_tools.go (pocRunCommand); internal/opsecprofile/fingerprint.go",
	},
	{
		ID: "oast-callback-domain", Kind: IndicatorDNSName,
		Signal:  "Blind-testing tools call back to a public OAST domain (interactsh, dnslog, Burp Collaborator, canarytokens).",
		Default: "operator-chosen",
		Control: "The callback service is chosen by the operator and recorded in the run's evidence; never auto-selected by the harness.",
		Code:    "tools/interactsh.yaml; tools/dnslog.yaml",
	},
	{
		ID: "header-order-casing-shaping", Kind: IndicatorHeader,
		Signal:  "HTTP header order and header-name casing (User-Agent vs user-agent) are observable edge/client tells.",
		Default: "per-vantage",
		Control: "Per-vantage profiles permute regular-header order for native HTTP/2 and vary header-style tool UA template casing; HARNESS_OPSEC_HEADER_ORDER / HARNESS_OPSEC_HEADER_CASING hand the profile to sandboxed probes.",
		Code:    "internal/opsecprofile/vantage.go (HeaderOrder, ShapeHeaderTemplate); internal/h2engine/engine.go (writeRequestHeaders); internal/execgate/executor.go",
	},
	{
		ID: "native-tls-fingerprint", Kind: IndicatorHeader,
		Signal:  "A TLS ClientHello's cipher-suite order and elliptic-curve list produce a JA3/JA4 fingerprint.",
		Default: "per-vantage",
		Control: "Native TLS clients (h2-probe, grpc-probe, harness egress) apply a per-vantage TLS profile varying cipher order and curve preferences; HARNESS_OPSEC_TLS_PROFILE carries it into sandboxed probes.",
		Code:    "internal/opsecprofile/tlsprofile.go; internal/h2transport/transport.go (ClientTLS); internal/opsecprofile/vantage.go (ToolEnv)",
	},
	{
		ID: "scan-rhythm", Kind: IndicatorTiming,
		Signal:  "Requests arrive in a fast, mechanically regular cadence (fixed intervals, nightly schedule, periodic token re-checks).",
		Default: "posture-defined",
		Control: "The containment governor scales intervals per posture and per vantage and picks a uniform, exponential, lognormal or bursty delay distribution to break cadence regularity, not just lower the rate.",
		Code:    "internal/governor/governor.go (Config.Distribution, jitter); internal/opsecprofile/vantage.go (VantagePacing); internal/opsecprofile/posture.go",
	},
}

// ToolScopeIndicators returns the inventory of every Tool-scope indicator the
// harness can emit, in stable order.
func ToolScopeIndicators() []ToolScopeIndicator {
	return append([]ToolScopeIndicator(nil), toolScopeIndicators...)
}
