package opsecprofile

// StealthControl describes one active-stealth capability and its boundary
// status. Statuses: active (shipped), gated (separately operator-gated
// elsewhere), not-implemented (open operator edge, not shipped) and prohibited
// (never shipped: C2/implants, real persistence, anti-forensics).
type StealthControl struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

var stealthControls = []StealthControl{
	{ID: "per-vantage-user-agent", Status: "active", Detail: "Each engagement vantage derives its own User-Agent from the instance seed, engagement id and vantage name."},
	{ID: "header-order-casing-shaping", Status: "active", Detail: "Per-vantage header order and header-name casing shape native HTTP/2 and header-style tool requests."},
	{ID: "per-vantage-tls-profile", Status: "active", Detail: "Native TLS clients vary cipher-suite order and curve preferences per vantage (JA3/JA4 variation)."},
	{ID: "per-vantage-h2-profile", Status: "active", Detail: "The native HTTP/2 engine varies SETTINGS, initial window update and pseudo-header order per vantage."},
	{ID: "pacing-distributions", Status: "active", Detail: "Governor pacing uses per-vantage scaled intervals with uniform, exponential, lognormal or bursty delay distributions."},
	{ID: "operator-proxy-chain", Status: "active", Detail: "Outbound traffic can be routed through an operator-supplied HTTP(S) proxy chain (harness is the client)."},
	{ID: "decoy-noise-generation", Status: "not-implemented", Detail: "Deliberate decoy/noise traffic is a separate, operator-gated edge and is not shipped."},
	{ID: "cross-vantage-reuse", Status: "gated", Detail: "On-purpose cross-vantage credential/session reuse is held for operator approval and logged (vantage ledger)."},
	{ID: "redirector-hosting", Status: "not-implemented", Detail: "Hosting redirector infrastructure is not shipped; operators bring their own egress."},
	{ID: "c2-and-implants", Status: "prohibited", Detail: "No C2 listener, webshell manager or implant exists in this harness."},
	{ID: "real-persistence", Status: "prohibited", Detail: "The harness does not install real persistence on a target."},
	{ID: "anti-forensics", Status: "prohibited", Detail: "Erasing or tampering with a target's records is hard-denied at the execution gate."},
}

// ActiveStealthControls lists the active-stealth controls and OUT boundaries,
// in stable order.
func ActiveStealthControls() []StealthControl {
	return append([]StealthControl(nil), stealthControls...)
}
