# Bug Bounty Engagement Discipline

Reusable, program-agnostic discipline for authorized bug-bounty and pentest work
with the harness. Program-specific scope and rules live in the engagement's role
(e.g. the "X Bug Bounty" role); this entry is the methodology that applies to
every engagement. Much of it is enforced by the harness itself — the notes below
say where.

## Stay in scope (the harness enforces this)

- Start every engagement with `start_engagement` and a concrete `scope`
  (CIDRs, hostnames, URL globs). The rules-of-engagement gate then checks every
  tool invocation against it and **fails closed** when no allow-list is declared.
- Scope enforcement now also covers the free-form `exec` tool: under an active
  engagement scope, every target in a shell command is checked, and commands
  that hide their target behind shell/command substitution are rejected. Pass
  literal in-scope targets.
- Record what you deliberately did **not** test, and why (`record_scope_coverage`
  with `not_run` / `out_of_scope`). An unexplained gap is indistinguishable from
  an oversight; the report distinguishes "tested, found nothing" from "never
  tested."

## Proof strength (the harness enforces this)

A finding is only as good as its evidence. `record_vulnerability` enforces a
verification gate: **high/critical findings require at least two independent
confirmations**, each with a distinct method and concrete evidence. Repeating
the same exploit twice is not independent — use a different attack vector, a
different tool, or a different evidence type (e.g. time-based blind + direct
readback).

- **State the proof basis.** Was the impact executed live, executed in a lab, or
  argued statically? Say which. Provide request/response excerpts or command
  output, not assertions.
- **Measure impact, do not assert it.** "3 of 20 payloads returned another
  tenant's rows" beats "IDOR confirmed." Quantify.
- **Only justify a CVSS metric you can show.** Omit the vector rather than guess;
  the tool asks you to justify every metric from observed evidence.

## Argue the opposite before you report (adversarial gate)

Before recording a finding, spend one honest pass trying to disprove it:

- **Reachability** — is the vulnerable path actually reachable by an
  unprivileged attacker, or only with privileges you already hold?
- **Preconditions** — does it need a config or state the target will not have?
- **Downstream controls** — does a WAF, CSP, or framework default neutralize it?
- **Scope** — is the affected asset in scope, and is the bug class in scope?
- **Simpler explanation** — is the "vuln" just intended behavior, a honeypot, or
  your own test data?

If it survives that pass, report it. If it does not, downgrade or drop it.

## Low and slow (pace to the program's rules)

- **Set rate limits in the engagement scope.** The scope supports a per-minute
  cap and per-tool caps; the harness enforces them and intersects them with the
  sandbox's own limits (the stricter wins). For bounty work, set a conservative
  `rate_limits` rather than relying on defaults.
- **No retry storms, no load testing, no DoS.** Many programs disqualify (and
  sanction) availability impact. Back off on `429` / `503` and honor
  `Retry-After` instead of hammering.
- **No unverified mass scanning against production.** Programs routinely reject
  "reports from automated tools without verifying them." Scan to find
  candidates; verify manually before reporting.

## Authorization

- Only act within the program's written scope and terms. Authentication uses
  only credentials the operator provided; never create accounts or sign in to a
  third-party identity provider on the target's behalf.
- Record the engagement's authorization so the report can evidence it.

## Related harness capabilities

- `start_engagement` / scope — the RoE gate (scope, deny, time windows, rate
  limits, approvals, dry-run).
- `record_vulnerability` — the proof-strength verification gate.
- `record_scope_coverage` — what was and was not tested, with reasons.
- See also: [Detection Gap Hunting](../Detection%20Gap%20Hunting/README.md).
