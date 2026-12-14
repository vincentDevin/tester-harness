# Security assessment — Q1 external assessment

**Target:** example.com  
**Engagement:** #42  
**Status:** complete  
**Started:** 2026-03-14T09:00:00Z  
**Finished:** 2026-03-14T18:30:00Z  
**Generated:** 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Authorization

Testing was carried out under **Q1 penetration test authorization**, authorized by **Example Corp**.

| Field | Value |
|---|---|
| Document sha256 | `dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd` |
| Valid | 2026-03-01T00:00:00Z to 2026-03-31T00:00:00Z |
| Attested by | alice on 2026-02-28T09:00:00Z |
| Assurance | attested: a typed name, not a signature |

The authorization records the following scope, in the operator's words:

> External perimeter only. No social engineering.

**Authorization scope not machine-checked.** The authorization records no structured scope, so nothing checked the engagement's targets against what the client signed.

The digest above identifies the document as recorded. Verify it against the signed original.

## Exploit attempts

3 attempt(s): 1 succeeded, 0 only planned. Of those that did not succeed, **1 were stopped by controls** (a gate, an operator, the authorization, the exploit plan or the target's defences), **1 were execution noise** (the agent's input, the tooling, reachability, or nothing the harness could read), and 0 met a target that was not vulnerable.

| Attempt | Technique | Target | Outcome | Proof | Cause | Basis |
|---|---|---|---|---|---|---|
| #11 | `exploit/multi/http/upload_exec` | api.example.com | refused | — | policy | gate:out_of_scope |
| #12 | `exploit/multi/http/upload_exec` | api.example.com | inconclusive | — | target_unreachable | signature:refused |
| #13 | `exploit/multi/http/upload_exec` | api.example.com | succeeded | strong | — | — |

## Executive summary

_No narrative has been drafted for this section._

| Evidence grade | Findings |
|---|---|
| Verified | 1 |
| Correlated | 1 |
| Reported | 1 |
| Not established | 0 |

| Priority | Findings | What it asks for |
|---|---|---|
| ACT | 1 | remediate now |
| ATTEND | 0 | remediate ahead of the normal cycle; escalate |
| TRACK | 1 | remediate in the normal cycle; reassess if the signals change |

| Severity | Findings |
|---|---|
| CRITICAL | 1 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 1 |
| INFO | 0 |
| **Total** | **2** |

1 more finding(s) were fixed or set aside and are not counted above.

## Methodology

_No narrative has been drafted for this section._

## Scope

**In scope**

- Hostnames:
  - `api.example.com`
  - `example.com`

- Networks:
  - `10.0.0.0/24`

**Out of scope**

- WSTG-BUSL-09 — Excluded by the rules of engagement.

**In scope but not executed**

- WSTG-ATHN-07 — Credentials were not provisioned in time.
- WSTG-CRYP-04 — Target refused connections during the window.

## Findings

### 1. Unauthenticated RCE

| Field | Value |
|---|---|
| Priority | ACT |
| Severity | CRITICAL |
| Status | confirmed |
| Evidence grade | Verified |
| Asset | api.example.com |
| CVSS | 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| ATT&CK | T1190 |
| Due | 2026-04-01 |
| Finding ID | 2 |

**Priority.** act (policy default@2): exploitation proven, automatable yes, impact total, asset unknown (read as normal)

The upload endpoint executes uploaded files.

**Remediation.** Patch to 2.4.1 and restrict the management port.

Evidence:

- `nuclei` — tool run #7, captured 2026-03-14T11:00:00Z, sha256 `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- `curl` — tool run #9, captured 2026-03-14T11:05:00Z, sha256 `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`

Captured HTTP:

- `POST api.example.com/upload` → 201 — exchange #31, captured 2026-03-14T11:04:00Z, sha256 `cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`

Screenshots (images, which cannot be secret-masked; the files travel in the engagement package):

- sha256 `dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd`, 48213 bytes, captured 2026-03-14T11:06:00Z

### 2. Directory listing

| Field | Value |
|---|---|
| Priority | TRACK |
| Severity | LOW |
| Status | open |
| Evidence grade | Reported |
| Asset | example.com |
| Finding ID | 8 |

**Priority.** track (policy default@2): exploitation none, automatable no, impact partial, asset unknown (read as normal)

_No supporting evidence is attached to this finding._

### 3. Legacy TLS accepted

| Field | Value |
|---|---|
| Priority | not computed |
| Severity | MEDIUM |
| Status | accepted_risk |
| Evidence grade | Correlated |
| Asset | example.com |
| Finding ID | 5 |

**Accepted risk.** mTLS at the edge; retired next quarter.

Evidence:

- `nuclei` — tool run #7, captured 2026-03-14T11:00:00Z, sha256 `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`

## Evidence appendix

| Tool run | Tool | Captured | sha256 | Findings |
|---|---|---|---|---|
| 7 | nuclei | 2026-03-14T11:00:00Z | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | #2, #5 |
| 9 | curl | 2026-03-14T11:05:00Z | `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` | #2 |

