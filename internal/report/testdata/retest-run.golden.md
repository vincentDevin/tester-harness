# Remediation verification — Q1 external assessment

**Target:** example.com  
**Engagement:** #42  
**Status:** complete  
**Started:** 2026-03-14T09:00:00Z  
**Finished:** 2026-03-14T18:30:00Z  
**Generated:** 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Authorization

**No signed client authorization is recorded for this engagement.** This report should not be treated as evidence of authorized testing.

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

## Remediation verification

This assessment is compared against baseline engagement #17 (Q4 external assessment), completed 2026-01-10T17:00:00Z. Retest run #4 re-ran each baseline finding's recorded confirming check (run finished 2026-03-14T18:00:00Z). A finding is fixed only when the target answered and its check no longer held.

| Outcome | Findings |
|---|---|
| Fixed (verified: the target answered, the check no longer held) | 1 |
| Still vulnerable | 0 |
| **Regressed** (recorded as remediated, the check held again) | **1** |
| Inconclusive (the target did not answer, or a step failed) | 1 |
| Refused (a gate or the operator stopped the check) | 0 |
| Not retestable (no recorded check: retest manually) | 0 |
| New since baseline | 0 |

> 1 finding(s) were recorded as remediated but are still present. These are listed below with a REGRESSED retest status and warrant attention before any further sign-off.

> 1 finding(s) were shown neither fixed nor still vulnerable. This report is not a clean bill of health for them: each is listed below with the reason.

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
| Retest | REGRESSED — was recorded as remediated, but is still present |
| Retest detail | the fix no longer holds: output contains "uid=0(root)" |
| Retest ran | `exec-31`, `exec-32` |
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
| Retest | FIXED — verified no longer present: the target answered and the check no longer held |
| Retest detail | the target answered and the predicate no longer holds |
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
| Retest | INCONCLUSIVE — the check could not show it either way |
| Retest detail | the target did not answer, so the check proves nothing |
| Finding ID | 5 |

**Accepted risk.** mTLS at the edge; retired next quarter.

Evidence:

- `nuclei` — tool run #7, captured 2026-03-14T11:00:00Z, sha256 `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`

## Evidence appendix

| Tool run | Tool | Captured | sha256 | Findings |
|---|---|---|---|---|
| 7 | nuclei | 2026-03-14T11:00:00Z | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | #2, #5 |
| 9 | curl | 2026-03-14T11:05:00Z | `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` | #2 |

