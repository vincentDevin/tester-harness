# Security assessment — Q1 web assessment

**Target:** app.example.com  
**Engagement:** #1  
**Status:** in_progress  
**Started:** <TIME>  
**Generated:** <TIME>

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Authorization

**No signed client authorization is recorded for this engagement.** This report should not be treated as evidence of authorized testing.

## Activity by agent

Each agent acts under its own client key; the model and prompt version are as the operator declared them.

| Client key | Model / prompt (declared) | Sessions | Tool calls | Refusals | Findings | Attempts | First seen | Last seen |
|---|---|---|---|---|---|---|---|---|
| *shared admin token or local stdio: not attributable to a client key* | — | 0 | 0 | 0 | 1 | 0 | — | — |

## Executive summary

_No narrative has been drafted for this section._

| Evidence grade | Findings |
|---|---|
| Verified | 0 |
| Correlated | 0 |
| Reported | 1 |
| Not established | 0 |

| Priority | Findings | What it asks for |
|---|---|---|
| ACT | 0 | remediate now |
| ATTEND | 0 | remediate ahead of the normal cycle; escalate |
| TRACK | 0 | remediate in the normal cycle; reassess if the signals change |
| not computed | 1 | no priority decision is stored for them |

| Severity | Findings |
|---|---|
| CRITICAL | 1 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |
| **Total** | **1** |

## Methodology

_No narrative has been drafted for this section._

## Scope

**In scope**

- Hostnames:
  - `api.example.com`
  - `app.example.com`

**Out of scope**

- WSTG-BUSL-09 — Business-logic testing excluded by the rules of engagement.

**In scope but not executed**

- None; every in-scope test recorded as planned was executed.

## Hosts & services

Discovery recorded no hosts.

**Not tied to a host:** finding #1 Unauthenticated remote code execution in upload handler. The targets they were recorded against name no host discovery found.

## Findings

### 1. Unauthenticated remote code execution in upload handler

| Field | Value |
|---|---|
| Priority | not computed |
| Severity | CRITICAL |
| Status | open |
| Evidence grade | Reported |
| Asset | https://api.example.com/upload |
| ATT&CK | T1190 |
| Finding ID | 1 |

The upload endpoint executes uploaded files.

**Impact.** Full application compromise.

**Proof.** Uploading a .php payload and requesting it returned the command output.

**Remediation.** Reject executable content types and store uploads outside the web root.

Evidence:

- `nuclei` — tool run #1, captured <TIME>, sha256 `cdac2331bffd287aa72d1c27735f65dbea5afb1caaa9a73a61671d8164659892`
- `httpx` — tool run #2, captured <TIME>, sha256 `e645a45c1c575ca9e5f9feba54d5d1835c61b4a853c2d96fea7e5e5c3fe61fea`

## Evidence appendix

| Tool run | Tool | Captured | sha256 | Findings |
|---|---|---|---|---|
| 1 | nuclei | <TIME> | `cdac2331bffd287aa72d1c27735f65dbea5afb1caaa9a73a61671d8164659892` | #1 |
| 2 | httpx | <TIME> | `e645a45c1c575ca9e5f9feba54d5d1835c61b4a853c2d96fea7e5e5c3fe61fea` | #1 |

