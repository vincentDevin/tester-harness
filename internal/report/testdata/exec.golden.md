# Security assessment — Q1 external assessment

**Target:** example.com  
**Engagement:** #42  
**Status:** complete  
**Started:** 2026-03-14T09:00:00Z  
**Finished:** 2026-03-14T18:30:00Z  
**Generated:** 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Authorization

Testing was carried out under **Q1 external test**, authorized by **Example Corp**, signed by alice on 2026-03-01 (operator signature verified).

## Executive summary

One issue needs action now.

_Narrative drafted by a language model and reviewed by a human._

Findings still open or confirmed, by priority:

| Priority | Findings | What it asks for |
|---|---|---|
| ACT | 1 | remediate now |
| ATTEND | 0 | remediate ahead of the normal cycle; escalate |
| TRACK | 1 | remediate in the normal cycle; reassess if the signals change |
| not computed | 1 | no priority decision is stored for them |

## Act now

### 1. Unauthenticated RCE

The upload endpoint executes uploaded files.

**Where.** api.example.com, severity CRITICAL.

**Why now.** act (policy default@2): exploitation proven, automatable yes, impact total, asset unknown (read as normal)

**Fix.** Patch to 2.4.1 and restrict the management port.

**Owner.** Web team, due 2026-04-01.

## Verified fixed

- Default admin password (admin.example.com), verified by a retest on 2026-03-20

1 claimed fix(es) have not been verified by a retest, so they are not counted as fixed.

## What remains

- **Directory listing** (example.com): track (policy default@2): exploitation none, automatable no, impact partial, asset unknown (read as normal)
- **Verbose server banner** (example.com): priority not computed

## Conclusion

Fix the upload endpoint first.

_Narrative drafted by a language model and reviewed by a human._

