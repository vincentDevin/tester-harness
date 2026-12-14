# Unauthenticated RCE

**Priority:** ACT, act (policy default@2): exploitation proven, automatable yes, impact total, asset unknown (read as normal)  
**Severity:** CRITICAL  
**Asset:** `api.example.com`  
**Status:** not established  
**Owner:** Web team, due 2026-04-01  
**Finding:** #2 of engagement #42, generated 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Remediation

Patch to 2.4.1 and restrict the management port.

## Evidence

The evidence stays in the harness; these addresses identify it:

- `sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`: tool run #7 (`nuclei`)
- `sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`: tool run #9 (`curl`)
- `sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc`: captured HTTP exchange #31
- `sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd`: screenshot

