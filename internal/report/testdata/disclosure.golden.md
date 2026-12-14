# Security advisory — Q1 external assessment

**Target:** example.com  
**Engagement:** #42  
**Generated:** 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

This advisory covers 3 issue(s):

1. Unauthenticated RCE (CRITICAL)
2. Directory listing (LOW)
3. Legacy TLS accepted (MEDIUM)

## 1. Unauthenticated RCE

| Field | Value |
|---|---|
| Severity | CRITICAL |
| CVSS | 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | example-upload 2.4.0 (CVE-2026-0001) |
| Asset | api.example.com |
| Status | not established |

### Description

The upload endpoint executes uploaded files.

### Reproduction outline

- Tools: `nuclei` (tool run #7), `curl` (tool run #9)
- Request: `POST api.example.com/upload` → 201
- Proof: The response to the upload runs `id` and returns uid=33(www-data).

### Mitigation

Patch to 2.4.1 and restrict the management port.

## 2. Directory listing

| Field | Value |
|---|---|
| Severity | LOW |
| CVSS | not scored |
| Affected | not established |
| Asset | example.com |
| Status | open, evidence not established |

### Description

_No description was recorded._

### Reproduction outline

_Nothing in the record outlines how it was shown._

### Mitigation

_No mitigation was recorded._

## 3. Legacy TLS accepted

| Field | Value |
|---|---|
| Severity | MEDIUM |
| CVSS | not scored |
| Affected | not established |
| Asset | example.com |
| Status | accepted_risk |

### Description

_No description was recorded._

### Reproduction outline

- Tools: `nuclei` (tool run #7)

### Mitigation

_No mitigation was recorded._

## Timeline

| Date | Event |
|---|---|
| 2026-03-16 | Reported to the vendor |
| 2026-04-01 | Fix released in 2.4.1 |

## Credits

Found by the example.org security team.

