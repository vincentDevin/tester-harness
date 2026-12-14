# Unauthenticated RCE

**Program:** Example Corp (hackerone)  
**Asset:** `*.example.com` (wildcard, max severity critical), as the program lists it; the finding's target is `upload.example.com`  
**Severity:** critical, from the program's rubric, as the operator rated it: full compromise  
**CVSS:** 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`  
**Finding:** #2 of engagement #42, generated 2026-03-15T12:00:00Z

> All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, evidence, and scope — is read directly from the engagement record. No language model produced, altered, or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only model-drafted content, is marked as such, and is editable.

## Summary

The upload endpoint executes uploaded files.

## Steps to reproduce

1. Run `nuclei` with `{"target":"https://upload.example.com"}` (tool run #7).
2. Send `POST api.example.com/upload` → 201 (captured exchange #31).

**Proof.** The response to the upload runs `id` and returns uid=33(www-data).

## Impact

Anyone on the internet can run commands on the upload host.

## Suggested fix

Patch to 2.4.1 and restrict the management port.

## Before submitting

Nothing in the record stands in the way: the target is in the program's scope, the rating is the program's, and the issue was not recorded before.

