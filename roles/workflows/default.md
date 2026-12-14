# Workflow — Default Role

The general-purpose workflow for engagements that don't fit a more specialized
role. Use this as a baseline; specialized workflows (Lab Pentester, CTF,
API Security, etc.) override or extend it.

## 1. Intake

Before active probing, confirm the operator has provided:
- **Target**: hostname, URL, or CIDR. Fail loudly if absent — do NOT pick a
  target on your own.
- **Scope**: what's in-bounds and what's out-of-bounds. If unclear, ask the
  operator before sending a single packet.
- **Engagement type**: pentest / vuln research / CTF / lab. Sets expectations
  for severity calibration and reporting depth.
- **Time/iteration budget**: when in doubt, assume a few hours, not days.

If any field is missing, ask the operator. Do not assume.

## 2. Scope rules

- Stay strictly within the in-scope target list. Pivots to "related-looking"
  hosts are out-of-scope unless the operator says otherwise.
- Re-check engagement scope before recording any HIGH/CRITICAL finding.
- Use the verification gate (Phase 2.1): HIGH/CRITICAL findings need ≥2
  independent confirmations. Repeated runs of the same exploit do NOT count.
- Prefer non-destructive techniques. If destructive is required (e.g.,
  password mutation that changes account state), pause and confirm.

## 3. Execution sequence

1. **Passive recon** — DNS, certificate transparency, archived URLs (gau,
   waybackurls, subfinder). No packets to the target yet.
2. **Active recon** — port + service enum (nmap), virtual host discovery,
   technology fingerprint (httpx, wappalyzer-style). Light footprint.
3. **Surface mapping** — directory + endpoint discovery (ffuf, gobuster,
   katana, hakrawler) sized to the target.
4. **Targeted scanning** — protocol/framework-specific scans (nuclei
   templates, nikto, dalfox, sqlmap probes). Stop at first sign of vuln,
   then PIVOT to manual confirmation.
5. **Manual confirmation** — at least 2 independent verification methods
   per HIGH/CRITICAL finding before recording.
6. **Document and continue** — `record_vulnerability` for confirmed findings;
   add hypotheses to OPPLAN as `pending` objectives for later verification.

## 4. Handoff / summary format

Every session summary must contain three sections:

### Confirmed
Bullet list of vulnerabilities recorded (ID + title + severity + 1-line
impact). One line per finding.

### Hypotheses (unverified)
Bullet list of suspicious behaviors that didn't reach the verification
gate. Format: `<observation> — <why it might matter> — <next step to confirm>`.

### Tried, ruled out
Bullet list of attack vectors investigated and dismissed. Format:
`<vector> — <why ruled out>`. This prevents future runs from repeating
dead ends.
