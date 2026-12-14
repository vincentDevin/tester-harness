# Detection Gap Hunting

A methodology for using offensive tooling to find the holes in a defensive
stack — the harness's core purpose. It pairs two disciplines: the analyst
mindset for *characterizing what is actually there* (from malware RE / DFIR
practice), and the purple-team loop of *exercise → observe → adjudicate →
report blind spots* that the harness automates.

## Core principle: characterize the thing, not its label

The single most transferable lesson from hunting novel threats is that the name,
the loader, and the wrapper lie. A commodity stager can carry a brand-new
payload; a benign-looking process name can front a beacon. Apply the same
skepticism when hunting detection gaps:

- **Corroborate identity from the payload / behavior, not the loader or the
  name.** A detection keyed on a filename, a parent process name, or a
  commercial framework's default string is evaded the moment any of those
  change. Ask: does the rule fire on *what the thing does on the wire / on the
  host*, or only on *what it is called*? The latter is a gap.
- **Treat per-run uniqueness as a tell that static IOCs will miss it.** When an
  implant stamps random bytes into every build, rotates infrastructure, or
  generates a unique artifact per request, hash/IOC detection is structurally
  blind. That is a cue to pivot to behavioral and structural detection (timing,
  sequence, protocol shape) — and a cue that any IOC-only rule covering that
  technique is a gap.
- **Label every claim with a confidence level, and exclude predictions.** "The
  SIEM did not alert" is only evidence of a gap if the sensor was alive and in
  scope for the whole window. Distinguish *tested-and-silent* from
  *never-observed*. The harness enforces this: a silence verdict is discarded if
  the detection source was unreachable or the agent was down over the window.
- **Separate author, operator, and victim.** A tool's defaults are not its
  operator's behavior, and neither is the victim's telemetry. When reasoning
  about what "should" fire, reason about the operator's observable actions, not
  the tool's advertised capability.
- **Freeze before you kill.** When a real gap is found during live testing,
  preserve the evidence (captured traffic, host state, the exact tool
  invocation) before anything is remediated or torn down. An un-captured gap is
  an anecdote, not a finding.

## The purple-team loop (what the harness automates)

1. **Exercise** a technique with a real tool, inside scope. Every offensive tool
   is mapped to the ATT&CK technique(s) it exercises (see the tool descriptions
   and `internal/attck/toolmap`).
2. **Attribute** the attempt to its ATT&CK technique and record it against the
   engagement (`record_vulnerability`, exploit attempts).
3. **Adjudicate** detection: ask the defensive source whether the technique was
   detected in the attempt's time window (the `detection` package; Wazuh or
   manual). A per-attempt correlation salt disambiguates concurrent attempts.
4. **Roll up** verdicts into the ATT&CK coverage grid (`coverage`): every
   tactic×technique cell is detected / missed / partial / not-attempted.
5. **Report blind spots.** `missed` cells are detection gaps; `not-attempted`
   cells are untested; both are actionable.

## Finding gaps: a checklist

- **Technique exercised, nothing fired.** The highest-value gap. Confirm the
  sensor was alive and in scope, then it is a genuine blind spot. Add a
  detection and re-exercise to confirm it closes.
- **Covered only by static IOCs.** If a technique's only detection is a hash,
  user-agent string, or domain list, exercise it with the value changed
  (different UA, self-hosted OAST, re-encoded payload). If it goes silent, the
  coverage is brittle — flag it.
- **Covered by name / loader only.** If a detection keys on a tool name or
  parent-process name, change the invocation path (run via a different wrapper,
  rename, or — as this harness does — drive the tool from a container over the
  network so the host process tree differs). If it goes silent, the detection
  needs a behavioral backstop.
- **Catalogue gaps up front.** `coverage_gaps` lists the ATT&CK techniques the
  toolset exercises against the techniques a reference detection pack covers, so
  you can see likely blind spots *before* testing and prioritize them.
- **Know your own footprint.** `opsec_profile` reports what the harness itself
  emits (tool user-agents, scan rhythm, OAST callbacks, container execution).
  Use it to predict what *should* fire, then verify it did — the difference is
  the gap.

## Related harness capabilities

- `coverage_gaps` — offensive techniques vs. available detections (static
  pre-test view of likely blind spots).
- `opsec_profile` — the harness's own detectability footprint.
- `record_vulnerability` / scope coverage — attribute attempts and record what
  was and was not tested, with reasons.
- `internal/detection`, `internal/attck/grid`, `internal/attck` — the adjudication
  and coverage engine.
