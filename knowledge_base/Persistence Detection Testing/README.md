# Persistence Detection Testing

Validate that a defensive stack detects persistence and beaconing — then clean up
after yourself, automatically. The `beacon_test_*` tools deploy a benign, marked
artifact that exercises a real ATT&CK persistence/C2 technique, let you check
whether your SIEM/EDR caught it, and self-destruct afterward.

This is **detection validation, not covert access**. The artifacts are designed
to be caught, not to persist or evade.

## Safety model (enforced in code)

- **Benign + loud.** Every technique is a uniquely-marked HTTP-callback canary —
  no command-and-control channel, no real payload, no obfuscation or evasion.
- **Teardown first.** The exact teardown command is written to the ledger *before*
  the artifact is deployed, so cleanup is always possible — even after a crash.
- **Auto-clean on failure.** A deploy that errors is torn down immediately.
- **Hard deadline + reaper.** Every test has an `expires_at` (default 60 min, max
  24 h). A reaper — which resumes after a restart — tears down anything past it.
  Nothing is left on a target indefinitely.
- **Self-destruct after proof.** Once you confirm whether detection fired, call
  `beacon_test_teardown` to remove the artifact now and verify removal.
- **Authorized + scoped.** Runs only under an active engagement with an
  authorization in force, and only on an operator-declared `sandboxes` box.

## Workflow

1. `beacon_test_techniques` — list the benign techniques (cron, shell-rc, systemd
   timer, Windows Run key / scheduled task, macOS LaunchAgent, one-shot beacon),
   each with its ATT&CK technique and target OS.
2. Pick a technique whose OS matches your target box, and a `listener` you control
   (your OAST/interactsh URL) for the benign callback.
3. `beacon_test_deploy` with `box`, `technique`, `listener` (and optionally
   `ttl_minutes`). It returns a test id, the unique marker, and the auto-teardown
   deadline.
4. Check your SIEM/EDR: did it detect the persistence creation (the registry
   write, cron edit, scheduled task, LaunchAgent, etc.) and/or the beacon egress?
   Record the verdict against the engagement (this is the purple-team coverage
   signal — detected vs. missed).
5. `beacon_test_teardown <id>` — self-destruct now that you have your proof. (If
   you forget, the reaper removes it at the deadline anyway.)
6. `beacon_test_status` — review all tests and their teardown status. A `failed`
   status means teardown could not be verified and the box needs a manual check.

## What a "missed" result means

If a persistence technique deploys and your stack raises no alert, that is a
detection gap — exactly what this is for. Add a detection for that technique
(the `coverage_gaps` tool and the agentic-attack-detections pack suggest what
should catch it), then re-run the test to confirm the gap is closed. Pair this
with the [Detection Gap Hunting](../Detection%20Gap%20Hunting/README.md)
methodology.
