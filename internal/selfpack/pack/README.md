# tester-harness self-detection signatures

These are tester-harness's **own** detection signatures: rules a blue team can
load to detect the harness itself during an authorized engagement. They are the
project's "detectable by design" statement.

- **Generated, not hand-written.** Each rule is rendered from the harness's
  opsec profile (`internal/opsecprofile`) — the same machine-readable footprint
  the binary carries. A test (`TestOwnPackDoesNotDrift`) re-renders and compares
  this directory, so a published signature cannot drift from the binary.
- **Tested.** Every rule parses and compiles under the harness's Sigma-subset
  evaluator, fires on a positive fixture and stays quiet on a near miss.
- **Generic.** These describe tester-harness's own behaviour only; they name no
  target, lab or operator and carry no third-party rule content.

`sigma/` holds the Sigma rules. The pack is also served, embedded in the
binary, at `GET /api/detections/self`.

Provided under the tester-harness project licence.
