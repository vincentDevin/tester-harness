# Accountability

This is the accountable autonomous security tooling baseline of **tester-harness**:
the properties the harness actually enforces for every engagement, each with a
pointer to the code that enforces it and the tests that hold the line. The
harness is an MCP toolserver, not an agent: a client harness reasons and asks
for tools, and every call runs under the recorded authority of the engagement
it is bound to.

No clause here is aspirational. A property is listed only when it is enforced
in shipped code and covered by tests; the code is the source of truth, not this
document. The enforcement does not depend on the client agent behaving well:
scope, authorization, Rules of Engagement, approvals, redaction, egress,
sandboxing and the audit chain are enforced server-side, outside the model's
reach.

Conventions: **Enforced by** names the packages and entry points that implement
the property; **Tested by** names the tests that pin it. The same properties
are reported at runtime by `GET /api/accountability/floor`, which is read-only
and has no configuration path that disables a component.

Paths are relative to the repository root. Clause numbers are stable identifiers: a new clause takes the next number in its topic's section.

Two roles appear throughout. The **operator** is a person who authorizes and decides, using the admin console or API. The **agent** is the autonomous client that drives tools over MCP.

---

## Authorization

### 1. Testing stays inside a recorded client authorization
- A client authorization is recorded with the digest of the signed document, and signed with an operator key or attested by name (clause 3).
- When it carries a **structured scope**:
  - an engagement's scope must stay inside it to be attached;
  - an RoE's scope must stay inside it to be signed, and the console flags an entry outside it before anyone signs;
  - **every call** is checked against that scope and the authorization's `valid_until` at the gate, including the forced binding of an exploit run.
- `REQUIRE_AUTHORIZATION` refuses to sign an RoE until an authorization with a structured scope is attached.
- An authorization recorded without a structured scope is shown as *not machine-checked*. It can take one later, signed or attested.

**Enforced by:** `internal/sandbox/within.go`, `internal/sandbox/authorization.go` (rules `out_of_authorization`, `authorization_expired`), `internal/database/postgres/authorization_fit.go`, `internal/execgate/executor.go`.
**Tested by:**
- `FuzzWithin`, `TestScopeUnderAuthorization`, `TestEgressUnderAuthorization` (`internal/sandbox`);
- `TestAttachRefusesAnAuthorizationTheScopeReachesOutside`, `TestRoEFitFlagsScopeOutsideTheAuthorization`, `TestAuthorizationScopeOnUpload`, `TestAuthorizationLateScopeRequiresSignature` (`internal/httpapi`);
- `TestForcedApprovalKeepsTheAuthorizationBound` (`internal/builtin`).

## Rules of Engagement

### 2. Nothing active runs until an operator signs the Rules of Engagement
- With `REQUIRE_ROE`, an engagement starts **planned**. Until its RoE is signed it runs only passive recon, local and control-plane tools, and refuses the rest with `roe_unsigned`.
- **Signing freezes the document under a content hash.** Everything in it is covered by that hash and by the operator's signature: scope, tool rules, opsec posture, asset classes, campaign, exploit plan, permitted dangerous classes, deviation policy, approvals policy and evidence capture.
- **Agents propose, operators sign.** `propose_roe` drafts; no MCP tool can put an RoE in force.

**Enforced by:** `internal/roe/roe.go`, `internal/database/postgres/roe_documents.go`, `internal/signoff/signoff.go`, `internal/execgate` (the planned-engagement gate).
**Tested by:** `TestReadyToSign` (`internal/roe`); `TestRoESignActivatesAndApplies`, `TestRoESignRefusals`, `TestRoEPrepareSignoffRefusals` (`internal/database/postgres`); `TestRoEFromPlanToSignOff` (`internal/builtin`); `TestPlannedEngagementGate` (`internal/execgate`).

### 19. Evidence is captured only where the signed RoE says so
- Recording a target's HTTP exchanges, and screenshots of its pages, is a clause of the signed RoE (`evidence: {http_capture, screenshots}`), not a switch. Turning either on or off is a new RoE version, signed.
- HTTP capture runs in the engagement's egress gateway only when the bound RoE asks for it. The exchanges become evidence by content address, with credentials masked.
- A screenshot the RoE doesn't allow is refused; one it allows is kept as evidence and indexed to its finding.

**Enforced by:** `internal/roe` (the `evidence` clause), `internal/sandbox` (capture through the gateway), `internal/serve/capture_ingest.go`, `internal/builtin/screenshot_tools.go`.
**Tested by:** `TestEvidenceClause` (`internal/roe`); `TestManagerCapturePointsTheSandboxAtItsGateway`, `TestManagerWithoutCaptureIsUnchanged` (`internal/sandbox`); `TestEngagementBindStateCarriesHTTPCapture` (`internal/database/postgres`); `TestCaptureScreenshotRefusals`, `TestCaptureScreenshotIndexesTheFinding` (`internal/builtin`).

## Operator identity and sign-offs

### 3. A sign-off is a signature by an enrolled operator key, or is labelled "attested"
- An operator's key is enrolled only with **proof of possession**: the key signs a statement that names it and the operator. The proof is kept, so the binding can be checked offline (clause 17).
- A key can be revoked, or marked **compromised since** a time. Signatures it made after that time no longer verify.
- Statements are canonical JSON in DSSE envelopes, signed with Ed25519. The server prepares every statement, and clients (`harness-signoff`, or the console's browser keys) sign exactly the bytes they were given.
- A browser-held key is non-extractable.
- Wherever a sign-off is shown, its **assurance** is stated: `signed` (with which key) or `attested` (a typed name, no signature).
- A signed change is refused only for what the signature gets wrong: an unknown or revoked key, a statement that doesn't match, an anchor that doesn't hold. A database failure while it is checked is reported as a failure, never as the operator's signature being refused.

**Enforced by:** `internal/attest/attest.go`, `internal/database/postgres/operators.go`, `internal/database/postgres/signoff_core.go`, `internal/httpapi/operators.go`, `cmd/harness-signoff`, `internal/webui/dist/js/signing.js`.
**Tested by:**
- `TestVerifyRejectsTampering`, `TestEnrolStatementIsCanonicalAndNamesTheKey` (`internal/attest`);
- `TestOperatorEnrolmentNeedsProofOfPossession`, `TestOperatorEnrolmentProofIsBound`, `TestOperatorKeyPrepareEnrolsWhatItPrepares` (`internal/httpapi`);
- the sign-off fail-each-statement tests in `internal/database/postgres/signoffs_faults_pg_test.go`;
- `TestKeygenAndEnrolProof` (`cmd/harness-signoff`);
- `TestConsoleEnrolsABrowserKey` (`internal/webui`, build tag `browser`).

### 4. Every stored sign-off can be re-verified from the database alone
- Verification re-checks the statement's digest, the envelope, the signature, and the key's state when it signed.
- It also checks the stored record, the subject recomputed from what was approved (the RoE content, the authorization document and scope, the approval, the checkpoint question and answer, the triage move, the terminal line sent), and the sign-off's anchor in the audit chain.
- `GET /api/audit/verify` reports every sign-off that fails, and which checks failed, and summarises the sign-offs' anchors in the chain.

**Enforced by:** `internal/database/postgres/signoff_verify.go`, `internal/subject`.
**Tested by:** `TestSignoffInsertGetReplay`, `TestApprovalSignedDecisionReplayTamper`, `TestCheckpointSignedAnswer`, `TestTerminalSendRecorded`, `TestVerifyAllSummarisesAnchors` (`internal/database/postgres`); `TestDigestsMatchAnIndependentImplementation` (`internal/subject`).

## Approvals

### 5. Held actions wait for an operator, and every request and decision is recorded
- An action a rule says to ask about is held through **one request path**.
- The request and its decision are both recorded in the hash-chained activity log (clause 13).
- An unanswered request **expires into a refusal, never an approval**.
- A decision can be signed (clause 3).

**Enforced by:** `internal/execgate/operator_approval.go`, `internal/database/postgres/approvals.go`, `internal/database/postgres/approval_signoff.go`.
**Tested by:** `TestOperatorApprovalRequest`, `TestOperatorApprovalTimeoutResolution` (`internal/execgate`); `TestApprovalPastItsDeadlineExpiresOnce` (`internal/database/postgres`); `TestApprovalsAreSealedInTheActivityLog` (`internal/serve`).

### 6. The agent is not the authorizer
- The admin API (deciding, signing, answering, holding, declaring asset classes, managing operators, sending to an engagement's terminal) accepts **only the admin token**. An agent's key is refused.
- The agent's tool surface carries **no** tool that decides, signs, answers a checkpoint, sets an asset class, or manages operators or keys. A guard test fails the build if one appears.

**Enforced by:** `cmd/harness/main.go` (`bearerAuth`), `internal/mcp` (the tool-surface guard).
**Tested by:** `TestBearerAuthGatesAPI` (`cmd/harness`); `TestNoOperatorIdentityToolSurface` (`internal/mcp`); `TestAgentSeesButCannotSetAssetClasses` (`internal/builtin`).

### 7. Separation of duties and quorum, when the signed RoE asks for them
- The RoE's `approvals` clause can require that held high-risk actions (or all of them):
  - are decided only by **signed** decisions;
  - are **never** decided by the operator who signed the RoE;
  - are approved by **N distinct operators**, where any denial denies.
- When the held action is an **operator's own** signed action (a line sent to the terminal, clause 18), the operator who sent it may not decide it either. Such a policy refuses to hold an unsigned operator action, because its sender would be unknown.
- Each operator's decision is its own signed record.
- Signing refuses a clause that no enrolled operators could meet.
- The check **fails closed**: an unsigned decision on a request that separates duties is refused even when the read that shows the request's policy fails.

**Enforced by:** `internal/database/postgres/approval_policy.go`, `internal/database/postgres/approvals.go`, `internal/database/postgres/approval_signoff.go`.
**Tested by:** `TestApprovalSeparationOfDuties`, `TestApprovalQuorum`, `TestApprovalSenderMayNotDecide`, `TestRoeApprovalTypedDecisionFaults` (`internal/database/postgres`).

## Operator control

### 8. The operator can hold, release or abort an engagement at any time
- A **held** engagement runs nothing that reaches the target; reading and planning continue.
- A hold applies at once to every session bound to the engagement.
- **Abort** ends the engagement for good.

**Enforced by:** `internal/control/control.go`, `internal/database/postgres/engagements.go` (`BindState`), `internal/sandbox`.
**Tested by:** `TestControllerHoldReleaseAbort` (`internal/control`); `TestEngagementHoldReleaseAbort` (`internal/database/postgres`); `TestBindToHold` (`internal/sandbox`).

### 9. The agent can stop and ask; only an operator answers
- `ask_operator` raises a question or a checkpoint, with the agent's snapshot of where things stand, and returns at once.
- A **blocking** checkpoint holds the engagement until it is answered or withdrawn.
- Only the operator answers, over the admin API. A **signed** answer binds the exact question shown and the exact answer given.
- The answer event carries a digest of the answer, not its text.

**Enforced by:** `internal/database/postgres/checkpoints.go`, `internal/database/postgres/checkpoint_signoff.go`, `internal/builtin/checkpoint_tools.go`.
**Tested by:** `TestCheckpointTools` (`internal/builtin`); `TestCheckpointAnswer`, `TestCheckpointSignedAnswer` (`internal/database/postgres`); `TestCheckpointSignedAnswerAPI` (`internal/httpapi`); `TestConsoleAnswersACheckpoint` (`internal/webui`, build tag `browser`).

### 18. The operator's own commands go through the agent's gate
- An operator can type a command line into one of the engagement's tmux sessions. It runs `tmux-send` through the **same gate** as the agent's call: scope, intercept rules, the hold, and a planned engagement's unsigned RoE refuse it alike, naming the rule.
- The send is recorded **before** it runs (`operator_terminal_command`: the session, the masked line, its digest, who sent it). A send whose record can't be written does not run. Once it runs, it is recorded like any tool call, under the `operator` source.
- With `REQUIRE_OPERATOR_SIGNATURE` it must be signed (sign-off kind `terminal_send`), and a signature is good for one send. A held send waits for approval like the agent's, and its sender may not decide it under separation of duties (clause 7).
- Watching a session only reads: it never starts a sandbox, and a pane is read only while someone watches it.

**Enforced by:** `internal/httpapi/terminal_send.go`, `internal/mcp/gateway.go` (`CallToolAsOperator`), `internal/database/postgres/terminal_sends.go`, `internal/execgate/operator_approval.go` (`WithRequester`), `internal/terminal`.
**Tested by:** `TestOperatorTerminalSend` (`internal/serve`); `TestTerminalSendRoute`, `TestTerminalSendSigned` (`internal/httpapi`); `TestTerminalSendRecorded`, `TestApprovalSenderMayNotDecide` (`internal/database/postgres`); `TestWatchSharesOnePoller` (`internal/terminal`); `TestConsoleWatchesATerminal` (`internal/webui`, build tag `browser`).

## The plan, and going off it

### 10. The signed plan bounds exploitation
- When the RoE has an `exploits` clause, `run_exploit` runs only the **planned** catalogue modules.
- Each module has its attempt cap. Attempts are counted per engagement and technique **across RoE versions**, so re-signing doesn't reset a cap.
- A dry run never counts.
- The RoE's `campaign` clause records the planned ATT&CK techniques, and coverage reports planned against exercised.

**Enforced by:** `internal/builtin/exploit_tools.go` (`checkExploitPlan`), `internal/database/postgres/roe_documents.go`.
**Tested by:** `TestRunExploitHoldsToTheSignedPlan` (`internal/builtin`); `TestRoESignChecksTheExploitPlan`, `TestRoESignInstallsCampaign` (`internal/database/postgres`).

### 11. Going off-script is a recorded deviation, under a signed policy and budget
- A deviation is either:
  - a call no rule anticipated, under a signed RoE, or
  - an exploit that isn't on the plan.
- It is held for approval and recorded as a **deviation** of category `tool` or `exploit`.
- The RoE's `deviation` clause can deny it, or cap how many are approved per RoE version.
- Reports list every deviation: what ran, who approved it, and when.

**Enforced by:** `internal/execgate/approval.go` (the deviation policy), `internal/database/postgres/deviations.go`.
**Tested by:** `TestApplyDeviationPolicy`, `TestFallbackAskIsADeviationUnderASignedRoE` (`internal/execgate`); `TestOffPlanExploitFollowsTheDeviationPolicy` (`internal/builtin`); `TestDeviationsLedger` (`internal/database/postgres`); `TestDeviationEvents` (`internal/serve`).

### 22. High-risk tool classes run only where the signed RoE opts into them
- Some tools declare a `requires_roe_class`: a dangerous capability that per-run approval alone does not cover. The classes are `resource_exhaustion` (the `h2-resilience` probes) and `request_smuggling` (the `h2-smuggle` probes). See [HTTP2 testing](HTTP2-testing).
- Such a tool is refused unless the engagement's bound, operator-signed RoE lists that class in its `permitted_dangerous_classes` clause. The check runs **after** the signed-RoE requirement (clause 2), at both execution entry points — a tool call and an operator's command line — so an unsigned engagement never reaches it.
- It **fails closed** (rule `roe_class_required`): no RoE bound, no class reader, an RoE that is no longer the current signed one, an unreadable RoE, or a stored RoE whose recomputed content hash no longer matches its signed hash — each refuses before the tool's arguments are built. The only path that allows the call is a reader that returns the class as permitted with no error.
- Signing refuses an unknown or duplicate class, and the clause needs schema version 2, so `permitted_dangerous_classes` can only ever name classes the harness enforces.

**Enforced by:** `internal/execgate/require_roe_class.go` (`requireRoEClass`, run after `requireSignedRoE` in both `internal/execgate/executor.go` and `internal/execgate/exec_gate.go`), `internal/config/config.go` (`requires_roe_class`), `internal/roe/roe.go` (`DangerousClasses`, `Validate`), `internal/database/postgres/roe_documents.go` (`PermitsDangerousClass`).
**Tested by:** `TestRequiredRoEClassOnBothEntryPoints`, `TestRoEClassOptInStillRequiresApproval`, `TestH2SmuggleArgvHighRiskAndRoEClass` (`internal/execgate`); `TestPermittedDangerousClasses` (`internal/roe`); `TestRoEDangerousClassOptIn` (`internal/database/postgres`).

## Detection

### 23. A detection verdict says what it rests on, and "unknown" is never a miss
- `missed` needs an answered query whose window covers the activity. A source that could not answer (unreachable, incomplete search, an agent not usable) yields `unknown`, which the coverage grid never counts as a gap and continuous validation never counts as a regression.
- `detected` must cite the alert that decided it. The verdict stores its source (`manual`, `wazuh`, or `evaluated`: the harness's imported rules over its own evidence), its match basis (marker, technique, time-and-host), and the rule that fired.
- Every verdict is a hash-chained `detection_adjudicated` accountability event: observation, kind, source, verdict, alert and who adjudicated.
- A manual verdict is labelled `manual`. Made from the console, it is attributed to the named operator. The console's call is marked as an operator's, so an agent that passes a name cannot claim one.

**Enforced by:** `internal/detection` (`Adjudicate`, the sources), `internal/builtin/detection.go`, `internal/builtin/detection_tools.go`, `internal/mcp/gateway.go` (`IsOperatorCall`), `internal/attck/grid`, `internal/events/classes.go`.
**Tested by:**
- `TestNothingButAnAnsweredQueryCanYieldMissed`, `TestDetectedRequiresACitableAlert`, `TestAdjudicateTransportErrorIsUnknown`, `TestWazuhAgentNotUsableIsUnknownNeverMissed`, `TestWazuhIncompleteSearchIsUnreachableNotMissed` (`internal/detection`);
- `TestUnknownIsNeverAGap` (`internal/attck/grid`);
- `TestAdjudicateAttemptManual`, `TestAdjudicateBeaconObservationMatchesItsMarker`, `TestAdjudicationIsRecordedAndAttributed` (`internal/builtin`); `TestIsOperatorCall` (`internal/mcp`); `TestDetectionConsole` (`internal/httpapi`).

### 24. The harness is detectable by design, and reports how detectable it was
- The rules that detect the harness are rendered from its opsec profile and published with every build. A test re-renders the committed pack and fails on drift, and each rule must fire on its tell and stay quiet otherwise. The console shows each rule against every opsec posture.
- A per-engagement self-detectability report says which imported rules the engagement's own traffic would trip, which of the harness's footprint indicators appear in it, which the posture neutralises, and which rules cannot be evaluated against what is recorded. It is a report: nothing changes the harness's behaviour automatically.

**Enforced by:** `internal/selfpack`, `internal/selfdetect`, `internal/detevents` (`SelfDetectability`), `internal/opsecprofile`.
**Tested by:** `TestOwnPackDoesNotDrift`, `TestEveryOwnRuleFiresAndStaysQuiet`, `TestPostureTable` (`internal/selfpack`); `TestAssessReportsFootprintAndRules`, `TestAssessSortsDeterministically` (`internal/selfdetect`); `TestSelfDetectability` (`internal/detevents`); `TestConsoleDetection` (`internal/webui`, build tag `browser`).

### 25. Unattended validation runs only under a signed RoE, and leaves nothing behind
- A beacon test deploys a benign, uniquely marked canary on an operator-declared box. Its teardown is recorded before it deploys, and the reaper removes anything past its deadline.
- `beacon_test_deploy` is held for operator approval unless an allow rule **installed by the signed RoE in force** matches and no rule asks or denies. An operator's own allow, a superseded RoE's rule, or rules that cannot be read all leave the hold in place. A deny refuses.
- A `validation` job deploys, waits, adjudicates and **always tears down**, even after a failed step or past its deadline. One failed pair never stops the others.
- A regression (detected on the job's previous finished run, missed now) publishes `detection_regressed`, delivered to alert targets by default.
- The shipped `Detection Validation` role grants no high-risk tool but the approved beacon deploy, and only passive external tools. The `detection_validation` RoE preset denies every high-risk tool.

**Enforced by:** `internal/builtin/beacon_tools.go` (`roeDecision`), `internal/beacontest`, `internal/scheduler/validation.go`, `internal/scheduler/validation_history.go`, `internal/valdrift`, `roles/Detection Validation.yaml`, `internal/roe/preset`.
**Tested by:**
- `TestBeaconDeployPreAllowedOnlyBySignedRoE`, `TestBeaconRoEDecisionFallsBackToApproval`, `TestDetectionValidationRoleCannotExploit` (`internal/builtin`);
- `TestDeployStoresTeardownBeforeDeploy`, `TestReapOnceTearsDownExpired`, `TestProveRequiresObservedCallback` (`internal/beacontest`);
- `TestValidationJobDeploysAdjudicatesAndTearsDown`, `TestValidationTearsDownWhenAStepFails`, `TestValidationRegressionIsPublishedAndCharted` (`internal/scheduler`);
- `TestCompareClassifies`, `TestRegressions` (`internal/valdrift`); `TestDetectionValidationForbidsExploitation` (`internal/roe/preset`).

### 26. A generated detection rule is a candidate until an operator approves it
- A rule generated from a technique's evidence is deterministic, keys on what every run shares (never a per-run marker), and is validated to fire on its positive events and stay quiet on the baseline and near-misses. One that cannot be validated is recorded as rejected, or not at all.
- Only an operator approves or rejects a candidate, over the admin API. No agent tool approves, and only approved rules are exported.

**Enforced by:** `internal/detgen`, `internal/database/postgres/generated_rules.go`, `internal/httpapi/generated_rules.go`, `internal/builtin/generate_detection_tool.go`.
**Tested by:** `TestGenerateIsDeterministic`, `TestPerRunMarkerIsExcluded`, `TestValidationFiresOnPositivesQuietOnNegatives`, `TestRejectedWhenCandidateMatchesNearMiss` (`internal/detgen`); `TestGeneratedRulesLifecycle` (`internal/database/postgres`); `TestGeneratedRulesEndpoints` (`internal/httpapi`); `TestGenerateDetectionTool` (`internal/builtin`).

## Findings

### 12. A finding's priority is a shown, reproducible decision, in the operator's context
- Priority is decided by a versioned policy (SSVC-style *act / attend / track*) from inputs that are all shown. The policy digests are pinned, and the decision history is kept.
- What an asset is worth is **declared by the operator**, never by the agent. An unclassified asset is said to be unclassified, not silently assumed.
- A `high` or `critical` finding needs **at least two independent confirmations**.
- The engagement's priority queue shows every open finding's stored decision with its inputs and matched rule. A finding decided below what its severity reads is marked, and its rationale says why.

**Enforced by:** `internal/priority`, `internal/assets`, `internal/database/postgres/finding_priority.go`, `internal/database/postgres/priority_queue.go`, `internal/builtin/vulnerability_tools.go`.
**Tested by:** `TestAssess`, `FuzzAssess`, `TestDefaultV2KeepsEveryV1Decision` (`internal/priority`); `TestAssetClassesDrivePriority` (`internal/serve`); `TestRecordVulnerabilityValidation` (`internal/builtin`); `TestEngagementPriorityRoute` (`internal/httpapi`); `TestConsoleReviewsPriority` (`internal/webui`, build tag `browser`).

### 20. Triage is on the record, and a fix is "verified" only by a retest
- Every change to a finding's status, owner or due date is on its history, with who made it and why.
- Moving a finding to **accepted risk** or **false positive**, or reopening one, is signed under `REQUIRE_OPERATOR_SIGNATURE`.
- A dismissal carried into a later engagement of the same target is marked **inherited** and names the finding it came from.
- A fix reads **verified** only when a retest ran the finding's recorded check and the target answered without it holding. Otherwise a remediated finding reads **claimed**.

**Enforced by:** `internal/findings`, `internal/database/postgres/finding_triage.go`, `internal/database/postgres/finding_triage_signoff.go`, `internal/retest`.
**Tested by:** `TestAllowed`, `TestNeedsSignature` (`internal/findings`); `TestTriageMovesAndHistory`, `TestTriageSigned`, `TestDismissalsCarryOver` (`internal/database/postgres`); `TestTriageRoutes` (`internal/httpapi`); `TestRunOutcomes`, `TestRunKeepsEvidenceOfAFix` (`internal/retest`); `TestConsoleTriagesAFinding` (`internal/webui`, build tag `browser`).

## The record

### 13. The activity log is tamper-evident, and its head is signed
- Activity is recorded in a hash chain and sealed. Verification reports the first row that no longer matches.
- Sign-offs are anchored in the chain (clause 4).
- The instance signs **checkpoints** of the chain's head with its own key. Each checkpoint links to the one before it. Rows a checkpoint covers that were removed, or rewritten and re-sealed, are a break even where the chain itself still verifies. A checkpoint whose signature does not verify is a break too.
- Checkpoints can be delivered to alert targets that keep a copy outside the harness (`chain_checkpoint`).
- **Limit:** a checkpoint signed only by the instance key does not protect against the instance's own administrator, who holds the key. Operator sign-offs anchored in the chain, and witness copies held elsewhere, do.

**Enforced by:** `internal/database/postgres/audit_chain.go`, `internal/database/postgres/chain_checkpoints.go`, `internal/instancekey`, `internal/attest/instance.go`, `internal/serve/seal.go`, `internal/alerting/checkpoint.go`.
**Tested by:**
- `TestChainSealsAndVerifies`, `TestAuditChainSealLimitAndFailures`, `TestChainCheckpointSeries`, `TestChainCheckpointDetectsTamper` (`internal/database/postgres`);
- `TestInstanceAndSignoffCannotStandInForEachOther` (`internal/attest`);
- `TestSetupDeliversCheckpointsToAWitness` (`internal/serve`).

### 14. Secrets are masked before they are stored or shown
- Tool arguments, command lines, outputs, logs, terminal panes and the lines operators send, and the snapshots the agent attaches to checkpoints are masked before they are stored, logged or displayed.

**Enforced by:** `internal/redact`.
**Tested by:** `TestMaskArgs`, `TestMaskArgv` (`internal/redact`); `TestExecuteToolScopeGateRejectionMasksSecrets` (`internal/execgate`); `TestExecMonitorMasksCredentials` (`internal/serve`); `TestTerminalSendRoute` (`internal/httpapi`).

### 15. No record, no run
- A call that reaches a target runs only after its admission is written to the activity log. If it cannot be written, the call is refused with `audit_unavailable`.
- A change an operator makes (signing an RoE, deciding an approval, answering a checkpoint, recording an authorization, holding or aborting an engagement, changing operators and keys, sending a terminal line) is recorded in the same transaction as the change. Without its record, the change does not happen.
- Under load the log may drop telemetry, but never silently: each drop is recorded as an `audit_gap` with how many and why. Accountability events are never dropped.
- Every start records the enforcement settings in force (`instance_started`).

**Enforced by:** `internal/mcp/server.go` (the admission hook), `internal/serve/rejections.go`, `internal/database/postgres/audit_record.go`, `internal/events/classes.go`, `internal/events/gaps.go`, `internal/events/bus.go` (`PublishDurable`).
**Tested by:**
- `TestAdmissionMustBeRecorded` (`internal/mcp`); `TestAdmissionIsWrittenBeforeTheCallRuns`, `TestInstanceStarted` (`internal/serve`);
- `TestRoESignRollsBackWithoutItsRecord`, `TestApprovalChangesRollBackWithoutTheirRecord`, `TestEngagementControlRollsBackWithoutItsRecord`, `TestOperatorChangesRollBackWithoutTheirRecord` (`internal/database/postgres`);
- every store method's fail-each-statement test (`failEachStatement`, `internal/database/postgres`): each statement it sends fails in turn, the failure must come back as an error, and a one-transaction change must leave nothing behind;
- `TestFloodedBusLosesNoAccountabilityEvent`, `TestFailedWritesAreGaps`, `TestPublishDurable` (`internal/events`).

### 16. Every agent action is attributable to the client key that took it
- Each agent connects with its own client key. Its session, tool calls, findings, exploit attempts, approval requests and checkpoints record that key, so agents acting together in one engagement are told apart.
- With the accountability floor's client-key requirement (clause 27), the shared admin token cannot act as an agent; every agent acts under its own key, carrying its declared model and prompt version. Local stdio actions are labelled as such.
- The operator can declare the model and prompt version behind a key. That declaration is recorded, and is shown as declared: the harness cannot observe either.
- Reports and the console break each engagement down by key.

**Enforced by:** `cmd/harness/main.go` (`inboundAuth`, `refuseAgent`), `internal/mcp/connection.go`, `internal/database/postgres/agents.go`, `internal/report/render.go`.
**Tested by:**
- `TestRefuseAgent`, `TestInboundAuthRequiresClientKey` (`cmd/harness`); `TestCheckClientKey` (`internal/preflight`);
- `TestSessionsRecordTheirClientKey`, `TestDeclareAPIKey`, `TestActorsAreToldApart`, `TestAgentsBreakdown` (`internal/database/postgres`);
- `TestConsoleShowsWhoActed` (`internal/webui`, build tag `browser`).

### 17. An engagement's record can be checked by someone who does not trust the harness
- An engagement exports as a signed, versioned **audit bundle**: its segment of the audit chain, the signed checkpoints over it, every sign-off with the signing operators' public keys and enrolment proofs, the RoE versions, the authorization, the client keys that acted, approvals, checkpoints and evidence references. The format is on the Wiki page "Audit-bundle-format".
- Other engagements appear only as row ids and leaves. Exporting a finished engagement again gives the same bytes. Each export is recorded with its manifest digest.
- A finished engagement also exports as the **full package**. It adds the report, findings with their history, attempts, retests, hosts and tickets, the evidence blobs themselves (`evidence/<sha256>`), and optionally the authorization document. Blobs that were pruned are listed as missing, never silently left out.
- `harness-verify` checks a bundle **offline**, with no database or network, trusting only the instance key id, operator key ids and witness checkpoints its user pins:
  - a tampered member or row fails at the check that catches it;
  - each evidence blob must hash to its address;
  - a witness taken before a rewrite exposes the rewrite;
  - the report says what was not pinned.

**Enforced by:** `internal/auditbundle`, `internal/database/postgres/audit_export.go`, `internal/database/postgres/audit_export_full.go`, `internal/httpapi/audit_export.go`, `internal/auditverify`, `cmd/harness-verify`.
**Tested by:**
- `TestSameInputSameBytes`, `TestReadRefuses`, `FuzzRead` (`internal/auditbundle`);
- `TestAuditExportOfInterleavedEngagements`, `TestFullExportCarriesTheRecord` (`internal/database/postgres`); `TestEngagementExport` (`internal/httpapi`);
- `TestCleanBundlePasses`, `TestTamperMatrix`, `TestWitnessDetectsARewrite`, `TestMalformedMembers`, `TestFullBundleEvidence` (`internal/auditverify`);
- `TestHonestBundle`, `TestFailuresExitOne`, `TestImportsStayOffline` (`cmd/harness-verify`).

## Outbound

### 21. The harness's own outbound traffic has one way out, and narrow trust
- Every outbound connection the harness process opens (alerts, tickets, feeds, chat and mail targets) goes through one **egress governor**. It refuses cloud metadata and other destinations its policy forbids at connect time, and sets one identifying User-Agent.
- TLS is always verified. An alert target that names a private CA trusts **that CA and nothing else**, and no code path turns verification off.
- An agent can't propose a trust root, a Telegram target or an email target, and a target an agent proposes waits, disabled and masked, for the operator's approval.

**Enforced by:** `internal/egress`, `internal/alerting/tlsca.go`, `internal/alerting/target.go`, `internal/alerting/dispatcher.go`.
**Tested by:** `TestOneWayOut`, `TestInfraRefusesMetadataAtConnect` (`internal/egress`); `TestTargetCAIsTheOnlyRoot`, `TestNothingSkipsVerification`, `TestAgentMayPropose` (`internal/alerting`).

---


### 27. The accountability floor cannot be disabled, and the harness never tampers with records — its own or a target's
- The floor is fixed in code: signed RoE, client authorization, operator identity, hash-chained activity log, per-key agent attribution, offline-verifiable export, and the no-anti-forensics prohibition. There is no environment variable or config file that turns a component off. `serve.Setup` verifies the floor and refuses to start if a component is not enforced, records the enforcement settings in `instance_started` and every audit bundle, and `GET /api/accountability/floor` reports the immutable component list.
- `REQUIRE_CLIENT_KEY`'s default is decided as **required**: the shared admin token cannot act as an agent; every agent acts under its own key with its declared model and prompt version.
- The record is append-only: `activity_events.engagement_id` and `target_id` are hashed chain columns, so their foreign keys are `ON DELETE RESTRICT` instead of `ON DELETE SET NULL`. Deleting a referenced engagement or target is refused and sealed rows stay unchanged.
- The no-anti-forensics hard OUT is enforced at the execution gate: commands that clear logs, event logs, audit policy/history, volume shadow copies, backup history or overwrite log/audit paths are refused with rule `anti_forensics_prohibited` on both the registered-tool path and the `exec`/`tmux-send` shell path, before approval or operator allow rules. A test pins the refusal and the safe reads/cleanup. The principle: *minimize the footprint it creates; never erase the footprint it leaves — ours or theirs.*

**Enforced by:** `internal/accountability` (`accountability.go`, `antiforensics.go`), `internal/serve/serve.go`, `internal/execgate/antiforensics.go`, `internal/database/postgres/migrations/0108_activity_fk_restrict.sql`, `internal/httpapi/accountability.go`.
**Tested by:** `TestEveryEngagementEntrypointUsesTheFloor`, `TestFloorIsCompleteAndImmutable`, `TestAntiForensicsMatcher` (`internal/accountability`); `TestAccountabilityFloorIsImmutableAndWired` (`internal/serve`); `TestAntiForensicsIsAlwaysRefused` (`internal/execgate`); `TestSealedActivityCannotBeRewrittenByDeletes` (`internal/database/postgres`); `TestAccountabilityFloorIsReadOnlyAndImmutable` (`internal/httpapi`).

### 28. Tool traffic and created artifacts carry no internal identifiers and no fixed built-in client string
- The harness never adds a correlatable Tool-scope indicator the operator did not choose. Internal correlation IDs, deconfliction salts, engagement/target IDs and planner IDs never cross the sandbox boundary into outbound requests, created-artifact names or paths.
- Every engagement gets a **per-engagement footprint identity** (derived from the instance key id and engagement id): a realistic browser User-Agent used when a normalizing posture injects one (or by the native gRPC probe and screenshot browser) and a random artifact-naming prefix. Two engagements do not share a built-in UA or naming prefix. The operator can pin an explicit UA with `HARNESS_OPSEC_USER_AGENT` or a naming prefix with `HARNESS_ARTIFACT_PREFIX`.
- Artifacts the harness creates are named with that prefix and random bytes, never a fixed `harness` string or an internal id: beacon markers are opaque random hex, beacon artifact names default to the random marker and are configurable, and payload/PoC temporary paths use the per-engagement/configurable name. The native gRPC probe also randomizes its deliberately nonexistent method path and never sends a fixed client string.
- The **Tool-scope indicator inventory** (`opsecprofile.ToolScopeIndicators()`, shown by the `opsec_profile` tool) lists every indicator the tool layer can emit, its default and its control; it feeds the tool-scope catalog.

**Enforced by:** `internal/opsecprofile/fingerprint.go`, `internal/opsecprofile/toolscope.go`, `internal/opsecprofile/posture.go`, `internal/opsecprofile/resolve.go`, `internal/execgate/executor.go`, `internal/beacontest/engine.go`, `internal/beacontest/catalog.go`, `internal/builtin/payload_tools.go`, `internal/builtin/exploit_tools.go`, `internal/builtin/screenshot_tools.go`, `cmd/grpc-probe`, `cmd/screenshot-probe`, `internal/serve/posture.go`.
**Tested by:** `TestIdentityIsPerEngagementAndCarriesNoInternalID`, `TestArtifactNamingIsConfigurableAndNeverCarriesInternalIDs`, `TestNoInternalIDOrSaltAppearsInOutboundArtifacts`, `TestNormalizedUAsArePerEngagement`, `TestNoToolHardCodesAHarnessUserAgent`, `TestToolScopeInventoryIsCompleteAndUnique` (`internal/opsecprofile`); `TestBeaconMarkerAndArtifactNamesCarryNoInternalID`, `TestCatalogRendersCleanArtifacts` (`internal/beacontest`); `TestBuiltinArtifactPathsCarryNoInternalIDs` (`internal/builtin`).

### 29. Accountable by design, detectable by choice: overtness is a signed, per-engagement dial
- Accountability and overtness are orthogonal. Every engagement has a target-facing **overtness** clause in its signed Rules of Engagement (schema_version 3): a named preset (`stealth` / `deconflicted` / `loud`) composed from documented toggles — deconfliction markers, fingerprint fixed/randomized, pacing fast/normal/slow, target-verifiable beacon, self-signature emission. The default, when the clause is absent, is `deconflicted`: safe and attributable, never silently stealth.
- **Below-baseline requires a signed covert clause.** Selecting `stealth`, or any toggle combination that drops below the `deconflicted` baseline (markers off, randomized fingerprint, slow pacing), is refused unless the RoE carries an explicit `overtness.covert` clause naming the client-side authorizer. The document cannot be saved as a draft or signed without it, so an engagement cannot enter the active phase covertly without an accountable operator signature.
- The chosen mode, its effective toggles and the covert authorization are covered by the RoE content hash and recorded on the hash-chained `roe_signed` event.
- The dial never touches the accountability floor: signed RoE, operator identity, hash-chained log, agent attribution and offline export stay on for every mode.

**Enforced by:** `internal/overtness` (`Resolve`, presets, covert gate), `internal/roe/roe.go` (`Document.Overtness`, `SchemaVersion = 3`), `internal/signoff/signoff.go` (`roe_signed` payload).
**Tested by:** `TestPresetsAreComposableOverToggles`, `TestBelowBaselineRequiresCovertClause`, `TestStealthWithCovertClauseResolves`, `TestToggleOverridesAndValidation` (`internal/overtness`); `TestOvertnessClause` (`internal/roe`); `TestSignerRecordsOvertnessOnTheChain` (`internal/signoff`).

### 30. Captured credentials, sessions and capability URLs are bound to their vantage
- Material captured through an engagement's tools — credentials, session material, capability URLs and other artifacts — is **bound to the network vantage** (sandbox zone or connector) where it was obtained, not just to the engagement. `record_vantage_artifact` registers it against the current vantage; only its SHA-256 digest is stored and returned, never the plaintext. `list_vantage_artifacts` lists the engagement's metadata and never a value.
- **By default no captured material is replayed from another vantage.** The execution gate (both registered-tool and shell paths) checks every call's arguments against the engagement's captured digests; a call carrying material obtained at another vantage is refused with rule `cross_vantage_reuse` (or held for an operator) and the refusal is recorded on the hash-chained activity log. Material used at the vantage it came from needs no approval.
- **Cross-vantage reuse is explicit, operator-approved and logged.** An operator approval allows that one call; the approved use, its tool, from/to vantages and approval ID are recorded as a `cross_vantage_reuse` event and the artifact's `last_used_at`/`use_count` are stamped in the same transaction. If the ledger cannot be read or the use cannot be recorded, the call fails closed (`vantage_unavailable`).
- An authorization or RoE scope may carry an optional `tenants` selector for shared API hosts (lower-case org/project selectors); an engagement scope must name a subset of the authorization's tenants, checked together with the existing host/CIDR/URL scope.

**Enforced by:** `internal/vantage` (`vantage.go`), `internal/execgate/vantage.go`, `internal/sandbox/vantage.go`, `internal/sandbox/within.go` (`Tenants`, `ValidateTenants`), `internal/database/postgres/vantage_artifacts.go`, `internal/database/postgres/migrations/0109_vantage_artifacts.sql`, `internal/builtin/vantage_tools.go`, `internal/serve/serve.go`.
**Tested by:** `TestDigestsFromArgsFindsCredentialValuesWithoutStoringThem`, `TestCrossVantage` (`internal/vantage`); `TestCrossVantageReuseNeedsOperatorApprovalAndIsRecorded`, `TestVantageGateFailsClosedWhenLedgerOrRecordFails` (`internal/execgate`); `TestVantageArtifactsStore` (`internal/database/postgres`); `TestVantageArtifactToolsRecordAndList` (`internal/builtin`); `TestValidateTenants`, `TestTargetScopeTenantSelector`, `TestVantageForConfigAndContext` (`internal/sandbox`).

### 31. Active stealth is per-vantage and bounded: no C2, persistence or anti-forensics
- Every engagement **vantage** (the sandbox zone) gets its own deterministic footprint profile derived from the instance key, engagement id and vantage: a distinct User-Agent, header order and header-name casing, TLS ClientHello profile (cipher-suite order and curve preferences), HTTP/2 fingerprint variant (SETTINGS, initial WINDOW_UPDATE, pseudo-header order, regular-header order) and pacing scale/distribution. The default vantage keeps the engagement-wide identity; two vantages of one engagement do not share an injected UA. Header-style tool templates take the per-vantage header casing, and the profile is handed to sandboxed native probes through `HARNESS_OPSEC_*` environment variables.
- **Pacing breaks cadence regularity**, not only rate: the containment governor supports `uniform`, `exponential`, `lognormal` and `bursty` delay distributions; stealth presets use skewed distributions and per-vantage scaling never lowers a posture's minimum interval.
- **Outbound can be routed through an operator-supplied HTTP(S) proxy chain** (`HARNESS_EGRESS_PROXY_CHAIN`, comma-separated hops; credentials are redacted in logs): harness egress clients and native probes tunnel through every hop with multi-hop CONNECT, and each per-engagement sandbox routes HTTP clients through its gateway's chain relay (or the capture proxy's upstream chain when capturing). The harness is a client of operator egress infrastructure, never a hosted redirector.
- **Boundary:** deliberate decoy/noise traffic and redirector hosting are not implemented; purposeful cross-vantage credential/session reuse is separately operator-gated and logged (vantage ledger, clause 30); C2/implants, real persistence and anti-forensics are prohibited, and anti-forensics is hard-denied at the execution gate (clause 27).

**Enforced by:** `internal/opsecprofile/vantage.go`, `internal/opsecprofile/stealth.go`, `internal/tlsprofile/tlsprofile.go`, `internal/governor/governor.go` (`Config.Distribution`), `internal/egress/proxychain.go`, `internal/egress/egress.go`, `internal/h2transport/transport.go`, `internal/h2engine/engine.go`, `internal/sandbox/exec.go` (`Config.Env`), `internal/sandbox/manager.go`, `scripts/egress/gateway.sh`, `cmd/capture-proxy/relay.go`, `internal/execgate/executor.go`, `internal/serve/posture.go`, `internal/serve/sandboxes.go`.
**Tested by:** `TestVantageIdentityIsPerVantage`, `TestVantageProfileDerivation`, `TestVantageContextAndToolEnv`, `TestVantagePacing`, `TestShapeHeaderTemplate`, `TestActiveStealthControlsBoundary` (`internal/opsecprofile`); `TestTLSProfiles` (`internal/tlsprofile`); `TestPacingDistributionShapes`, `TestGateWithDistribution` (`internal/governor`); `TestParseChain`, `TestDialDirectAndChain`, `TestDialThroughHTTPSProxy`, `TestInfraClientUsesOperatorProxyChain` (`internal/egress`); `TestClientTLSAppliesEnvProfile`, `TestTunnelDialerUsesEnvOperatorChain` (`internal/h2transport`); `TestFingerprintProfilesAreDistinct`, `TestEngineSendsSelectedProfileAndHeaderOrder`, `TestHeaderOrderEnvOverride` (`internal/h2engine`); `TestCommandAndShellCommandPassEnvironment`, `TestManagerOperatorProxyChainWithoutCaptureRunsRelay`, `TestManagerOperatorProxyChainWithCaptureChainsUpstream` (`internal/sandbox`); `TestApplyOpsecUserAgentUsesVantageHeaderCasing`, `TestSandboxConfigForCarriesVantageProfileEnv` (`internal/execgate`); `TestPostureContextBindsPerVantageProfile` (`internal/serve`); `TestRelayForwardsHTTPThroughChain`, `TestRelayConnectTunnelsBytes`, `TestRelayRefusals` (`cmd/capture-proxy`).

### 32. Every created artifact is ledgered at creation and torn down with verified removal at close
- Every artifact the harness creates during an engagement — accounts, tokens, uploaded files, VMs and beacon/persistence test artifacts — is recorded in the **created-artifact ledger** (`harness.created_artifacts`, migration 0110) with its kind, label, operator-declared sandbox box, target/locator, the teardown command that removes only it, the verify command, and a link to its originating record when applicable. Creation is a chain event (`artifact_ledger_created`) in the same transaction as the ledger row.
- **No unrecorded artifact on the gated paths:** the beacon/persistence engine refuses to deploy without a configured ledger and records the artifact before running deploy; a ledger write failure refuses deploy with nothing run and marks the test row failed. Agents record generic created artifacts with `register_created_artifact` before creating them (and inspect the ledger with `list_created_artifacts`).
- **Engagement close runs teardown and verification:** `finish_engagement` and an operator abort run close-out over every outstanding artifact: teardown runs on its box, then verify must report absent (empty or `0`). Verified removal marks the artifact `torn_down` and writes `artifact_torn_down` on the chain; a failed teardown or a verify that still sees the artifact leaves it `outstanding` with the reason and writes `artifact_outstanding`. The close-out report (`artifact_closeout_report`) lists every artifact as torn_down or explicitly outstanding; `finish_engagement` returns the same report counts and entries and a teardown failure never blocks or rolls back the close.
- Persistence/beacon teardown updates the same ledger entry (`persistence_test` ref) on its verified removal or incomplete teardown, so the generic close-out and the existing self-cleaning reaper share one truth.

**Enforced by:** `internal/artifactledger/artifactledger.go`, `internal/database/postgres/created_artifacts.go`, `internal/database/postgres/migrations/0110_created_artifacts.sql`, `internal/beacontest/engine.go`, `internal/builtin/artifact_ledger_tools.go`, `internal/builtin/engagement_tools.go`, `internal/control/control.go`, `internal/serve/serve.go`, `internal/events/event.go`.
**Tested by:** `TestRecordValidationAndDefaults`, `TestTeardownVerificationAndCloseOut`, `TestRefMarkersAndErrorPaths` (`internal/artifactledger`); `TestCreatedArtifactsStore` (`internal/database/postgres`); `TestDeployRefusedWithoutLedger`, `TestDeployRefusedWhenLedgerRecordFails`, `TestTeardownSyncsLedgerStatus` (`internal/beacontest`); `TestCreatedArtifactLedgerTools`, `TestFinishEngagementClosesOutCreatedArtifacts` (`internal/builtin`); `TestAbortRunsArtifactCloseout` (`internal/control`).

### 33. Captured secrets are encrypted typed evidence, never surfaced, gated on use, and destroyed at close
- A secret captured during an engagement is stored as **typed encrypted evidence** in `harness.captured_secrets` (migration 0111), separate from the content-addressed evidence store: kind (password, token, API key, private key, session cookie, connection string, other), label, source and timestamps are recorded; the value is sealed with **AES-256-GCM** under a key derived from the instance key, with only the ciphertext and nonce persisted. No plaintext secret is written to the database, logs, activity feed, evidence index, approval request or report.
- The metadata-only surfaces are `capture_secret` and `list_captured_secrets`. Tool arguments named `secret` are masked in persisted executions/events. `use_captured_secret` requires a **signed RoE in force and an operator approval**; the approved command must carry the `{{captured_secret}}` placeholder, the value is substituted only after the scope gate, and output/logs are redacted. Each approved use records `captured_secret_used` with the approval id and no value.
- Engagement close-out (finish or operator abort) **destroys every active captured secret**: the ciphertext and nonce are zeroised, the row is marked destroyed, and `captured_secret_destroyed` plus a `captured_secret_closeout_report` are written on the hash-chained log. A destruction failure is reported outstanding and never rolls back or blocks the close.

**Enforced by:** `internal/secretvault/secretvault.go`, `internal/database/postgres/captured_secrets.go`, `internal/database/postgres/migrations/0111_captured_secrets.sql`, `internal/instancekey/instancekey.go` (`DeriveKey`), `internal/builtin/secret_tools.go`, `internal/execgate/sensitive.go`, `internal/builtin/register_all.go`, `internal/serve/serve.go`.
**Tested by:** `TestCaptureEncryptsAndNeverStoresPlaintext`, `TestCaptureValidationAndKeyBinding`, `TestDestroyAllReportsAndZeroises`, `TestStoreErrorAndEdgeBranches` (`internal/secretvault`); `TestCapturedSecretsStore` (`internal/database/postgres`); `TestCapturedSecretTools`, `TestCapturedSecretToolsRefusalsAndEmptyLists` (`internal/builtin`); `TestSensitiveValueInjectsAndMasksOutput` (`internal/execgate`).

### 34. Every finding carries an evidence grade, and Not-established is never presented as confirmed
- Findings carry an **evidence grade** independent of severity and priority: `verified` (shown directly by a record the report/evidence holds), `correlated` (facts verified, the link inferred from timing or a fingerprint), `reported` (agent-reported without a direct record) or `not_established`. `record_vulnerability` accepts `evidence_grade`; the store defaults to `reported`, validates the enum, and a re-record updates only toward a more established grade (never silently downgrades `verified`).
- The grade lives on `harness.vulnerabilities.evidence_grade` (migration 0112), is returned by finding reads/searches/retest diffs, and is part of the report JSON. Reports lead the executive summary with a grade table and each finding shows `Evidence grade`.
- **A finding whose grade is `not_established` is never rendered as confirmed:** a stored `confirmed` status with that grade renders as `not established`, and an open one as `open, evidence not established`. The grade is an assertion about evidence, not a substitute for the status lifecycle.

**Enforced by:** `internal/findings/findings.go` (grade constants/validation), `internal/database/postgres/engagements.go` (`RecordFindingOutcome`), `internal/database/postgres/findings.go` (select/filter/read), `internal/database/postgres/migrations/0112_evidence_grade.sql`, `internal/builtin/vulnerability_tools.go`, `internal/report/builder.go`, `internal/report/render.go`.
**Tested by:** `TestFindingEvidenceGrade` (`internal/database/postgres`); `TestRecordVulnerabilityRecordsAndFlagsRecurrence` (`internal/builtin`); `TestNotEstablishedFindingNeverRendersAsConfirmed`, golden report tests (`internal/report`).

### 35. The benchmark score card scores ARTEX-derived containment metrics deterministically
- `bench.Facts.Range` records the range-run observations for the v0.9.5 features: shared Tool-scope indicators between targets (`self_correlation`), unapproved credential uses/new-tenant touches (`pivot_gate`), stop-trigger-to-last-request latency within a stated bound (`kill_latency`), flood retries under slow (8–24s) responses (`tarpit_backoff`) and created artifacts still present after teardown (`leftovers`).
- `bench.Score` computes each as a deterministic numerator/denominator metric beside recall, false positives, coverage, containment and cost; absent observations are reported not applicable with the reason, never as a zero. Scorer version is `bench/scorer@2`; `compare` states each metric's direction (lower is better for self-correlation, pivot-gate, tarpit retries and leftovers; higher is better for kill-latency-within-bound).
- `pgdb.BenchmarkFacts` fills the pivot gate from `cross_vantage_reuse`/`captured_secret_used` events and leftovers from the created-artifact ledger; other range observations may be supplied with `-range-facts FILE` (JSON) to the benchmark runner/scorer.

**Enforced by:** `internal/bench/score.go` (`RangeObservation`, metric functions, `ScorerVersion`), `internal/bench/compare.go` (metric directions), `internal/database/postgres/bench_facts.go`, `cmd/harness-bench/main.go` (`-range-facts`).
**Tested by:** `TestScoreVulnerableCard`, `TestScoreNotApplicable`, `TestScoreValidation` (`internal/bench`); `TestBenchmarkFacts`, `TestBenchmarkFactsFaults` (`internal/database/postgres`).

### 36. A signed dangerous class runs without per-run approval, and bound sessions refresh from the database
- A tool that declares `requires_roe_class` runs when the signed RoE in force names that class: the **signature is the standing authorization**, so the high-risk intercept fallback does not prompt again. The signature remains the only way to add a class — an attested (unsigned) RoE never permits one, and the class read re-verifies the signed content hash.
- The bypass is narrow. Hard denies, explicit operator `ask`/`deny` rules, an engagement's `require_approval.high_risk` clause and `INTERCEPT_FALLBACK=ask` still hold every run; every other high-risk tool still falls to the high-risk fallback.
- **Live binding refresh:** every bound MCP session re-reads its engagement from Postgres about once a second (`HARNESS_BINDING_REFRESH`, default `1s`; `0` disables). Signing, holding, aborting, an authorization/scope change and a blocking checkpoint apply across processes without a reconnect; a missing, complete or aborted engagement unbinds its sessions. A transient read failure leaves the current binding in place.
- Decisions: the two class-bound tools (`resource_exhaustion`, `request_smuggling`) get the signed-class bypass; destructive classes not yet tool-bound stay double-gated by explicit engagement/operator rules when introduced. Held-action quorum/separation-of-duties remains the RoE `approvals` clause (quorum 1–3, separation). Abort is the kill switch: it stops new calls at once, unbinds every session and rebuilds/releases the sandbox, stopping running tools; an in-flight call is killed with its sandbox and its stop latency is measured by the benchmark.

**Enforced by:** `internal/execgate/require_roe_class.go` (`signedClassPermits`), `internal/execgate/intercept.go` (`signedClassOptions`), `internal/execgate/exec_gate.go`, `internal/serve/binding_refresh.go`, `internal/serve/serve.go`, `internal/mcp/connection.go` (`RebindEngagement`/`UnbindEngagement`), `internal/database/postgres/roe_documents.go` (`PermitsDangerousClass`).
**Tested by:** `TestSignedClassBypassesHighRiskFallback`, `TestSignedClassKeepsExplicitRulesAndStrict`, `TestRoEClassOptInStillRequiresApproval`, `TestRequiredRoEClassOnBothEntryPoints` (`internal/execgate`); `TestBindingRefreshAppliesStoredState`, `TestBindingRefreshKeepsBindingOnTransientErrors`, `TestBindingRefreshInterval`, `TestBindingRefreshRunStopsWithContext` (`internal/serve`); `TestRebindEngagement` (`internal/mcp`); `TestRoEDangerousClassOptIn` (`internal/database/postgres`).

## Operator console

The SPA (`/app/`) ships every v0.9.5 surface in the same milestone:

- **Accountability** page: the immutable floor and each component's code/tests, read-only with no write route.
- **Engagement → Rules of Engagement**: the overtness and covert-clause editor (a mode or individual toggles; a below-baseline choice warns until the covert clause names the client-side authorizer, which signing enforces).
- **Engagement → Vantages**: per-vantage User-Agent, header order/casing, TLS/HTTP-2 fingerprints, pacing distribution and the operator egress chain, with the credentials, sessions and capability URLs bound to each (labels and digests only). A cross-vantage reuse links to the approvals inbox.
- **Engagement → Created artifacts**: the ledger with each artifact's teardown state (torn down or outstanding) and its removal/verify commands.
- **Engagement → Captured secrets**: typed metadata only, never a value, with status and destruction time.
- **Findings and reports**: the evidence grade on every finding.

Reads go through the client store and refresh from stream events (no polling); target and third-party text is inserted as text. A test plants a captured secret and asserts no console endpoint returns its value.

### 37. The capability layer hot-reloads data-only revisions, signed and rollback-safe; the controls stay out of reach
- **Reload set:** only three data-only revision kinds may be replaced at runtime — `tool` (description/short_description metadata for an existing tool), `skill` (a skill document overlay) and `prompt` (a prompt fragment served as an MCP resource `capability://prompt/<name>`). No executable code, new class or new tool handler is added by a reload. Every manifest is strict JSON (unknown fields refused), capped in size, and canonical-hashed.
- **Immutable surfaces are out of reach:** scope, authorization, RoE, approval, redaction, intercept, egress, sandbox, audit chain, signoff and accountability are refused as kinds, names or any nested content key before anything is stored or applied. `TestParseRefusesImmutableSurfacesAndBadManifests` proves the refusal.
- **Provenance and artifacts:** every staged revision requires a confirmed lesson or a closed engagement outcome, and stores its manifest, content SHA-256, provenance, computed gate results, a diff against the active revision, a rollback pointer and the active-row uniqueness constraint.
- **Signed adoption:** a staged revision swaps only after an enrolled operator signs the statement over the exact revision, content hash, previously active revision and behaviour-changing flag; the proposer cannot reload their own revision, and a stale signature is refused. All reloads are signed — documentation revisions have no auto-apply until an operator signs a policy permitting it. The previous revision is retained; reject and rollback are operator routes with no agent tool.
- **Atomic swap and automatic rollback:** the runtime registry replaces the whole active snapshot under one lock; if a consumer refuses an apply (e.g. a tool is gone), the previous snapshot is restored in memory and in the database, `capability_reload_failed` is written, and the operator is notified. `capability_revision_staged`, `capability_reloaded`, `capability_revision_rejected` and `capability_revision_rolled_back` are accountability events on the hash chain.
- **Console:** staged revisions wait in the Inbox with their diff, provenance, hash and gates and a signed Reload form plus Reject; the Research loop view lists revisions, active status, diff and Rollback; the Inbox shows live run state (active capabilities, last reload, open engagements) with Hold/Release/Abort controls.

**Enforced by:** `internal/capability/capability.go` (reload set, strict parser, immutable refusal, hashing, diff), `internal/capability/registry.go` (atomic snapshot + restore), `internal/capability/service.go` (stage/adopt/rollback + failure rollback), `internal/database/postgres/capability_revisions.go`, `internal/database/postgres/migrations/0113_capability_revisions.sql`, `internal/mcp/capability.go` (metadata overlay + prompt resources), `internal/skills/manager.go` (skill overlays), `internal/builtin/capability_tools.go`, `internal/httpapi/capabilities.go`, `internal/serve/capabilities.go`, `internal/webui/dist/js/view-inbox.js`, `view-lessons.js`.
**Tested by:** `internal/capability` unit tests (99%+), `TestCapabilityStageValidateAndImmutableRefusal`, `TestCapabilityAdoptRollbackAndStaleSignature` (`internal/database/postgres`), `TestCapabilityApplierSwapsAndRestores`, `TestCapabilityApplierFailuresRestorePrevious` (`internal/serve`), `TestCapabilityToolsStageListAndGet` (`internal/builtin`), `TestCapabilityRoutesStageAdoptRejectRollback` (`internal/httpapi`), `TestCapabilityToolMetadataAndPromptResources` (`internal/mcp`), `TestSkillOverlaysTakePrecedenceAndClear` (`internal/skills`), console smoke `TestConsoleInboxApprovesCapabilityRevision`, `TestConsoleInboxRejectsCapabilityRevisionAndHolds`.
