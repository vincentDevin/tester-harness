# Security policy

tester-harness is a self-hosted MCP security toolserver that enforces scope,
authorization, Rules of Engagement, approvals, sandbox isolation and a
tamper-evident audit chain. Security reports are welcome.

## Reporting a vulnerability

Report vulnerabilities **privately through the hosting platform's private
vulnerability advisory channel** for this repository. Do not open a public
issue, and do not include working exploit details in public discussion before
a fix is available.

There is no personal contact address for security reports. If the hosting
platform's advisory form is unavailable, open a minimal public issue asking
for a private channel without disclosing the vulnerability details.

Please include in the private report:

- the affected version or commit, and how the harness was deployed;
- a description of the impact and the security property that fails;
- reproduction steps or a proof of concept, bounded to your own test system;
- any suggested fix or mitigation;
- whether you intend to publish, and any disclosure timeline you propose.

## Supported versions

Security fixes land on `main` and are included in the next tagged release.
The latest release series and `main` are supported. Older tagged releases are
not patched; upgrade to the latest release or `main`.

## Scope

In scope — defects in this repository that break a security property the
project claims, for example:

- bypassing scope, client authorization, Rules of Engagement, held-action
  approval, dangerous-class opt-in or the immutable accountability gates;
- bypassing operator identity or signature requirements (attested vs signed
  sign-offs, approval quorum/separation of duties, disabled actions);
- weakening or rewriting the hash-chained activity log, audit export or
  sign-off verification, or bypassing the no-anti-forensics prohibition;
- leaking captured secrets, credentials, tokens, authorization headers or
  internal identifiers through tool results, logs, the database, the activity
  feed, reports, exported bundles or the browser console;
- escaping the sandbox/egress boundary from the harness or its tools;
- authentication or authorization flaws in the HTTP API, MCP transport, tool
  gateway or operator console (including cross-origin/CSRF and XSS);
- prompt injection that turns target or third-party text into an action
  outside the gates (rather than merely into a finding or note);
- supply-chain issues in this repository (dependency review, release
  artifacts, CI credentials or build scripts).

Out of scope:

- vulnerabilities found **on a target** while using the harness under an
  authorized engagement — report those to the target's owner, not here;
- the effect of running a tool on a target you are authorized to test;
- denial of service against your own instance or host;
- issues in third-party tools installed in the sandbox (nmap, sqlmap, nuclei,
  etc.) or in third-party knowledge-base references, unless the harness
  itself makes the issue exploitable in a way covered above;
- missing hardening that does not violate a documented property (please open
  a normal issue for defense-in-depth suggestions);
- social engineering, and reports from automated scanners without a concrete
  impact on this codebase.

## Safe harbour and testing

Only test against systems you own or are explicitly authorized to test. Do
not access data that is not yours, do not degrade another service, and do not
use the harness as a launchpad for testing third parties. Keep proof-of-concept
data minimal; redact real credentials and personal data from reports and logs.

## Disclosure

Once a report is confirmed, the maintainers will coordinate a fix and a
release, credit the reporter if desired, and publish an advisory through the
same private channel after users can upgrade. Please agree a timeline before
publishing independently.
