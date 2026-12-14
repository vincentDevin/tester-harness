# tester-harness

An open-source, self-hosted MCP security toolserver for bug-bounty and network-mapping work. Your own MCP client is the brain; this server exposes the tools, records the engagement, and ships a read-only operator dashboard.

It speaks the Model Context Protocol over stdio or streamable-HTTP, runs offensive tooling inside an isolated Kali sandbox container, and records engagements, findings and evidence in Postgres. There is no embedded LLM.

## Quickstart

```bash
docker compose up --build        # or: make up
```

Brings up Postgres (pgvector), the MCP server, and the Kali sandbox container tools execute in. The MCP endpoint is `http://localhost:8081/mcp`; the operator dashboard is `http://localhost:8081/app/`; Prometheus metrics are at `/metrics` (bearer-gated).

## CLI

`./install.sh` brings up the stack, builds `harness-cli`, and registers the
harness with the MCP clients on your machine. You can also build it directly:

```bash
make build && ./harness-cli
```

The CLI is an interactive menu (no arguments) plus direct commands:

| command | what it does |
|---|---|
| `harness-cli doctor` | preflight checks (runs inside the container when it is up) |
| `harness-cli up` / `down` / `logs` | drive `docker compose` |
| `harness-cli status` | server health, active engagements, waiting approvals |
| `harness-cli tools` / `run <tool>` | list tools, or call one (prompts for required args) |
| `harness-cli engage start/list/finish` | manage engagements |
| `harness-cli approvals list/approve/deny` | the held-action inbox |
| `harness-cli authz list/create` | client authorizations |
| `harness-cli profile fulltilt/inbox` | pre-approve everything, or hold high-risk actions |
| `harness-cli signoff keygen/enrol/roe` | operator keys and signed Rules of Engagement |
| `harness-cli probe list/start/stop/bundle` | manage the client-side probe binaries |
| `harness-cli setup` | write the MCP entry for OpenCode, Claude Code, Cursor |

`run` binds the engagement passed with `--engagement` on each call, so a
one-shot command works without keeping a session open. When a call is held for
approval, the CLI shows it and lets you approve it inline. On first use the CLI
mints a `th_` client key with the admin token and stores it as
`HARNESS_CLIENT_KEY` in `.env` (mode 0600); `harness-cli setup` uses that key for
MCP clients, never the admin token.

### Probes & remote clients

The client-side tools — `capture-proxy`, `grpc-probe`, `h2-probe`,
`screenshot-probe`, `harness-verify` — are built into `bin/` by `make tools`
(and `make build`). `harness-cli probe` runs them as managed background
processes, with state and logs under `$XDG_STATE_HOME/tester-harness/probes`:

```bash
harness-cli probe list
harness-cli probe start capture-proxy serve -listen :3128 -ca ca.pem
harness-cli probe logs capture-proxy --tail 40
harness-cli probe stop capture-proxy
harness-cli probe run h2-probe host:443
```

They are meant to run on the target-facing box, not the harness host.
`harness-cli probe bundle --os linux --arch arm64` cross-compiles the set into
a tarball with a `MANIFEST.txt`, so you can unpack and run it remotely:

```bash
scp probes-linux-arm64.tar.gz target:/tmp/
ssh target 'cd /tmp && tar xzf probes-linux-arm64.tar.gz && ./h2-probe host:443'
```

See **[SETUP.md](SETUP.md)** for native setup, the `--doctor` preflight, and client configuration; **[docs/connecting-harnesses.md](docs/connecting-harnesses.md)** to connect an MCP harness (Claude Code, Cursor, OpenClaw, …) as a client-agent; **[ARCHITECTURE.md](ARCHITECTURE.md)** for the package map; and **[CONTRIBUTING.md](CONTRIBUTING.md)** to hack on it.

## Tools

- ~115 YAML tools under `tools/` (nmap, nuclei, ffuf, sqlmap, subfinder, httpx, amass, and more) that execute inside the sandbox. Each tool's description carries the ATT&CK technique(s) it exercises.
- Built-in control-plane tools registered on the server: engagements, objectives, findings, scope coverage, knowledge-base search, skills, evidence, exploit and payload workflows.
- Roles under `roles/` gate which tools a connection may call.

### Safety and authorization model

tester-harness is built for **authorized** security testing only. It adds no
execution path that bypasses its gates; the model is documented clause by clause
in **[docs/ACCOUNTABILITY.md](docs/ACCOUNTABILITY.md)**:

- **Client authorization and scope.** Target-touching calls require an active
  engagement whose scope admits the target. The scope (CIDRs, hostnames, URL
  globs) **fails closed** and refuses deny-lists, time windows, rate limits,
  forbidden tools and shell constructs that hide a target. When an authorization
  with a structured scope is attached, every call is also checked against it and
  its validity window.
- **Signed Rules of Engagement.** An engagement can start planned (passive recon
  only) until an operator signs its Rules of Engagement: scope, tool rules,
  opsec posture, campaign, exploit plan, dangerous-class opt-ins, deviation and
  approval policies, evidence capture and the overtness dial. The signed
  document's content hash is re-verified before it is trusted.
- **Approval, hold and abort.** High-risk actions and off-plan deviations are
  held for an operator; the operator can approve, deny, hold, release or abort
  an engagement at any time, and every request and decision is recorded. Signed
  RoE opt-ins cover only the classes they name; hard denies and explicit
  operator rules always win.
- **Accountability floor.** The floor (signed RoE, authorization, operator
  identity, hash-chained activity log, agent attribution, offline export and
  the no-anti-forensics prohibition) is enforced in code with no configuration
  switch. Every action is admitted to the tamper-evident log before it runs;
  secrets are redacted; an engagement exports as a signed audit bundle that
  `harness-verify` checks offline.
- **Contained execution.** Tools run in the isolated sandbox with governed
  egress; captured credentials/secrets are metadata-only, encrypted and
  destroyed at close; created artifacts are ledgered and torn down with
  verified removal. Tool output is wrapped in an untrusted-data boundary.

The free-form `exec` tool is gated like every other tool; under an active
scope it checks every target in the command and rejects shell/command
substitution. A warning about deliberate gaps and the limits of the harness is
in the Accountability document. Report security issues privately per
**[SECURITY.md](SECURITY.md)**.

### Rules of engagement

Every tool call during an active engagement is checked against the engagement's scope: an allow-list (CIDRs, hostnames, URL globs) that **fails closed**, plus deny-lists, time windows, per-minute and per-tool rate limits, forbidden tools, approval gates and dry-run. The free-form `exec` tool is gated too — under an active scope it checks every target in the command and rejects shell/command substitution that could hide one. Successful tool output returned to the client is wrapped in an untrusted-data boundary (toggle with `HARNESS_UNTRUSTED_BOUNDARY`).

### Purple-team coverage

The harness finds gaps in a defensive stack, not just runs offense:

- `coverage_gaps` — for the ATT&CK techniques the toolset exercises, which have a detection available and which are blind spots. Static pre-test view; no database needed.
- `opsec_profile` — the harness's own detectability footprint (tool user-agents, scan rhythm, OAST callbacks, container execution), so you can predict what *should* fire and validate it did.
- `internal/detection` + `internal/coverage` adjudicate whether a live SIEM (e.g. Wazuh) detected each attempt and roll the verdicts into an ATT&CK grid.

### Persistence & beacon tests (self-cleaning)

`beacon_test_*` tools exercise persistence and beaconing techniques to validate that a defensive stack detects them — then tear the artifact down automatically. This is detection validation, not covert access:

- **Benign + loud.** Each technique (cron, shell-rc, systemd timer, Windows Run key / scheduled task, macOS LaunchAgent, one-shot HTTP beacon) is a uniquely marked HTTP-callback canary — no command-and-control, no real payload, no evasion. The point is to *be detected*.
- **Self-destruct is enforced.** The teardown command is written to the ledger before the artifact is deployed; a failed deploy auto-cleans; and a hard deadline (default 60 min, max 24 h) is honored by a reaper that survives restarts.
- **Authorized + scoped.** Runs only under an active engagement with an authorization in force, and only on an operator-declared `sandboxes` box.

See the `Detection Gap Hunting`, `Bug Bounty Discipline`, and `Persistence Detection Testing` knowledge-base entries.

## Autonomy

Scheduled jobs run deterministically — no embedded LLM. The scheduler lives in the long-lived HTTP server, survives restarts, and persists jobs plus run history in Postgres. Drive it with the control-plane MCP tools (`schedule_create` / `schedule_list` / `schedule_delete` / `schedule_run_now` / `schedule_set_enabled`, `discovery_sweep`, `job_runs`). A job is a **discovery** sweep (`quick` / `full` / `web`), a **playbook** (a fixed, ordered list of tool calls), or a **trigger** (POSTs a JSON envelope to an external URL on its schedule). Every run writes a `job_runs` row and emits an event.

## Platform support

The harness server is a pure-Go binary and runs natively on **macOS, Linux and Windows** (and cross-compiles to all three). Offensive tooling does not run on the host — it executes inside the Linux Kali sandbox container (or an SSH-reachable box), so the control plane runs anywhere while the heavy tooling stays in Linux.

- **macOS / Windows** — run the binary natively; Docker Desktop provides the sandbox. `./harness --doctor` verifies it.
- **Linux** — native Docker, or run the whole stack with `docker compose`.
- **No Docker?** Point a sandbox at an SSH host (see `config.example.yaml`), or install the tools on `PATH` and disable the sandbox (Linux only).

CI (GitLab) runs the gate set — gofmt, go vet, race tests against Postgres, golangci-lint, govulncheck — and cross-compiles release binaries for all three host OSes.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run `make check` before a PR. Security
reports go through the private advisory channel described in
[SECURITY.md](SECURITY.md).

## Credits

Third-party software and content included in or derived into this project are
attributed in [NOTICE](NOTICE), with full licence texts under
`third_party/licenses/`. In short: MITRE ATT&CK (with MITRE's required notice),
ThreatDefence agentic attack detections, PayloadsAllTheThings, the upstream Go
security platform we derive portions from (Apache-2.0), Swagger UI, and the Go
module dependencies listed in `NOTICE`.

## License

MIT. See [LICENSE](LICENSE).
