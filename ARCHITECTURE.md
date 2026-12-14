# Architecture

tester-harness is a **pure-Go MCP security toolserver**. It exposes security tooling
over the Model Context Protocol; *your* MCP client (Claude Code, Cursor, or any other
harness — see [docs/connecting-harnesses.md](docs/connecting-harnesses.md)) is the
brain and the UI. The harness has **no embedded LLM and no agent loop** — it runs
tools in an isolated sandbox, enforces scope/approval/ACL gates, and records
everything to Postgres. A lean read-only web dashboard ships embedded for operator
visibility.

## Request & execution flow

```
MCP client ──HTTP /mcp (th_ key or admin token)──►  cmd/harness
   │                                                    │  inboundAuth: validate key → bind role tool-ACL
   ▼                                                    ▼
 initialize / tools/call                         internal/mcp (protocol server)
                                                        │  aclMiddleware (role tool-ACL) · connection registry
                                                        ▼
                                                 internal/mcp.executeTool  ── governor gate (pacing/ceiling)
                                                        │
                                                        ▼
                                                 internal/security.Executor
                                                   scope gate · argv gate · approval · redaction
                                                        │
                                                        ▼
                                                 internal/sandbox  (docker / ssh / tcp exec)
                                                        │
                       every step ──────────────────────┤
                                                        ▼
                                                 internal/events (activity bus)
                                                   ├─► durable sink → database/postgres (activity_events, hash-chained)
                                                   ├─► SSE feed  → internal/httpapi → internal/webui dashboard
                                                   ├─► internal/metrics  (Prometheus /metrics)
                                                   └─► internal/alerting (webhooks + anomaly detection)
```

Autonomy, when wanted, is external: `internal/scheduler` fires scope-gated discovery
sweeps / playbooks / webhook triggers so the *client's* harness remains the scheduled
brain. Nothing persists on targets.

## Top-level layout

| Path | What |
|------|------|
| `cmd/harness` | HTTP entrypoint: serves `/mcp`, `/tools/v1/*`, `/metrics`, `/api/*`, `/app/*`; runs the scheduler. |
| `cmd/harness-stdio` | Stdio-transport MCP entrypoint (local trust). |
| `internal/` | All implementation packages (see map below). |
| `seam/` | The only cross-cutting public seam: interfaces + defaults + registry. |
| `tools/` | ~115 YAML tool wrappers run in the sandbox. |
| `roles/` | Role configs (system prompt + allowed-tools whitelist → MCP tool-ACL). |
| `skills/`, `knowledge_base/` | Skill methodologies + RAG knowledge markdown. |

## `internal/` package map

**Wiring & entry**
- `serve` — `Setup()` builds and wires every component; returned to `cmd/harness`.
- `config` — config.yaml + env loading; role→tools resolution.
- `preflight` — `--doctor` environment checks (DB, sandbox, evidence dir, privileges).

**MCP protocol & tools**
- `mcp` — the MCP server (streamable-HTTP + stdio), connection registry, tool-ACL middleware, exec choke point.
- `mcp/builtin` — the always-allowed built-in tool set (control plane).
- `toolapi` — shared tool types (`Tool`, `ToolExecution`, `ToolResult`, `ExecInfo`).
- `toolgateway` — non-MCP inbound adapters (generic REST `/tools/v1/`, OpenAPI descriptor, OpenAI-compatible tool specs); a thin translation in front of the same gated executor (enforces the role ACL, binds engagement scope, no bypass).
- `builtin` — built-in Go tool handlers + autonomy tools (engagements, objectives, exploits, payloads, alerts, discovery, beacons…).

**Execution & safety**
- `security` — the executor (scope gate, argv/shell gate, approval, redaction wiring) + the per-client API-key manager + session auth.
- `sandbox` — docker/ssh/tcp exec transport and scope enforcement (the isolation boundary).
- `governor` — containment governor: low-and-slow pacing + per-engagement tool-call ceiling, gated at the exec choke point; seeded by the opsec posture and overridable per-call (per-role posture) or per-env.
- `boundary` — untrusted-tool-output nonce boundary.
- `redact` — central secret scrubber for logs, activity, and persisted records.

**Purple-team domain**
- `attck` — the ATT&CK dataset (tactics × techniques), version-pinned.
- `catalogue` — the exploit catalogue (reads Metasploit metadata out of the sandbox).
- `proof` — success predicates + strength tiers (the only path to a `confirmed` finding).
- `attackpath` — the attack path derived from findings/attempts (no model).
- `coverage` — the ATT&CK tactic×technique coverage grid (derived on read).
- `detection` / `detcoverage` — detection adjudication (Wazuh/manual) + coverage-gap hunting.
- `toolattck` — tool → ATT&CK technique mapping.
- `opsecprofile` — honest footprint descriptor (what a defender can observe) + active opsec postures (off/normal/stealth/paranoid) composing governor pacing and User-Agent normalization.
- `beacontest` — self-cleaning persistence/beacon detection tests.
- `scenario` — golden-engagement harness driving the real executor (test infra).

**Discovery & OSINT**
- `discovery` — scope-gated discovery sweeps (quick/full/web).
- `osint` — native keyless passive OSINT sweep (subfinder/crt.sh/waybackurls/gau + dig/whois) + research documents; optional server-side keyed clients (Shodan, Censys).

**Scheduling**
- `scheduler` — cron jobs: discovery sweeps, fixed playbooks, external webhook triggers.

**Persistence & data**
- `database/postgres` — the pgx/pgvector store + SQL migrations (the system of record).
- `pgtest` — per-test temporary-database harness.
- `storage` — file-backed tool-result/metadata store used by the executor.
- `evidence` — content-addressed evidence blob store.
- `knowledge` — RAG knowledge base (embeddings + retrieval).

**Eventing & observability**
- `events` — the in-process activity bus (publish → fan-out SSE + durable sink).
- `metrics` — hand-rolled Prometheus `/metrics` exposition.
- `alerting` — webhook dispatcher + anomaly detector (both non-blocking bus subscribers).

**HTTP & UI**
- `httpapi` — the read-only + admin REST layer (`/api/*`) over the stores.
- `webui` — the embedded single-file operator dashboard (go:embed, no Node build).
- `report` — the engagement report builder.

**Support**
- `openai` — OpenAI-compatible client (used only for knowledge embeddings).
- `skills` — skill-directory manager.
