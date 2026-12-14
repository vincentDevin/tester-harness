# Connecting a harness (client-agents)

tester-harness is an **MCP server**, not an agent. It has no embedded LLM — the
reasoning and UI live in *your* harness, which connects as an MCP client. Point any
MCP-capable harness at it and it gains the full tool surface, with every call scoped,
gated, recorded and shown in the dashboard.

Each connected harness is a **client-agent**: it authenticates with its own long-lived
API key (prefix `th_`), and that key's optional role scopes which tools it may call. You
mint and revoke these keys per harness, so you can wire up several — a recon bot, a
web-app tester, your personal Claude Code — each isolated and individually auditable.

```
 your harness (brain)              tester-harness (tools + system of record)
 ┌───────────────────┐   MCP/HTTP   ┌──────────────────────────────────────┐
 │ Claude Code /      │  th_ key →  │  /mcp  → role tool-ACL → sandbox exec  │
 │ Cursor / OpenClaw /│ ──────────► │  recorded to Postgres + live dashboard │
 │ your own client    │             │  (Connections · Activity · Coverage …) │
 └───────────────────┘             └──────────────────────────────────────┘
```

## 1. Mint a client-agent key

Keys are managed by the operator (holding the admin token, `HARNESS_HTTP_TOKEN`).

**Dashboard:** open `http://localhost:8081/app/#/clients`, enter a name (and optionally a
role to scope its tools), and click **Mint key**. The plaintext key is shown **once** —
copy it into the harness's config now.

**API:**

```bash
curl -sS -X POST http://localhost:8081/api/api-keys \
  -H "Authorization: Bearer $HARNESS_HTTP_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"recon-bot","role":"","ttl_hours":0}'
# → {"id":"…","key":"th_…","key_prefix":"th_…","name":"recon-bot", …}  (key returned ONCE)
```

`role` is optional; `""` grants the full enabled tool set. `ttl_hours: 0` never expires.

## 2. Configure your harness (MCP client)

Use the **streamable-HTTP** transport (`type: http`) and present the key as a bearer
token. The endpoint is `http://<host>:8081/mcp`.

```json
{
  "mcpServers": {
    "tester-harness": {
      "type": "http",
      "url": "http://localhost:8081/mcp",
      "headers": { "Authorization": "Bearer th_REPLACE_WITH_YOUR_CLIENT_KEY" }
    }
  }
}
```

A copy of this lives at [`examples/mcp-client-config.json`](../examples/mcp-client-config.json).

- **`harness-cli setup`** writes this entry for the clients it finds on the machine
  (OpenCode, Claude Code, Cursor); `harness-cli setup --client generic` prints the
  snippet for anything else. It uses a `th_` client key and, when none is stored in
  `.env` as `HARNESS_CLIENT_KEY`, mints one through the admin API and saves it there
  (mode 0600) — never the admin token. The key is written inline in the client config
  and the file is mode 0600, because a client's background service usually does not
  inherit a shell export.
- **Claude Code / Cursor** and other clients that read an `mcpServers` map: drop the entry
  above into the client's MCP config.
- **OpenClaw** speaks MCP over streamable-HTTP — point it at `/mcp` with a `th_` key just
  like any other MCP client.
- **Any MCP client**: it must use `type: http` (the server implements the modern
  streamable-HTTP transport, which carries DNS-rebinding + cross-origin protection); the
  legacy `type: sse` transport is not served. For a local, single-user setup you can also
  use the stdio binary (`cmd/harness-stdio`), which is local-trust and needs no key.

> A harness that does **not** speak MCP would need a protocol adapter in front of the
> server. Built-in adapters for non-MCP harnesses are a roadmap item, not shipped today.

## 3. What you get once connected

- **Role scoping** — the key's role limits the tool list the client sees and may call
  (disallowed tools are hidden and rejected, recorded as `tool_acl_violation`).
- **Visibility** — the client-agent shows up live under **Connections**, its sessions are
  kept in **Session history**, and every tool call streams into **Activity** attributed to
  that connection (not an anonymous blob). Metrics, alerting and anomaly detection all apply.
- **Containment** — the operator can pace a client low-and-slow or cap its tool calls per
  engagement (`HARNESS_PACE_MIN_MS`, `HARNESS_MAX_CALLS_PER_ENGAGEMENT`).
- **Opsec posture** — a named posture (`off` / `normal` / `stealth` / `paranoid`) composes the
  pacing above with User-Agent normalization for noisy web tools. Set it per-role (the role's
  `opsec:` field) or globally with `HARNESS_OPSEC` (which supersedes the per-role value);
  `HARNESS_OPSEC_USER_AGENT` overrides the injected UA. The `opsec_profile` tool reports what
  is active.

## OpenClaw research worker preset

A slim OpenClaw worker can be scoped to read-only research and PoC drafting
with the **OpenClaw Research Worker** role
([`roles/OpenClaw Research Worker.yaml`](../roles/OpenClaw%20Research%20Worker.yaml))
and the example snippet at
[`examples/openclaw-worker.json5`](../examples/openclaw-worker.json5).

- Mint a `th_` client key with role `OpenClaw Research Worker`. Its allow-list
  contains knowledge/CVE reads, `draft_poc` / `submit_poc` / `list_pocs`,
  lesson candidates and capability proposals, plus `list_authorizations` and
  `start_engagement` to bind a planned engagement for drafting. It grants no
  target-execution tools; approval and execution remain operator-gated on the
  harness.
- Keep the key in a private credential file (for example `~/.openclaw/.env`,
  mode 0600) as `HARNESS_WORKER_TOKEN`; the config references
  `${HARNESS_WORKER_TOKEN}` and never stores the token inline.
- The worker profile disables messaging channels, keeps the gateway on
  loopback with its local token, disables desktop sharing, and exposes only the
  harness MCP server's filtered tools to the `worker` agent.
- Drafted PoCs are inert until an operator reviews and signs them, and run only
  through the harness gates; the worker itself has no exec or host tools.

Verify the connection without revealing credentials:

```bash
openclaw mcp doctor tester-harness --probe
```

## Non-MCP clients (REST / OpenAPI / OpenAI-compatible)

A harness that does not speak MCP can drive the same tool layer over plain HTTP at
`/tools/v1/`, authenticated with the same `th_` key (`Authorization: Bearer th_…`). Every
call runs through the identical gated executor — the key's role ACL, the governor, scope,
approval, redaction and recording all apply, exactly as on `/mcp`. The adapters are a thin
translation, not a second code path.

```bash
# List the tools this key's role may call
curl -s http://HARNESS:8081/tools/v1/tools -H "Authorization: Bearer th_…"

# Call a tool (generic form); pass engagement_id to bind that engagement's scope
curl -s http://HARNESS:8081/tools/v1/call -H "Authorization: Bearer th_…" \
  -H 'Content-Type: application/json' \
  --data '{"name":"subfinder","arguments":{"domain":"example.com"},"engagement_id":1}'

# Per-tool form (the path OpenAPI operations point at)
curl -s "http://HARNESS:8081/tools/v1/tool/subfinder?engagement_id=1" \
  -H "Authorization: Bearer th_…" -H 'Content-Type: application/json' \
  --data '{"domain":"example.com"}'
```

- `GET /tools/v1/openapi.json` — an OpenAPI 3 descriptor (one operation per tool the role may
  call) so OpenAPI-ingesting frameworks auto-wire the tools.
- `GET /tools/v1/openai.json` — the tools in OpenAI tool/function-calling shape for harnesses
  built around that standard.

Pass `engagement_id` (body field on `/call`, query param on `/tool/{name}`) to bind an
engagement's scope so scope-gated tools are enforced exactly as they are on the MCP wire path;
without it, scope-gated tools behave as on the agent path.

## Security notes

- `th_` keys authenticate `/mcp` (and `/metrics` scrapes). They **cannot** reach the admin
  `/api/*` surface — that is operator-only, gated by the separate `HARNESS_HTTP_TOKEN`.
  Never hand the admin token to a client-agent; hand it a minted `th_` key.
- Revoke a key the moment a harness is retired — revocation is immediate (the next call is
  rejected). Prefer one key per harness so you can revoke precisely.
- Keys are stored only as a SHA-256 hash; the plaintext is shown once at mint and never again.
