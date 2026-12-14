# Setup

tester-harness is a Go MCP server, a Kali tool sandbox, and a Postgres (pgvector) store. Docker runs all three; native runs the server on your host against your own Postgres.

## Docker (recommended)

```bash
docker compose up --build        # Postgres + harness (:8081) + Kali sandbox
```

With the Makefile:

```bash
make up        # build + start, detached
make doctor    # preflight checks
make logs      # follow logs
make down      # stop
```

Config is optional: the image bakes `config.example.yaml` and reads the database DSN and bearer token from the environment. To override, copy `.env.example` to `.env` before `up`.

- MCP endpoint: `http://localhost:8081/mcp`
- Operator dashboard: `http://localhost:8081/app/`

## CLI

```bash
make build      # server, CLI and probe binaries (probe binaries land in bin/)
./harness-cli   # interactive menu
```

`./install.sh` in the repository root does the Docker start, the CLI build and
the client registration in one step. `harness-cli setup` mints a `th_` client key
(saved as `HARNESS_CLIENT_KEY` in `.env`, mode 0600) if absent, then writes the
MCP entry for the clients it finds (OpenCode, Claude Code, Cursor); `--client
generic` prints the JSON snippet for anything else. The CLI uses that client key
on `/mcp` and `/tools/v1` and the admin token on `/api/*`.

## Native

Requires Go 1.27+ and a reachable Postgres with the `vector` extension.

```bash
go build ./cmd/harness ./cmd/harness-stdio          # or: make build
export DATABASE_DSN='postgres://harness:harness@localhost:5432/harness?sslmode=disable'
./harness --doctor                                  # verify the environment
./harness --config config.yaml                      # start the HTTP server
```

`harness-stdio` is the stdio transport — run it directly from your MCP client instead of the HTTP server.

## Preflight

`./harness --doctor` (or `make doctor`) checks runtime, config load, database + pgvector, the sandbox transport (Docker daemon + container, or SSH), and the evidence directory — each failure with a remedy — and exits non-zero on any failure. Run it first on a new host.

## Connect a client

Streamable-HTTP (`type: http`):

```json
{ "mcpServers": { "tester-harness": { "type": "http", "url": "http://localhost:8081/mcp" } } }
```

Stdio (run the binary directly):

```json
{ "mcpServers": { "tester-harness": { "command": "/path/to/harness-stdio", "args": ["--config", "/path/to/config.yaml"] } } }
```

Set `HARNESS_HTTP_TOKEN` to require `Authorization: Bearer <token>` on `/mcp` and `/metrics`.

`docker compose` publishes `:8081` and Postgres on `127.0.0.1` only, and puts the sandbox on its own network with no route to either. To reach `/mcp` from another host, set `HARNESS_BIND=0.0.0.0` together with `HARNESS_HTTP_TOKEN`.
