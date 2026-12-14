# Contributing

Thanks for helping improve tester-harness.

## Dev setup

See [SETUP.md](SETUP.md). The fast loop:

```bash
make up        # Postgres + harness + Kali sandbox via Docker
make check     # gofmt + go vet + race tests — the merge bar
```

Native dev needs Go 1.27+ and a Postgres with the `vector` extension. The
toolserver is pure Go with no Node build step; the console is hand-written
vanilla JavaScript embedded from `internal/webui/dist/`.

### Build and test tiers

| Tier | Command | Needs |
|---|---|---|
| Unit | `go test -short ./...` | Go only |
| Integration | `HARNESS_TEST_PG_DSN="postgres://…" go test ./...` | Postgres with pgvector (`CREATE EXTENSION vector`) |
| Race | `go test -race ./...` | Postgres for the DB-backed packages |
| Console smoke | `go test -tags browser -run TestConsole ./internal/webui` | a browser (`HARNESS_SMOKE_CHROME` or local Chrome) |

Postgres-backed tests skip when `HARNESS_TEST_PG_DSN` is unset; each test gets
its own throwaway database. `go test ./internal/database/postgres` includes the
migration-from-zero and idempotency checks. Keep new DB tests parallel and add
new migrations to both `internal/database/postgres/migrations/` and the
expected list in `migrations_pg_test.go`.

## Before a pull request

Run the same gates CI enforces:

```bash
gofmt -l .                       # must be empty
go vet ./...
go test -short ./...             # unit tier
HARNESS_TEST_PG_DSN=… go test -race ./...   # full suite against Postgres
golangci-lint run                # linters (v2 config in .golangci.yml)
govulncheck ./...                # reachable CVEs
sh scripts/deadcode-check.sh     # unreachable code; add a reason to .deadcode-allow only when justified
```

The console smoke tests run under the `browser` build tag. Install
`golangci-lint` (v2) and `govulncheck` (`go install golang.org/x/vuln/cmd/govulncheck@latest`)
if you don't have them. Go source uses LF endings, enforced by `.gitattributes`
— don't commit CRLF.

### Deeper IDE inspections

CI also carries an advisory Qodana job (`jetbrains/qodana-go:2026.3`,
schedule/web only, `allow_failure: true`) for GoLand-level inspections beyond
the linters. It reads `qodana.yaml`, excludes generated files and the embedded
web UI, and requires a `QODANA_TOKEN` CI variable (Qodana for Go is licensed);
the committed baseline is `.qodana/baseline.sarif.json` and the refresh steps
are in `.qodana/README.md`.

For the same deeper pass locally, run **Tools → Qodana → Try Code Analysis with
Qodana** (or **Code → Inspect Code**) in GoLand on `cmd/` and `internal/`, and
review the findings for your change; keep new findings out of the baseline.
Baseline updates are reviewed like code.

## Commits and pull requests

- Branch from `main`; one focused topic per PR. Rebase on current `main` before
  requesting review.
- Write imperative, scoped commit subjects. Reference the issue in the body
  (`Closes #NN` or `Part of #NN`), not as prose in source comments.
- The PR description says what changed, why, and how it was tested; include
  the security impact when a change touches a gate, scope, audit or the
  console.
- Behavior changes come with tests. Table-driven tests match the codebase;
  assert real behavior, not just line coverage. Keep shared package coverage
  at or above the project floors.
- Do not commit generated artifacts, local configs, `.env` files, operator
  keys, CI tokens or real engagement data.
- No attribution trailers in commits, and no tool/AI mentions in source or
  messages.

## Generic-code rules

The tracked tree is public-ready and generic:

- No real lab hostnames, internal IPs, organization names, personal names or
  tokens in code, tests, fixtures or docs. Use documentation ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private ranges
  (`10.x.x.x`, `172.16.x.x`) in tests and examples.
- No dev-process prose, roadmaps, plans or discussion links in tracked files.
  Comments should be terse and explain the code.
- Keep the code standard-library-first and idiomatic Go. Prefer an existing
  seam over a new dependency; new dependencies need a clear reason and their
  licence added to `NOTICE` and `third_party/licenses/`.
- Never print or read credentials; redact secrets in errors, logs, activity
  events and evidence.

## Scope

tester-harness is the MCP server and its tool definitions — no embedded LLM, no
web build step; the MCP client is the brain. New capability is an MCP tool
(YAML under `tools/`, or a built-in control-plane tool), a role, a skill, or a
knowledge-base entry. Security-sensitive behavior belongs behind the existing
gates (scope, authorization, signed Rules of Engagement, approval, sandbox,
audit chain) and should ship with a test that proves the invariant.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

By contributing you agree your work is licensed under the MIT License (see
[LICENSE](LICENSE)). Third-party content and attribution are recorded in
[NOTICE](NOTICE).
