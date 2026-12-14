#!/usr/bin/env bash
# tester-harness installer: brings up the Docker stack, builds the CLI, and
# registers it with the MCP clients installed on this machine.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; printf '%s' "${a:-$d}"; }

usage() {
  cat <<'EOF'
Usage: ./install.sh [--no-build] [--no-setup] [--native] [--dry-run]

  --no-build   start the stack without rebuilding images
  --no-setup   do not register MCP clients
  --native     build the binaries only (requires Go and an existing Postgres)
  --dry-run    print the steps without running them
EOF
}

random_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

set_env() {
  local key="$1" value="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$value" '
    $0 ~ "^" k "=" { print k "=" v; found=1; next }
    { print }
    END { if (!found) print k "=" v }
  ' .env >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" .env
}

ensure_env() {
  if [ ! -f .env ] && [ -f .env.example ]; then
    cp .env.example .env
    chmod 600 .env
    ok "created .env from .env.example"
  fi
  [ -f .env ] || { touch .env; chmod 600 .env; }
  if ! grep -q '^HARNESS_HTTP_TOKEN=[^[:space:]]' .env 2>/dev/null; then
    set_env HARNESS_HTTP_TOKEN "$(random_token)"
    ok "generated HARNESS_HTTP_TOKEN in .env"
  fi
  chmod 600 .env
}

build_cli() {
  command -v go >/dev/null 2>&1 || die "Go is required to build the binaries."
  info "building the server, CLI and probe binaries"
  go build -o harness ./cmd/harness
  go build -o harness-stdio ./cmd/harness-stdio
  go build -o harness-signoff ./cmd/harness-signoff
  go build -o harness-cli ./cmd/harness-cli
  mkdir -p bin
  for p in capture-proxy grpc-probe h2-probe screenshot-probe harness-verify harness-bench; do
    go build -o "bin/$p" "./cmd/$p"
  done
  ok "harness-cli + probe binaries"
}

wait_health() {
  local url="http://127.0.0.1:8081/api/health" i
  command -v curl >/dev/null 2>&1 || { warn "curl not found; skipping the health wait"; return 0; }
  for i in $(seq 1 60); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      ok "server healthy"
      return 0
    fi
    sleep 1
  done
  warn "server did not become healthy in 60s; check: docker compose logs harness"
}

main() {
  local build=1 setup=1 native=0 dry=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --no-build) build=0 ;;
      --no-setup) setup=0 ;;
      --native) native=1 ;;
      --dry-run) dry=1 ;;
      --help|-h) usage; exit 0 ;;
      *) die "unknown option: $1" ;;
    esac
    shift
  done

  [ "$dry" = 1 ] && info "dry run: no changes will be made"

  if [ "$native" = 1 ]; then
    if [ "$dry" = 1 ]; then
      info "would build harness, harness-stdio, harness-signoff, harness-cli"
      exit 0
    fi
    [ -n "${DATABASE_DSN:-}" ] || die "native mode needs DATABASE_DSN (postgres://…?sslmode=disable)"
    info "building harness, harness-stdio, harness-signoff, harness-cli"
    go build -o harness ./cmd/harness
    go build -o harness-stdio ./cmd/harness-stdio
    go build -o harness-signoff ./cmd/harness-signoff
    go build -o harness-cli ./cmd/harness-cli
    mkdir -p bin
    for p in capture-proxy grpc-probe h2-probe screenshot-probe harness-verify harness-bench; do
      go build -o "bin/$p" "./cmd/$p"
    done
    ok "binaries built; start with: ./harness --config config.yaml"
    exit 0
  fi

  command -v docker >/dev/null 2>&1 || die "Docker is required (or use --native)."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required."

  if [ "$dry" = 1 ]; then
    info "would ensure .env, $([ "$build" = 1 ] && echo 'build and ')start the stack, build the CLI"
    [ "$setup" = 1 ] && info "would run: ./harness-cli setup"
    exit 0
  fi

  ensure_env

  local args=(up -d)
  [ "$build" = 1 ] && args+=(--build)
  info "docker compose ${args[*]}"
  docker compose "${args[@]}"
  wait_health

  build_cli

  if [ "$setup" = 1 ]; then
    info "registering MCP clients"
    ./harness-cli setup || warn "client setup did not complete; run ./harness-cli setup later"
  fi

  printf '\n'
  ok "tester-harness is ready"
  printf '  dashboard  http://127.0.0.1:8081/app/\n'
  printf '  mcp        http://127.0.0.1:8081/mcp\n'
  printf '  cli        ./harness-cli\n\n'
  printf 'Next: ./harness-cli            # interactive menu\n'
}

main "$@"
