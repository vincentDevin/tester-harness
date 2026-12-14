# tester-harness — common tasks. See SETUP.md.
# Docker is the zero-config path. Native targets need Go 1.27+ and a Postgres.
# (make is optional: every target maps to a plain docker/go command in SETUP.md,
# which is the path on Windows, where make is usually absent.)

GO ?= go
GO_SRC := cmd internal
DEADCODE := golang.org/x/tools/cmd/deadcode@v0.53.0

.DEFAULT_GOAL := help

.PHONY: help up down logs doctor ps build tools run run-doctor fmt check test cover deadcode clean

help: ## List targets
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-11s %s\n",$$1,$$2}'

# --- Docker: Postgres (pgvector) + harness (:8081) + Kali sandbox ---

up: ## Build and start the whole stack (detached)
	docker compose up --build -d

down: ## Stop and remove the stack
	docker compose down

logs: ## Follow harness logs
	docker compose logs -f harness

doctor: ## Run preflight checks inside the running harness container
	docker compose exec harness harness --doctor

ps: ## Show stack status
	docker compose ps

# --- Native: Go toolchain + your own Postgres (set DATABASE_DSN) ---

build: tools ## Build the server, CLI and probe binaries
	$(GO) build -o harness ./cmd/harness
	$(GO) build -o harness-stdio ./cmd/harness-stdio
	$(GO) build -o harness-signoff ./cmd/harness-signoff
	$(GO) build -o harness-cli ./cmd/harness-cli

PROBES := capture-proxy grpc-probe h2-probe screenshot-probe harness-verify harness-bench

tools: ## Build the probe/client binaries into bin/
	@mkdir -p bin
	@for p in $(PROBES); do $(GO) build -o bin/$$p ./cmd/$$p || exit 1; done
	@echo "built bin/: $(PROBES)"

run: build ## Build, then run the HTTP server
	./harness --config config.yaml

run-doctor: build ## Build, then run preflight checks natively
	./harness --doctor

# --- Checks: the same gate set CI enforces ---

fmt: ## Format Go source
	gofmt -w $(GO_SRC)

check: ## gofmt + vet + race tests (the merge bar)
	@test -z "$$(gofmt -l $(GO_SRC))" || { echo "gofmt-dirty:"; gofmt -l $(GO_SRC); exit 1; }
	$(GO) vet ./...
	$(GO) test -race -count=1 ./...

test: ## Run tests (race)
	$(GO) test -race -count=1 ./...

cover: ## Coverage by package (set HARNESS_TEST_PG_DSN for the Postgres-backed tests)
	$(GO) test -count=1 -coverprofile=coverage.out ./...
	GO=$(GO) sh scripts/coverage.sh coverage.out coverage.filtered.out

deadcode: ## Fail on unreachable code (allowed exceptions: .deadcode-allow)
	GO=$(GO) DEADCODE=$(DEADCODE) sh scripts/deadcode-check.sh

clean: ## Remove built binaries
	rm -f harness harness-stdio harness-cli *.exe bin/$(PROBES)
