FROM golang:1.27.5-alpine3.24 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/harness ./cmd/harness && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/harness-stdio ./cmd/harness-stdio && \
    mkdir -p /out/data

# A statically linked docker CLI: the harness drives the sandbox engine with it.
FROM docker:29.9.3-cli AS dockercli

# No shell, no package manager, non-root: only static binaries and data.
# Without a shell, no tool can ever run on this host (local transport).
FROM gcr.io/distroless/static-debian13:nonroot
WORKDIR /app
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=builder /out/harness /usr/local/bin/harness
COPY --from=builder /out/harness-stdio /usr/local/bin/harness-stdio
COPY --from=builder --chown=65532:65532 /out/data /app/data
COPY config.example.yaml ./config.yaml
COPY tools/ ./tools/
COPY roles/ ./roles/
COPY skills/ ./skills/
COPY knowledge_base/ ./knowledge_base/
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["harness"]
CMD ["--config", "config.yaml"]
