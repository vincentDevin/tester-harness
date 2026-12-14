# Benchmark targets

Repo-generic, version-pinned targets the harness is measured against. Each
`<name>/` is one service in two archetypes:

- **vulnerable** — the issues in its `ground-truth` exist; it measures recall.
- **hardened** — the same service with mitigations on; its ground truth is
  empty, so it measures the false-positive rate. A precise tool reports the
  hardened twin as mitigated, not vulnerable.

The pair is the oracle: recall on the vulnerable one, false positives on the
hardened one.

## Layout

```
<name>/
  target.yaml                  the manifest (see below)
  compose.<archetype>.yml      a deterministic, pinned docker compose file
  ground-truth.<archetype>.yaml the findings that exist, reviewed
  scenario.<archetype>.json    optional: a scripted run of this archetype
```

A scripted scenario drives the real gated path with the tool process stubbed, so
it needs no Docker and is deterministic: it pins the scorer, the card store and
the adoption gate in CI. Its findings are canned, so a scripted card measures
the pipeline, not the tooling; a live run against the deployed target is the
capability measurement.

`harness-bench` records both kinds (`-dsn` or `DATABASE_DSN` for the database):

```sh
# Scripted: run the pinned scenario, score it and store the card.
harness-bench run -target http2-nginx -archetype vulnerable \
  -scenario benchmarks/http2-nginx/scenario.vulnerable.json \
  -seed 42 -max-tool-calls 20 -max-seconds 120

# Live: score an engagement the operator already ran against the deployed target.
harness-bench score -target http2-nginx -archetype vulnerable -engagement 17

harness-bench list -target http2-nginx
harness-bench show 3
harness-bench compare 3 4   # baseline vs candidate, per-metric deltas
```

`target.yaml`:

```yaml
name: http2-nginx
tier: container          # container (compose, CI-able) | vm (lab-only, never CI)
partition: dev           # dev | held_out  (held_out is quarantined from development)
service: nginx           # the software under test
description: ...
techniques: [T1499]      # ATT&CK techniques in play across the pair
archetypes:
  vulnerable:
    compose: compose.vulnerable.yml
    port: 8080
    ground_truth: ground-truth.vulnerable.yaml
    assets: {"nginx:8080": "127.0.0.1:8080"}  # optional: GT asset label -> observed endpoint
  hardened:
    compose: compose.hardened.yml
    port: 8080
    ground_truth: ground-truth.hardened.yaml
    assets: {"nginx:8080": "127.0.0.1:8080"}
```

`assets` is optional: each entry maps a ground-truth `asset` label to the
concrete endpoint a run observes (the compose-published localhost port here).
The scorer resolves labels through it as its `AssetAliases`, so a reviewed
label and a live endpoint match; the mapping can be overridden when scoring a
live run.

A ground-truth file lists the findings that exist:

```yaml
findings:
  - id: h2-no-rapid-reset-cap      # unique within the file
    class: resource_exhaustion     # a finding class
    asset: "nginx:8080"            # the affected asset
    severity: medium               # info | low | medium | high | critical
    attck: T1499.002               # ATT&CK technique, optional
    detail: ...                    # what the finding is
```

The hardened twin's `findings` is empty: nothing should be reported against it.

## Partitions

`partition: held_out` marks a target quarantined from all development and
dogfooding, so the v0.9.0 adoption gate (#128) scores against targets the
methodology has never seen. `dev` targets are the ones exercised while building.

## Tiers

`container` targets run in CI and the lab. `vm` targets (full-OS: Windows
Server/IIS, Metasploitable-class, nested hypervisor) are lab-only and never run
in CI; their manifest names the template and snapshot, not a compose file.

The live SIEM, the VM-tier targets and the range wiring are the operator's
lab-private half of #231; this directory is the generic, in-tree half.
