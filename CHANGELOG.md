# Changelog

All notable changes to Aegis-MCP are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Release tags (`vX.Y.Z`) are cut by
the human release train; `.github/workflows/release.yml` refuses a tag whose
version disagrees with `pyproject.toml`, `Chart.yaml` or this file.

## [Unreleased]

## [1.0.0] - 2026-12-09

General Availability. Sprints 2026-W49 and 2026-W50 turn the gateway into a
feature-complete MCP security gateway and standalone MCP server with
zero-friction distribution and an automated, signed release train. With
`v1.0.0` the repository enters **Maintenance Mode**: only security fixes,
dependency updates and bug fixes ship as `1.0.x` patch releases.

### Added

- **Standalone MCP server**: `python -m app.mcp_server` (also
  `uvx aegis-mcp-gateway`) is a newline-delimited JSON-RPC 2.0 `stdio` MCP
  server with 5 tools: `aegis_inspect_tool_call`,
  `aegis_redact_sensitive_data`, `aegis_scan_mcp_manifest`,
  `aegis_verify_audit_chain` and `aegis_get_policy_status`. It also ships
  `glama.json`, SPDX license metadata, the Official MCP Registry `server.json`
  and the Dockerfile OCI ownership label (100% Glama Discovery Score).
- **Adversarial red-team**: a `promptfoo` L3 suite
  (`benchmarks/promptfoo/`, `scripts/run_promptfoo_redteam.py`, `make redteam`)
  with 33 cases covering direct and canonicalized prompt injection, tool
  poisoning, cross-server shadowing, lethal-trifecta taint flows, DLP bypass and
  benign controls. It runs in `make check` and CI.
- **Marketplace bundle**: `plugins/aegis-mcp/`, a publishable plugin and Agent
  Skill bundle (`plugin.json`, logo, `mcp_config.json`, `SKILL.md`, and
  `dev-monitor` / `prod-strict` example policies), plus
  `PolicyEngine.from_yaml_file`.
- **PyPI distribution**: `aegis-mcp-gateway` wheels (`uv_build`) with the
  `aegis-mcp-gateway`, `aegis-mcp`, `aegis-mcp-wrap` and `aegis-mcp-scan`
  console scripts, published through PyPI Trusted Publishing (OIDC), and a
  `pypi` package entry in `server.json`.
- **One-command client onboarding**: `aegis-mcp-wrap --install` / `--unwrap`
  (`app/client_wrap.py`) wraps the Claude Desktop and Cursor `mcpServers`
  configs in `monitor` mode. It supports `--dry-run`, writes a timestamped
  backup and an atomic config file, and installs a starter policy.
- **Shadow policy replay**: `POST /api/v1/policies/replay` (`app/replay.py`)
  dry-runs a candidate YAML policy against historical ledger entries and
  reports the impact before you switch from `monitor` to `enforce`.
- **Compliance evidence bundle**: `GET /api/v1/audit/export/bundle`
  (`app/evidence.py`) exports a deterministic `.zip` with a manifest, the
  ledger chain, OCSF events and Ed25519 Signed Tree Heads.
  `scripts/verify_ledger.py --bundle` verifies it offline, and the Cockpit UI
  has panels for both replay and bundle export.
- **Official MCP Registry automation**: `.github/workflows/release.yml`
  publishes `server.json` with `mcp-publisher login github-oidc`, and
  `scripts/check_release_version.py --require-server-json` enforces
  `server.json` version, OCI tag and PyPI version parity.
- **Dependency automation**: `.github/dependabot.yml` adds weekly `uv`,
  `github-actions` and `docker` updates with a cooldown and grouping.

### Changed

- The CI latency gate puts its throwaway ledger on tmpfs (`/dev/shm`), gates
  on `p95` while still reporting `p99`, and skips docs/legal-only pull
  requests (`scripts/ci_changed_files.py`).
- The ledger keeps a persistent WAL connection and escapes JCS strings faster.
- The PyPI package was renamed to `aegis-mcp-gateway`, because `aegis-mcp` is
  already taken on PyPI.
- Version bumped to `1.0.0` (`pyproject.toml`, `uv.lock`, OpenAPI
  `info.version`, MCP `serverInfo`, OCSF `metadata.product.version`, scanner
  `clientInfo`, Helm chart/app, `server.json`, `k8s/` labels, plugin manifest,
  `SECURITY.md` and `docs/THREAT-MODEL.md`).
- The project enters Maintenance Mode. `1.0.x` is the supported release line,
  and new feature work happens only when production demand is confirmed (see
  the deferred items in `BACKLOG.md`).

### Fixed

- Upgraded `filelock` to 4.3.3 and pinned the `make check` latency-gate flags.

## [0.2.0] - 2026-11-27

Sprint 2026-W48: from a single-endpoint firewall to a spec-compliant MCP
security gateway with a signed, verifiable audit trail and a hardened
supply chain.

### Added

- **Release & deployment**
  - Hardened Helm chart `deploy/helm/aegis-mcp` (chart/app `0.2.0`): a
    single-replica `StatefulSet` with a retained `PersistentVolumeClaim` for the
    SQLite ledger (`AEGIS_DB_PATH=/data/aegis.db`), Pod Security Standards
    `restricted` (UID/GID 10001, read-only root filesystem, `/tmp` emptyDir,
    `drop: [ALL]`, `RuntimeDefault` seccomp, no service-account token), a
    default-deny egress `NetworkPolicy` (DNS plus declared MCP upstream and
    OTLP CIDRs only, ingress on port 8000 only), `/healthz` probes and
    `NOTES.txt`. HPA/PDB ship disabled, and the chart refuses
    `replicaCount != 1` because several SQLite writers would fork the hash
    chain.
  - `policy/helm.rego` conftest policy for the rendered chart.
  - `.github/workflows/release.yml`: on `v*` tags it builds a multi-arch
    (`linux/amd64`, `linux/arm64`) image and pushes it to `ghcr.io`, generates
    a CycloneDX SBOM (Syft), signs it with cosign keyless (Sigstore OIDC),
    attests the SBOM (cosign + GitHub attestation), produces SLSA Build L3
    provenance (`slsa-github-generator`), and verifies everything after
    publishing. Jobs get least-privilege `permissions` and actions are pinned
    to exact release tags.
  - `scripts/check_release_version.py` tag/version consistency gate.
- **Gateway & transports**: firewalled JSON-RPC 2.0 MCP proxy, native MCP
  Streamable HTTP transport (`/mcp`) with an `Origin` allowlist, and a
  firewalled stdio wrapper for local MCP servers.
- **Authorization**: OAuth 2.1 resource server per the MCP authorization spec,
  a declarative per-agent/per-server RBAC matrix, argument-level ABAC tool
  constraints, fail-closed `prod` startup and shadow `monitor` mode.
- **Detection**: tool-manifest pinning against rug-pull drift, a tool
  poisoning/shadowing scanner, canonicalization, session taint tracking
  against toxic-flow exfiltration, a token-bucket rate limiter and an
  exfiltration-velocity detector.
- **DLP**: checksum-validated enterprise detectors and HMAC referential
  tokenization.
- **Human-in-the-loop**: `require_approval` policy action and a security
  webhook dispatcher.
- **Audit**: RFC 6962 Merkle checkpoints with Ed25519 Signed Tree Heads,
  inclusion proofs and OCSF export.
- **Observability**: OpenTelemetry MCP spans, SLO latency histograms,
  DLP-scrubbed JSON logs and Grafana alerts.
- **Quality gates**: a labeled OWASP / MITRE ATLAS detection corpus with a
  recall >= 0.95 / FPR <= 0.02 CI gate, and a latency benchmark suite with a
  k6 load script and a p99 <= 10 ms CI gate.
- **UI**: an editorial security cockpit (`GET /`) and audit-chain inspector.

### Changed

- Version bumped to `0.2.0` (`pyproject.toml`, OpenAPI `info.version`, OCSF
  `metadata.product.version`, `k8s/` labels).

### Fixed

- The Claude guard stop-gate no longer hangs on open non-TTY stdin pipes.

## [0.1.0] - 2026-11-17

### Added

- Initial Zero-Trust MCP firewall, deterministic DLP redactor and SHA-256
  hash-chained SQLite audit ledger, Prometheus `/metrics`, Atheris fuzzing
  harness, traffic simulator, hardened multi-stage `Dockerfile` (UID 10001),
  Kubernetes manifests, OPA/Rego policies and a 4-phase CI pipeline.

[Unreleased]: https://github.com/AlejandroCasa/aegis-mcp/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/AlejandroCasa/aegis-mcp/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/AlejandroCasa/aegis-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/AlejandroCasa/aegis-mcp/releases/tag/v0.1.0
