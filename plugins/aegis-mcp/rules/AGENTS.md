# Aegis-MCP Zero-Trust Operational Rules

Apply these non-negotiable security controls whenever this plugin is active:

1. **Never Disable DLP Redaction**: Keep `AEGIS_ENABLE_DLP_REDACTION=true` in all environments. Never pass raw API keys, Bearer tokens, private keys, or PII through tool arguments without gateway inspection.
2. **Enforce Fail-Closed in Production**: Production gateways (`AEGIS_ENVIRONMENT=prod`) must run with `AEGIS_POLICY_MODE=enforce`, an explicit `AEGIS_POLICY_PATH`, and a configured Ed25519 signing key (`AEGIS_SIGNING_KEY_PATH`). Never fall back to allow-all in production.
3. **Verify Tool Manifests Before Approval**: Run `uv run python -m scripts.scan_mcp_server` against new or updated MCP servers before pinning or approving tool definitions (`AEGIS_TOOLGUARD_REQUIRE_APPROVAL=true` in production). Reject drifted definitions (`tool_definition_drift`) until re-audited.
4. **Enforce Least-Privilege ABAC & HITL**: Scope every MCP server with explicit `allow_tools` and `tool_constraints` (`path_allow`, `sql_mode: read_only`, `egress_allow`, `max_bytes`). Gate destructive or sensitive actions behind `require_approval_tools` with fail-closed timeouts.
5. **Preserve Cryptographic Audit Integrity**: Verify the SHA-256 hash chain and Ed25519 Merkle checkpoints regularly via `GET /api/v1/audit/verify` and `uv run python -m scripts.verify_ledger`. Never truncate or mutate `.db` audit ledgers in place.
