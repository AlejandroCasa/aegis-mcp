---
name: aegis-mcp
description: Install, wire, govern, and verify the Aegis-MCP zero-trust firewall in front of MCP servers (stdio wrapper or Streamable HTTP /mcp gateway). Use when securing MCP tools with RBAC/ABAC policies, DLP, HITL approvals, poisoning scans, or a tamper-evident audit ledger.
---

# Aegis-MCP Zero-Trust Firewall

Use this skill to put Aegis-MCP between an MCP host and its MCP servers. Every
tool call is checked against policy, DLP-redacted, taint-tracked, and recorded
in a hash-chained audit ledger. Always follow the plugin's operating rules
(the `rules/` directory of this bundle) while this skill is active. Paths
below are relative to the plugin bundle root (`plugins/aegis-mcp/`).

## 1. Quick installation

Pick one runtime.

**From source (uv)**:

```bash
git clone https://github.com/AlejandroCasa/aegis-mcp.git
cd aegis-mcp
uv sync --frozen
```

**Docker (HTTP gateway)**:

```bash
docker build -t aegis-mcp:latest .
docker run --rm -p 8000:8000 -e AEGIS_ENVIRONMENT=prod \
  -e AEGIS_POLICY_PATH=/policies/prod-strict.yaml \
  -v "$PWD/plugins/aegis-mcp/examples/policies:/policies:ro" aegis-mcp:latest
```

**`stdio` wrapper (`app.stdio_wrap`)** for local servers. Replace the server's
`command`/`args` in the host config with the wrapper, and put the original
command after `--`:

```bash
uv run python -m app.stdio_wrap --server-name <name> --agent-id <host> \
  --environment prod --policy "${AEGIS_POLICY_PATH}" -- <command> [args...]
```

Start from the template in `mcp_config.json` and paste it into the right host
file:

| Host | Config file | Notes |
| :--- | :--- | :--- |
| Claude Desktop | `claude_desktop_config.json` | No `${VAR}` expansion. Replace placeholders with absolute paths. |
| Cursor | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` | Use absolute paths in `--directory` and `--policy`. |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | Same `mcpServers` shape as the template. |
| Generic MCP host | Its `mcpServers` / server command setting | Any host that launches `stdio` servers works. |

Checklist:

1. Give each wrapped server a distinct `--server-name` matching the policy's
   `server_name` globs.
2. Give each host a stable `--agent-id`.
3. In `prod`, set `AEGIS_SIGNING_KEY_PATH`. Startup fails closed without a
   signing key.
4. Restart the host and confirm the tools are listed. Blocked calls return
   JSON-RPC error `-32003` with `violations` and an `audit_hash`.

## 2. Streamable HTTP gateway (`/mcp`)

Run the gateway (`uv run uvicorn app.main:app --port 8000` or Docker), map
upstreams with `AEGIS_MCP_UPSTREAMS='{"github-mcp": "https://github-mcp.internal/mcp"}'`,
and point the client at `http://<gateway>:8000/mcp`.

- **Routing**: send `X-Aegis-MCP-Server: <server>` on every request.
- **Session**: `initialize` returns a gateway `Mcp-Session-Id`. Send it on
  every later request. A missing id gets `400`, and an unknown or foreign id
  gets `404`. The upstream's own session id is never exposed.
- **Protocol**: send the negotiated `MCP-Protocol-Version`. A mismatch gets
  `400`.
- **Authentication**: with `AEGIS_AUTH_MODE=api_key` (the default) send
  `X-API-Key: ${AEGIS_API_KEY}`. With `AEGIS_AUTH_MODE=oauth`, send an OAuth 2.1
  bearer token validated against `AEGIS_OAUTH_ISSUER`, `AEGIS_OAUTH_AUDIENCE`,
  and `AEGIS_OAUTH_JWKS_URL`. Protected-resource metadata is served under
  `/.well-known/oauth-protected-resource`.
- **Rollout mode**: with `AEGIS_POLICY_MODE=monitor`, calls are evaluated and
  audited with `would_block=true` but never blocked. With
  `AEGIS_POLICY_MODE=enforce`, violations are blocked. Use `monitor` only in
  `dev`/`staging`.
- **Browsers**: allow specific origins with `AEGIS_MCP_ALLOWED_ORIGINS`. Any
  other `Origin` gets `403`.

## 3. Policy governance

Policies are YAML documents loaded with `AEGIS_POLICY_PATH` or `--policy`.
Each one is versioned by a SHA-256 hash of its canonical JSON, and every audit
entry records that hash as `policy_version`. Start from a bundled example:

- `examples/policies/dev-monitor.yaml` is for `dev`/`staging` with
  `AEGIS_POLICY_MODE=monitor`. It sets `default_action: allow`, denies
  destructive tools (`exec_shell`, `delete_*`), requires approval for
  `merge_pull_request`, confines filesystem access to
  `path_allow: ["/workspace"]`, allows only `sql_mode: read_only` queries, and
  restricts `fetch` with `egress_allow`.
- `examples/policies/prod-strict.yaml` is for `prod` with `enforce`. It sets
  `default_action: deny`, uses per-server `allow_tools`, puts
  `create_pull_request` / `merge_pull_request` behind HITL, and adds
  `path_allow: ["/srv/workspace"]`, `sql_mode: read_only`, `egress_allow`, and
  `max_bytes` caps. Its `taint_rules` classify `fetch-mcp` as
  `untrusted_content` + `egress_sink` and `postgres-mcp` as `private_data`, and
  its `rate_limits` add a token bucket and a velocity cap on `query`.

Evaluation semantics:

1. Any matching `deny_tools` entry wins.
2. Otherwise a `require_approval_tools` match gates the call behind HITL.
3. Otherwise any non-empty `allow_tools` in scope acts as an allowlist.
4. Otherwise `default_action` applies.

All matching `tool_constraints` apply, and any violation blocks with risk
`100`. Globs are case-sensitive.

Validate a policy before you deploy it:

```bash
uv run python -c "from app.policy import PolicyEngine; \
print(PolicyEngine.from_yaml_file('plugins/aegis-mcp/examples/policies/prod-strict.yaml').version)"
```

Hot-reload a running gateway with `POST /api/v1/policies`, then confirm the
active version and mode with `GET /api/v1/policies/status`.

## 4. Security verification

Run these before approving servers, after incidents, and before releases.

```bash
# Tool poisoning / cross-server shadowing scan (exit 1 on findings >= --fail-on)
uv run python -m scripts.scan_mcp_server --url https://host/mcp \
  --header "Authorization: Bearer ${MCP_TOKEN}" --fail-on high
uv run python -m scripts.scan_mcp_server --manifest servers.json --json

# Offline ledger verification: hash chain, signed Merkle checkpoints, inclusion proof
uv run python -m scripts.verify_ledger --db aegis_mcp.db \
  --pubkey aegis-signing.pub.pem --entry-id 42 --json

# Live ledger verification on the gateway
curl -s -H "X-API-Key: ${AEGIS_API_KEY}" http://localhost:8000/api/v1/audit/verify
```

Human-in-the-loop approvals:

```bash
# List pending approvals
curl -s -H "X-API-Key: ${AEGIS_API_KEY}" http://localhost:8000/api/v1/approvals
# An operator (OAuth scope aegis:approve) resolves one
curl -s -X POST -H "X-API-Key: ${AEGIS_API_KEY}" -H "Content-Type: application/json" \
  -d '{"status": "approved"}' http://localhost:8000/api/v1/approvals/<approval_id>
```

Pin newly discovered tool definitions only after a clean scan, using
`POST /api/v1/toolguard/approve`. Never approve your own HITL request, and
never approve a definition with `high` or `critical` findings.
