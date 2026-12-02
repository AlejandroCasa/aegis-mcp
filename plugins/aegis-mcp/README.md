# Aegis-MCP Zero-Trust Firewall Plugin

Aegis-MCP is a zero-trust security gateway for Model Context Protocol (MCP)
servers. It sits between your MCP host (Claude Desktop, Cursor, Windsurf, or
any MCP client) and the servers it calls, and inspects every tool call with:

- **RBAC / ABAC policies**: per-agent, per-server, and per-environment
  allow/deny/approval matrices, plus argument constraints (`path_allow`,
  `sql_mode: read_only`, `egress_allow`, `max_bytes`, `max_items`).
- **DLP redaction** of secrets, tokens, emails, and IBANs in arguments and
  replies.
- **Tool-poisoning and drift defense**: definition pinning, poisoning scans,
  and cross-server shadowing checks.
- **Toxic-flow taint tracking**, which blocks egress once a session holds both
  untrusted content and private data (the "lethal trifecta").
- **Human-in-the-loop (HITL) approvals** for sensitive tools.
- **Tamper-evident audit**: a SHA-256 hash chain with Ed25519-signed Merkle
  checkpoints.

## Bundle contents

| Path | Purpose |
| :--- | :--- |
| [`plugin.json`](plugin.json) | Marketplace manifest. |
| [`skills/aegis-mcp/SKILL.md`](skills/aegis-mcp/SKILL.md) | Agent skill: install, wire, govern, and verify Aegis-MCP. |
| `rules/` | Zero-trust operating rules for agents while the plugin is active. |
| [`mcp_config.json`](mcp_config.json) | `mcpServers` template for the `stdio` wrapper. |
| [`examples/policies/dev-monitor.yaml`](examples/policies/dev-monitor.yaml) | Permissive dev/staging policy for shadow (`monitor`) rollouts. |
| [`examples/policies/prod-strict.yaml`](examples/policies/prod-strict.yaml) | Default-deny production policy. |
| [`assets/logo.svg`](assets/logo.svg) | Plugin logo. |

## Installation

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/), or Docker.

```bash
git clone https://github.com/AlejandroCasa/aegis-mcp.git
cd aegis-mcp
uv sync --frozen
```

To run the HTTP gateway in a container instead:

```bash
docker build -t aegis-mcp:latest .
docker run --rm -p 8000:8000 \
  -e AEGIS_ENVIRONMENT=prod \
  -e AEGIS_POLICY_PATH=/policies/prod-strict.yaml \
  -e AEGIS_API_KEY="${AEGIS_API_KEY}" \
  -v "$PWD/plugins/aegis-mcp/examples/policies:/policies:ro" \
  aegis-mcp:latest
```

## Wrapping local `stdio` servers (`app.stdio_wrap`)

`app.stdio_wrap` launches the real MCP server as a child process
(`shell=False`, with all `AEGIS_*` secrets removed from its environment). Each
`tools/call`, `resources/read`, and `prompts/get` request goes through the full
firewall pipeline. Blocked calls never reach the server and come back as
JSON-RPC error `-32003`.

```bash
uv run python -m app.stdio_wrap --server-name filesystem-mcp --agent-id cursor \
  --environment prod --policy "${AEGIS_POLICY_PATH}" \
  -- npx -y @modelcontextprotocol/server-filesystem "${WORKSPACE_DIR}"
```

[`mcp_config.json`](mcp_config.json) shows the same setup as an `mcpServers`
entry. Copy it into your host's MCP configuration (Claude Desktop
`claude_desktop_config.json`, Cursor `.cursor/mcp.json`, Windsurf
`mcp_config.json`) and replace each `${...}` placeholder with an absolute path
on your machine if your host doesn't expand environment variables:

| Placeholder | Meaning |
| :--- | :--- |
| `${AEGIS_MCP_HOME}` | Your checkout of this repository. |
| `${AEGIS_POLICY_PATH}` | Policy YAML, e.g. `examples/policies/prod-strict.yaml`. |
| `${AEGIS_DB_PATH}` | SQLite audit ledger location. |
| `${AEGIS_SIGNING_KEY_PATH}` | Ed25519 checkpoint signing key. It is required in `prod`, and startup fails closed without it. |
| `${AEGIS_AGENT_ID}` | Stable identifier of the calling host, e.g. `claude-desktop`. |
| `${WORKSPACE_DIR}` | Directory the filesystem server may expose. |

## Streamable HTTP gateway (`/mcp`)

Start the gateway with `uv run uvicorn app.main:app --port 8000` (or the
container above). Then point any Streamable HTTP MCP client at
`http://<gateway>:8000/mcp`:

- Set `X-Aegis-MCP-Server: <server>` to pick the upstream. Upstreams are
  configured with `AEGIS_MCP_UPSTREAMS`, a JSON map of server names to URLs.
- Authenticate with `X-API-Key` (when `AEGIS_API_KEY` is set) or, with
  `AEGIS_AUTH_MODE=oauth`, an OAuth 2.1 bearer token validated against
  `AEGIS_OAUTH_ISSUER` / `AEGIS_OAUTH_AUDIENCE` / `AEGIS_OAUTH_JWKS_URL`.
- `initialize` returns a gateway `Mcp-Session-Id`. Send it on every later
  request, together with the negotiated `MCP-Protocol-Version`.
- `AEGIS_POLICY_MODE=monitor` audits `would_block=true` without blocking.
  `enforce` (the default) blocks.

## Example policies

| Policy | Environment / mode | Highlights |
| :--- | :--- | :--- |
| [`dev-monitor.yaml`](examples/policies/dev-monitor.yaml) | `dev`/`staging`, `monitor` | `default_action: allow`, a destructive-tool denylist, HITL for repository merges, workspace `path_allow`, read-only SQL, registry-only egress. |
| [`prod-strict.yaml`](examples/policies/prod-strict.yaml) | `prod`, `enforce` | `default_action: deny`, per-server allowlists, `path_allow: /srv/workspace`, `sql_mode: read_only`, `egress_allow`, `max_bytes`, toxic-flow taint rules, query rate and velocity limits. |

Check that a policy loads before you deploy it:

```bash
uv run python -c "from app.policy import PolicyEngine; \
print(PolicyEngine.from_yaml_file('plugins/aegis-mcp/examples/policies/prod-strict.yaml').version)"
```

## Verification

```bash
# Scan a server for tool poisoning / cross-server shadowing before approving it
uv run python -m scripts.scan_mcp_server --url https://host/mcp --fail-on high
uv run python -m scripts.scan_mcp_server --manifest servers.json --json

# Verify the audit ledger offline (hash chain + signed Merkle checkpoints)
uv run python -m scripts.verify_ledger --db aegis_mcp.db --pubkey aegis-signing.pub.pem

# Verify the live ledger and review pending HITL approvals
curl -s -H "X-API-Key: ${AEGIS_API_KEY}" http://localhost:8000/api/v1/audit/verify
curl -s -H "X-API-Key: ${AEGIS_API_KEY}" http://localhost:8000/api/v1/approvals
```

See [`skills/aegis-mcp/SKILL.md`](skills/aegis-mcp/SKILL.md) for the full
agent workflow. Project documentation lives at
<https://github.com/AlejandroCasa/aegis-mcp>.
