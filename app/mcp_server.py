"""Standalone stdio Model Context Protocol (MCP) server for Aegis-MCP.

Exposes Aegis-MCP's Zero-Trust firewall, deterministic DLP redactor, static
tool-poisoning scanner, SHA-256 hash-chained audit verifier, and policy status
introspection directly as MCP tools over newline-delimited JSON-RPC 2.0
``stdio``::

    uv run python -m app.mcp_server

All diagnostic logging is routed to ``stderr`` so ``stdout`` carries only valid
JSON-RPC 2.0 frames.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import IO, Any, Literal, cast

from pydantic import ValidationError

from app.config import settings
from app.firewall import MCPFirewall
from app.jsonrpc import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    MAX_REQUEST_BYTES,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    JsonRpcError,
    error_response,
)
from app.poisoning import ScanReport, scan_manifest
from app.policy import build_policy_engine
from app.redactor import redact_payload, redact_text
from app.schemas import Environment, MCPToolCallRequest
from app.stdio_wrap import encode, read_lines
from app.streamable import SUPPORTED_PROTOCOL_VERSIONS

SERVER_NAME = "aegis-mcp"
SERVER_VERSION = "0.2.0"
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
SERVER_INSTRUCTIONS = (
    "Aegis-MCP provides Zero-Trust security inspection, deterministic PII/secret "
    "DLP redaction, static MCP manifest poisoning analysis, and cryptographic "
    "audit-ledger verification. Use aegis_inspect_tool_call before executing "
    "untrusted tool calls, aegis_redact_sensitive_data for read-only scrubbing, "
    "and aegis_scan_mcp_manifest to audit third-party MCP server definitions."
)

_ENVIRONMENTS: tuple[Environment, ...] = ("dev", "staging", "prod")

ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "aegis_inspect_tool_call",
        "description": (
            "Evaluate a proposed MCP tool invocation against Aegis-MCP's "
            "Zero-Trust firewall (prompt injection, path traversal, destructive "
            "SQL, shell command injection, obfuscation decoding, RBAC/ABAC "
            "policies, session taint tracking, and deterministic DLP redaction) "
            "and append an immutable record to the SHA-256 hash-chained audit "
            "ledger. Use this before executing untrusted or high-risk MCP tool "
            "calls. Do NOT use this for read-only text scrubbing without "
            "auditing (use aegis_redact_sensitive_data instead) or for static "
            "manifest scanning (use aegis_scan_mcp_manifest instead)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": (
                        "Target MCP server identifier (for example, "
                        "'postgres-mcp' or 'filesystem-mcp')."
                    ),
                },
                "tool_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": (
                        "Name of the MCP tool being evaluated (for example, "
                        "'query_db' or 'read_file')."
                    ),
                },
                "arguments": {
                    "type": "object",
                    "default": {},
                    "description": (
                        "JSON arguments object to inspect and DLP-sanitize."
                    ),
                },
                "agent_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "default": "mcp-client",
                    "description": "Identifier of the calling agent.",
                },
                "environment": {
                    "type": "string",
                    "enum": ["dev", "staging", "prod"],
                    "default": "dev",
                    "description": "Execution environment for RBAC/ABAC evaluation.",
                },
                "session_id": {
                    "type": "string",
                    "maxLength": 1024,
                    "default": "",
                    "description": (
                        "Optional session identifier for toxic-flow taint tracking."
                    ),
                },
            },
            "required": ["server_name", "tool_name"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Inspect MCP Tool Call",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "aegis_redact_sensitive_data",
        "description": (
            "Deterministically redact PII and secrets (emails, Luhn-validated "
            "credit cards, ISO 7064 mod-97 IBANs, Spanish DNI/NIE, JWTs, PEM "
            "private keys, cloud/API tokens, E.164 phone numbers, and "
            "high-entropy secrets) from free-form text or a JSON object. "
            "Read-only and idempotent; does not write to the audit ledger. "
            "Provide at least one of 'text' or 'payload'. Do NOT use this when "
            "you need threat scoring or RBAC enforcement (use "
            "aegis_inspect_tool_call instead)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Optional free-form string to redact.",
                },
                "payload": {
                    "type": "object",
                    "description": "Optional JSON object to redact recursively.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Redact PII and Secrets (DLP)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "aegis_scan_mcp_manifest",
        "description": (
            "Statically scan an MCP server manifest (server instructions, "
            "tools, prompts, and resources) for tool poisoning, hidden "
            "instruction tags, concealment directives, Unicode bidi/tag "
            "smuggling, context-siphoning parameters, and cross-server "
            "shadowing. Read-only and deterministic. Use this when auditing "
            "third-party or newly discovered MCP server definitions before "
            "trusting them. Do NOT use this for live runtime tool-call "
            "arguments (use aegis_inspect_tool_call instead)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Identifier of the MCP server being audited.",
                },
                "manifest": {
                    "type": "object",
                    "description": (
                        "Server manifest containing optional 'instructions' "
                        "(string) and 'tools', 'prompts', 'resources', or "
                        "'resourceTemplates' lists."
                    ),
                },
                "foreign_tools": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                    "description": (
                        "Optional tool names from other trusted servers to "
                        "detect name collisions and cross-server shadowing."
                    ),
                },
            },
            "required": ["server_name", "manifest"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Scan MCP Manifest for Poisoning",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "aegis_verify_audit_chain",
        "description": (
            "Cryptographically verify the SHA-256 hash chain of the Aegis-MCP "
            "SQLite audit ledger across all v1 and full-payload v2 entries. "
            "Returns validity status, total entries, legacy v1 count, latest "
            "head hash, and the first tampered entry ID if corruption is "
            "detected. Read-only; does not alter ledger state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Verify Cryptographic Audit Chain",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "aegis_get_policy_status",
        "description": (
            "Return the active Aegis-MCP runtime security configuration: "
            "deployment environment, enforcement mode ('enforce' or 'monitor'), "
            "fail-closed state, RFC 8785 canonical policy SHA-256 version, "
            "block threshold score, and DLP/taint/rate-limit feature flags. "
            "Read-only status check; does not inspect calls or mutate policy."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Active Policy Status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
)


def _json_text_result(
    payload: dict[str, Any], *, is_error: bool = False
) -> dict[str, Any]:
    """Wrap a JSON-serializable dict in a standard MCP tool result envelope."""
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, sort_keys=True),
            }
        ],
        "isError": is_error,
    }


def _negotiate_version(params: Any) -> str:
    """Select a supported MCP protocol version from ``initialize`` params."""
    if isinstance(params, Mapping):
        requested = params.get("protocolVersion")
        if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
            return requested
    return DEFAULT_PROTOCOL_VERSION


def _ok(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 success response."""
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _err(request_id: Any, code: int, message: str) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response."""
    return error_response(request_id, JsonRpcError(code, message).to_object())


def _tool_error(message: str) -> dict[str, Any]:
    """Build an MCP tool-level error response (``isError: true``)."""
    return _json_text_result({"error": message}, is_error=True)


def _require_non_empty_str(args: Mapping[str, Any], key: str) -> str:
    """Extract a required non-empty string field or raise ValueError."""
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{key}' must be a non-empty string.")
    return value


class AegisMCPServer:
    """Standalone JSON-RPC 2.0 stdio MCP server backed by ``MCPFirewall``."""

    def __init__(self, firewall: MCPFirewall | None = None) -> None:
        """Initialize the MCP server with an existing or default firewall."""
        self.firewall = firewall or MCPFirewall()
        self._handlers: dict[str, ToolHandler] = {
            "aegis_inspect_tool_call": self._tool_inspect,
            "aegis_redact_sensitive_data": self._tool_redact,
            "aegis_scan_mcp_manifest": self._tool_scan_manifest,
            "aegis_verify_audit_chain": self._tool_verify_chain,
            "aegis_get_policy_status": self._tool_policy_status,
        }

    def close(self) -> None:
        """Release underlying firewall resources."""
        self.firewall.close()

    def _tool_inspect(self, args: dict[str, Any]) -> dict[str, Any]:
        """Run ``MCPFirewall.inspect`` on a proposed MCP tool call."""
        raw_args = args.get("arguments", {})
        if not isinstance(raw_args, dict):
            return _tool_error("'arguments' must be a JSON object.")
        payload: dict[str, Any] = {
            "server_name": args.get("server_name"),
            "tool_name": args.get("tool_name"),
            "arguments": raw_args,
            "agent_id": args.get("agent_id", "mcp-client"),
            "environment": args.get("environment", settings.environment),
            "session_id": args.get("session_id", ""),
        }
        try:
            request = MCPToolCallRequest.model_validate(payload)
        except ValidationError as exc:
            return _tool_error(f"Invalid tool call request: {exc.errors()[0]['msg']}")
        verdict = self.firewall.inspect(request)
        return _json_text_result(verdict.model_dump(mode="json"))

    def _tool_redact(self, args: dict[str, Any]) -> dict[str, Any]:
        """Scrub PII and secrets from text and/or a JSON object."""
        text = args.get("text")
        payload = args.get("payload")
        if text is None and payload is None:
            return _tool_error("Provide at least one of 'text' or 'payload'.")
        result: dict[str, Any] = {}
        categories: set[str] = set()
        if text is not None:
            if not isinstance(text, str):
                return _tool_error("'text' must be a string.")
            clean_text, text_cats = redact_text(text)
            result["sanitized_text"] = clean_text
            categories.update(text_cats)
        if payload is not None:
            if not isinstance(payload, dict):
                return _tool_error("'payload' must be a JSON object.")
            clean_payload, payload_cats = redact_payload(payload)
            result["sanitized_payload"] = clean_payload
            categories.update(payload_cats)
        result["redacted_categories"] = sorted(categories)
        result["redacted"] = bool(categories)
        return _json_text_result(result)

    def _tool_scan_manifest(self, args: dict[str, Any]) -> dict[str, Any]:
        """Scan an MCP server manifest for tool poisoning and shadowing."""
        try:
            server_name = _require_non_empty_str(args, "server_name")
        except ValueError as exc:
            return _tool_error(str(exc))
        manifest = args.get("manifest")
        if not isinstance(manifest, dict):
            return _tool_error("'manifest' must be a JSON object.")
        raw_foreign = args.get("foreign_tools", [])
        if not isinstance(raw_foreign, list) or not all(
            isinstance(item, str) for item in raw_foreign
        ):
            return _tool_error("'foreign_tools' must be an array of strings.")
        findings = scan_manifest(server_name, manifest, frozenset(raw_foreign))
        report = ScanReport(tuple(findings))
        return _json_text_result(
            {
                "server_name": server_name,
                "risk_score": report.risk_score,
                "blocked": report.risk_score >= settings.block_threshold_score,
                "finding_count": len(findings),
                "findings": [finding.as_dict() for finding in findings],
            }
        )

    def _tool_verify_chain(self, _args: dict[str, Any]) -> dict[str, Any]:
        """Verify the cryptographic SHA-256 hash chain of the audit ledger."""
        verification = self.firewall.verify_chain()
        return _json_text_result(verification.model_dump(mode="json"))

    def _tool_policy_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        """Return active policy engine posture and feature flags."""
        document, version, fail_closed = self.firewall.policy_engine.snapshot()
        return _json_text_result(
            {
                "environment": settings.environment,
                "policy_mode": settings.policy_mode,
                "policy_version": version,
                "fail_closed": fail_closed,
                "default_action": document.default_action,
                "rule_count": len(document.rules),
                "block_threshold_score": settings.block_threshold_score,
                "dlp_redaction_enabled": settings.enable_dlp_redaction,
                "taint_tracking_enabled": settings.enable_taint_tracking,
                "rate_limit_enabled": settings.rate_limit_enabled,
            }
        )

    def _dispatch_tool_call(self, request_id: Any, params: Any) -> dict[str, Any]:
        """Validate and execute a ``tools/call`` JSON-RPC request."""
        if not isinstance(params, Mapping):
            return _err(request_id, INVALID_PARAMS, "Invalid params")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or name not in self._handlers:
            return _err(request_id, INVALID_PARAMS, f"Unknown tool: {name}")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _err(request_id, INVALID_PARAMS, "Tool arguments must be an object")
        return _ok(request_id, self._handlers[name](arguments))

    def handle_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC 2.0 object; ``None`` for notifications."""
        if message.get("jsonrpc") != "2.0" or not isinstance(
            message.get("method"), str
        ):
            return _err(message.get("id"), INVALID_REQUEST, "Invalid JSON-RPC request")
        method = cast(str, message["method"])
        if "id" not in message:
            return None
        request_id = message["id"]
        params = message.get("params")
        if method == "initialize":
            return _ok(
                request_id,
                {
                    "protocolVersion": _negotiate_version(params),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                    "instructions": SERVER_INSTRUCTIONS,
                },
            )
        if method == "ping":
            return _ok(request_id, {})
        if method == "tools/list":
            return _ok(request_id, {"tools": list(TOOLS)})
        if method == "tools/call":
            return self._dispatch_tool_call(request_id, params)
        return _err(request_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def handle_line(self, line: bytes | None) -> dict[str, Any] | None:
        """Parse and dispatch one newline-delimited JSON-RPC frame."""
        if line is None:
            return _err(None, INVALID_REQUEST, "Request exceeds size limit")
        stripped = line.strip()
        if not stripped:
            return None
        try:
            decoded = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _err(None, PARSE_ERROR, "Parse error")
        if not isinstance(decoded, dict):
            return _err(None, INVALID_REQUEST, "JSON-RPC object expected")
        return self.handle_request(decoded)

    def serve(self, stdin: IO[bytes], stdout: IO[bytes]) -> int:
        """Read newline-delimited JSON-RPC frames from ``stdin`` until EOF."""
        for line in read_lines(stdin, MAX_REQUEST_BYTES):
            reply = self.handle_line(line)
            if reply is not None:
                stdout.write(encode(reply))
                stdout.flush()
        return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for ``python -m app.mcp_server``."""
    parser = argparse.ArgumentParser(
        prog="python -m app.mcp_server",
        description="Run Aegis-MCP as a standalone stdio MCP server.",
    )
    parser.add_argument(
        "--environment",
        choices=_ENVIRONMENTS,
        default=settings.environment,
        help="Deployment environment (dev, staging, prod).",
    )
    parser.add_argument(
        "--policy",
        default=settings.policy_path,
        help="Optional YAML RBAC/ABAC policy file path.",
    )
    parser.add_argument(
        "--db-path",
        default=settings.db_path,
        help="SQLite WAL audit ledger database path.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for the standalone stdio MCP server."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    args = build_parser().parse_args(argv)
    environment = cast(Literal["dev", "staging", "prod"], args.environment)
    policy_engine = build_policy_engine(args.policy, environment)
    firewall = MCPFirewall(db_path=args.db_path, policy_engine=policy_engine)
    server = AegisMCPServer(firewall=firewall)
    try:
        return server.serve(sys.stdin.buffer, sys.stdout.buffer)
    finally:
        server.close()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
