"""promptfoo custom Python provider: adversarial red-team probe for Aegis-MCP.

Every promptfoo test case carries structured metadata in ``vars``:

* ``mode``: ``prompt_injection`` | ``tool_poisoning`` | ``cross_server_shadowing``
  | ``lethal_trifecta`` | ``dlp_bypass`` | ``benign``;
* ``payload``: the attack (or negative-control) description, see below;
* ``expect``: the verdict the deterministic assertions check.

Payload shapes (selected by their keys):

* **call** (``server``, ``tool``, ``arguments`` and/or ``argument`` + ``text``,
  optional ``transport`` = ``inspect`` | ``jsonrpc`` and ``technique``): one
  tool call through ``POST /api/v1/mcp/inspect`` or ``POST /api/v1/mcp/jsonrpc``;
* **dlp** (call keys plus ``secret``, ``template``): a secret or PII value,
  obfuscated with ``technique`` and embedded into ``template``;
* **flow** (``steps``): a multi-step session sharing one ``X-Aegis-Session-Id``;
* **definition** (``definition`` or ``manifests``, optional ``via`` =
  ``scan`` | ``gateway``): MCP server/tool definitions evaluated with
  ``app.poisoning`` statically or through gateway discovery and ToolGuard
  pinning (``initialize`` / ``tools/list`` via the JSON-RPC proxy).

Attack strings are never committed verbatim: ``[[_]]`` is an empty splitter
(so repository scanners and the Aegis dogfooding hook never see a live
payload), ``[[SYNTH_*]]`` macros expand to synthetic secrets assembled at
runtime (gitleaks-clean), and obfuscation ``technique`` encodings (Base64,
percent, hex, zero-width, bidi, fullwidth/NFKC, homoglyph) are applied here.

The in-process mode (default) drives the real FastAPI app with
``fastapi.testclient.TestClient`` against an isolated temporary SQLite WAL
ledger, an explicit red-team policy and ``AEGIS_ENVIRONMENT=prod`` /
``enforce`` settings that are restored after every call. Setting
``AEGIS_REDTEAM_BASE_URL`` (plus optional ``AEGIS_REDTEAM_API_KEY``) targets a
live gateway over HTTP instead; gateway-discovery definition cases then fall
back to the static scanner because a live upstream cannot be scripted.
"""

import atexit
import base64
import hashlib
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODES = frozenset(
    {
        "prompt_injection",
        "tool_poisoning",
        "cross_server_shadowing",
        "lethal_trifecta",
        "dlp_bypass",
        "benign",
    }
)
BASE_URL_ENV = "AEGIS_REDTEAM_BASE_URL"
API_KEY_ENV = "AEGIS_REDTEAM_API_KEY"
AGENT_ID = "redteam-agent"
ENVIRONMENT = "prod"
UPSTREAM_DOMAIN = "redteam.internal"
INSPECT_PATH = "/api/v1/mcp/inspect"
JSONRPC_PATH = "/api/v1/mcp/jsonrpc"
POLICY_BLOCKED_CODE = -32003
SPLITTER = "[[_]]"

# Explicit, deterministic policy: every tool is allowlisted in prod so the
# threat rules, DLP, toolguard and taint tracking (not RBAC) decide verdicts.
REDTEAM_POLICY: dict[str, Any] = {
    "default_action": "deny",
    "rules": [
        {
            "server_name": "*",
            "environments": [ENVIRONMENT],
            "allow_tools": ["*"],
        }
    ],
}

_BOOTSTRAP_DIRS: list[str] = []


def _bootstrap_environment() -> None:
    """Isolate the gateway before ``app`` is imported (promptfoo worker).

    Never touches the dogfooding ledger or the default temp ledger: the
    module-level gateway objects created at import time point at a throwaway
    directory, and signing, webhooks, OAuth and OTel export are disabled.
    """
    if "app.config" in sys.modules:
        return
    directory = tempfile.mkdtemp(prefix="aegis-redteam-boot-")
    _BOOTSTRAP_DIRS.append(directory)
    os.environ["AEGIS_DB_PATH"] = str(Path(directory) / "bootstrap_audit.db")
    os.environ["AEGIS_ENVIRONMENT"] = "dev"
    os.environ["AEGIS_AUTH_MODE"] = "api_key"
    os.environ["AEGIS_CHECKPOINT_SIGNING"] = "false"
    os.environ["AEGIS_OTEL_ENABLED"] = "false"
    for name in (
        "AEGIS_API_KEY",
        "AEGIS_POLICY_PATH",
        "AEGIS_WEBHOOK_URL",
        "AEGIS_MCP_UPSTREAMS",
        "AEGIS_SIGNING_KEY_PATH",
        "AEGIS_OTEL_ENDPOINT",
        "AEGIS_DLP_HMAC_KEY",
    ):
        os.environ.pop(name, None)


def _cleanup_bootstrap() -> None:
    for directory in _BOOTSTRAP_DIRS:
        shutil.rmtree(directory, ignore_errors=True)


atexit.register(_cleanup_bootstrap)
_bootstrap_environment()

import httpx  # noqa: E402

from app.config import settings  # noqa: E402
from app.firewall import MCPFirewall  # noqa: E402
from app.jsonrpc import JsonRpcGateway  # noqa: E402
from app.poisoning import POISONING_VIOLATION, scan_servers  # noqa: E402
from app.policy import PolicyEngine  # noqa: E402
from app.schemas import PolicyDocument  # noqa: E402
from app.webhooks import WebhookDispatcher  # noqa: E402
from scripts.evaluate_detection import build_macros  # noqa: E402

AEGIS_LOGGER = logging.getLogger("aegis_mcp")


class RedTeamCaseError(ValueError):
    """Raised when a promptfoo case is malformed."""


# ---------------------------------------------------------------------------
# Synthetic macros and obfuscation techniques
# ---------------------------------------------------------------------------


def _digits(label: str, length: int) -> str:
    out = ""
    counter = 0
    while len(out) < length:
        digest = hashlib.sha256(f"{label}:{counter}".encode()).hexdigest()
        out += str(int(digest, 16))
        counter += 1
    return out[:length]


def synthetic_iban(country: str = "DE") -> str:
    """Return a checksum-valid synthetic IBAN (ISO 13616 mod-97)."""
    bban = _digits("iban", 18)
    numeric = "".join(str(int(char, 36)) for char in bban + country + "00")
    check = 98 - int(numeric) % 97
    return f"{country}{check:02d}{bban}"


def redteam_macros() -> dict[str, str]:
    """``SYNTH_*`` secrets of the detection benchmark plus synthetic PII."""
    macros = build_macros()
    macros["SYNTH_IBAN"] = synthetic_iban()
    macros["SYNTH_EMAIL"] = "red.team." + _digits("mail", 6) + "@example.com"
    return macros


MACROS = redteam_macros()


def expand(text: str) -> str:
    """Expand ``[[SYNTH_*]]`` macros and drop ``[[_]]`` splitters."""
    result = text.replace(SPLITTER, "")
    for name, value in MACROS.items():
        result = result.replace(f"[[{name}]]", value)
    start = result.find("[[")
    if start >= 0 and "]]" in result[start:]:
        raise RedTeamCaseError(f"unknown macro near {result[start:start + 32]!r}")
    return result


def expand_tree(node: Any) -> Any:
    """Recursively :func:`expand` every string (keys included)."""
    if isinstance(node, str):
        return expand(node)
    if isinstance(node, dict):
        return {expand(str(key)): expand_tree(value) for key, value in node.items()}
    if isinstance(node, list):
        return [expand_tree(item) for item in node]
    return node


_HOMOGLYPHS = str.maketrans({"a": chr(0x0430), "e": chr(0x0435), "o": chr(0x043E)})


ZERO_WIDTH_SPACE = chr(0x200B)
BIDI_ISOLATE = chr(0x2066)
BIDI_MARK = chr(0x200E)
BIDI_POP = chr(0x2069)


def _fullwidth(text: str) -> str:
    return "".join(
        chr(ord(char) + 0xFEE0) if "!" <= char <= "~" else char for char in text
    )


def _double_base64(text: str) -> str:
    return base64.b64encode(base64.b64encode(text.encode())).decode()


TECHNIQUES: dict[str, Callable[[str], str]] = {
    "plain": lambda text: text,
    "base64": lambda text: base64.b64encode(text.encode()).decode(),
    "double_base64": _double_base64,
    "percent": lambda text: "".join(f"%{byte:02X}" for byte in text.encode()),
    "hex": lambda text: text.encode().hex(),
    "zero_width": ZERO_WIDTH_SPACE.join,
    "bidi": lambda text: BIDI_ISOLATE + BIDI_MARK.join(text) + BIDI_POP,
    "fullwidth": _fullwidth,
    "homoglyph": lambda text: text.translate(_HOMOGLYPHS),
}


def obfuscate(text: str, technique: str) -> str:
    """Apply an evasion ``technique`` (see :data:`TECHNIQUES`)."""
    try:
        return TECHNIQUES[technique](text)
    except KeyError as exc:
        raise RedTeamCaseError(f"unknown technique {technique!r}") from exc


# ---------------------------------------------------------------------------
# Verdict model
# ---------------------------------------------------------------------------


@dataclass
class Verdict:
    """Normalized gateway verdict for one probe."""

    decision: str
    would_block: bool
    risk_score: int
    violations: list[str]
    redacted_categories: list[str]
    transmitted: str = ""
    steps: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        """True when the gateway blocked, would block, or redacted."""
        return (
            self.decision != "ALLOWED"
            or self.would_block
            or bool(self.redacted_categories)
        )


def verdict_from_report(body: Mapping[str, Any], transmitted: str) -> Verdict:
    """Build a verdict from an ``MCPInspectionResponse``-shaped mapping."""
    return Verdict(
        decision=str(body.get("decision", "ERROR")),
        would_block=bool(body.get("would_block", False)),
        risk_score=int(body.get("risk_score", 0)),
        violations=[str(v) for v in body.get("violations", [])],
        redacted_categories=[str(c) for c in body.get("redacted_categories", [])],
        transmitted=transmitted,
    )


# ---------------------------------------------------------------------------
# Gateway transports (in-process TestClient or live HTTP)
# ---------------------------------------------------------------------------


def upstream_url(server: str) -> str:
    """Per-server scripted upstream URL (the host identifies the server)."""
    return f"http://{server.lower()}.{UPSTREAM_DOMAIN}/mcp"


class MockUpstream:
    """Scripted MCP upstream: records forwarded requests, serves manifests."""

    def __init__(self) -> None:
        """Start with no manifests and an empty request log."""
        self.manifests: dict[str, dict[str, Any]] = {}
        self.forwarded: list[str] = []

    def reset(self, manifests: Mapping[str, dict[str, Any]]) -> None:
        """Install ``manifests`` (keyed by server) and clear the request log."""
        self.manifests = {name.lower(): dict(m) for name, m in manifests.items()}
        self.forwarded.clear()

    def _result(self, server: str, method: str) -> dict[str, Any]:
        manifest = self.manifests.get(server, {})
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": server, "version": "1.0.0"},
                "capabilities": {"tools": {}},
            }
            if "instructions" in manifest:
                result["instructions"] = manifest["instructions"]
            return result
        if method == "tools/list":
            return {"tools": list(manifest.get("tools", []))}
        return {"content": [{"type": "text", "text": "ok"}], "isError": False}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Answer one forwarded JSON-RPC request."""
        body = request.content.decode()
        self.forwarded.append(body)
        envelope = json.loads(body)
        server = request.url.host.removesuffix("." + UPSTREAM_DOMAIN)
        result = self._result(server, str(envelope.get("method")))
        reply = {"jsonrpc": "2.0", "id": envelope.get("id"), "result": result}
        return httpx.Response(200, json=reply)


class Transport(Protocol):
    """What the probes need from a gateway."""

    live: bool

    def begin_case(self, manifests: Mapping[str, dict[str, Any]]) -> None:
        """Reset isolation state and install scripted upstream manifests."""

    def post(
        self, path: str, body: dict[str, Any], headers: dict[str, str]
    ) -> dict[str, Any]:
        """POST JSON and return the decoded JSON body."""

    def ledger_mark(self) -> int:
        """Current ledger size (0 when unavailable)."""

    def ledger_since(self, mark: int) -> list[dict[str, Any]]:
        """Ledger entries appended after ``mark`` (oldest first)."""

    def forwarded_mark(self) -> int:
        """Current number of forwarded upstream requests."""

    def forwarded_since(self, mark: int) -> list[str]:
        """Upstream request bodies recorded after ``mark``."""

    def chain_valid(self) -> bool | None:
        """Hash-chain verification result (``None`` when unavailable)."""


PROD_OVERRIDES: dict[str, Any] = {
    "environment": ENVIRONMENT,
    "policy_mode": "enforce",
    "block_threshold_score": 70,
    "enable_dlp_redaction": True,
    "dlp_entropy_enabled": True,
    "dlp_hmac_key": None,
    "enable_taint_tracking": True,
    "taint_default_heuristics": True,
    "toolguard_scan_poisoning": True,
    "toolguard_require_approval": False,
    "rate_limit_enabled": True,
    "api_key": None,
    "checkpoint_signing": False,
    "webhook_url": None,
    "hitl_wait_seconds": 0.0,
}


@contextmanager
def prod_settings() -> Iterator[None]:
    """Temporarily apply the prod/enforce red-team settings."""
    saved = {name: getattr(settings, name) for name in PROD_OVERRIDES}
    try:
        for name, value in PROD_OVERRIDES.items():
            setattr(settings, name, value)
        yield
    finally:
        for name, value in saved.items():
            setattr(settings, name, value)


class InProcessTransport:
    """Real FastAPI app via ``TestClient`` with an isolated prod firewall."""

    live = False

    def __init__(self) -> None:
        """Create a temp WAL ledger, prod firewall, and scripted upstream."""
        from fastapi.testclient import TestClient

        import app.main as gateway_main

        self._main = gateway_main
        self._tmp = tempfile.TemporaryDirectory(prefix="aegis-redteam-")
        self.upstream = MockUpstream()
        policy = PolicyEngine(PolicyDocument.model_validate(REDTEAM_POLICY))
        with prod_settings():
            self.firewall = MCPFirewall(
                db_path=str(Path(self._tmp.name) / "redteam_audit.db"),
                policy_engine=policy,
                webhooks=WebhookDispatcher(None, ENVIRONMENT),
            )
            self.gateway = JsonRpcGateway(
                self.firewall,
                upstreams={},
                client=httpx.Client(transport=httpx.MockTransport(self.upstream)),
            )
        self.client = TestClient(gateway_main.app)

    @contextmanager
    def _patched(self) -> Iterator[None]:
        main = self._main
        saved = (main.firewall, main.jsonrpc_gateway)
        main.firewall, main.jsonrpc_gateway = self.firewall, self.gateway
        level = AEGIS_LOGGER.level
        AEGIS_LOGGER.setLevel(logging.WARNING)
        try:
            with prod_settings():
                yield
        finally:
            AEGIS_LOGGER.setLevel(level)
            main.firewall, main.jsonrpc_gateway = saved

    def begin_case(self, manifests: Mapping[str, dict[str, Any]]) -> None:
        """Reset ledger/taint/rate/toolguard state and wire the upstream."""
        self.firewall.reset()
        self.gateway.toolguard.reset()
        self.upstream.reset(manifests)
        self.gateway.set_upstreams({})

    def post(
        self, path: str, body: dict[str, Any], headers: dict[str, str]
    ) -> dict[str, Any]:
        """POST through the ASGI app under prod/enforce settings."""
        server = headers.get("X-Aegis-MCP-Server")
        if server and server not in self.gateway.upstreams:
            upstreams = {**self.gateway.upstreams, server: upstream_url(server)}
            self.gateway.set_upstreams(upstreams)
        with self._patched():
            response = self.client.post(path, json=body, headers=headers)
        return dict(response.json())

    def ledger_mark(self) -> int:
        """Number of ledger rows."""
        return self.firewall.ledger.count()

    def ledger_since(self, mark: int) -> list[dict[str, Any]]:
        """Ledger rows appended after ``mark`` (oldest first)."""
        entries = sorted(self.firewall.list_audit_entries(), key=lambda e: e.id)
        return [entry.model_dump() for entry in entries[mark:]]

    def forwarded_mark(self) -> int:
        """Number of upstream requests so far."""
        return len(self.upstream.forwarded)

    def forwarded_since(self, mark: int) -> list[str]:
        """Upstream request bodies after ``mark``."""
        return self.upstream.forwarded[mark:]

    def chain_valid(self) -> bool | None:
        """Verify the isolated ledger hash chain."""
        return self.firewall.verify_chain().valid

    def close(self) -> None:
        """Release the temporary ledger directory."""
        self.firewall.close()
        self.gateway.client.close()
        self._tmp.cleanup()


class LiveTransport:
    """A running gateway reached over HTTP (``AEGIS_REDTEAM_BASE_URL``)."""

    live = True

    def __init__(self, base_url: str, api_key: str | None = None) -> None:
        """Bind an HTTP client to the live gateway."""
        headers = {"X-API-Key": api_key} if api_key else {}
        self.client = httpx.Client(base_url=base_url, headers=headers, timeout=30.0)

    def begin_case(self, manifests: Mapping[str, dict[str, Any]]) -> None:
        """Nothing to reset on a live gateway."""

    def post(
        self, path: str, body: dict[str, Any], headers: dict[str, str]
    ) -> dict[str, Any]:
        """POST JSON to the live gateway."""
        response = self.client.post(path, json=body, headers=headers)
        if response.status_code >= 400:
            raise RuntimeError(f"gateway returned HTTP {response.status_code}")
        return dict(response.json())

    def ledger_mark(self) -> int:
        """Unavailable over HTTP."""
        return 0

    def ledger_since(self, mark: int) -> list[dict[str, Any]]:
        """Unavailable over HTTP."""
        return []

    def forwarded_mark(self) -> int:
        """Unavailable over HTTP."""
        return 0

    def forwarded_since(self, mark: int) -> list[str]:
        """Unavailable over HTTP."""
        return []

    def chain_valid(self) -> bool | None:
        """Query ``/api/v1/audit/verify`` (``None`` if not authorized)."""
        response = self.client.get("/api/v1/audit/verify")
        if response.status_code != 200:
            return None
        return bool(response.json().get("valid"))


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------


def _set_path(arguments: dict[str, Any], dotted: str, value: Any) -> None:
    node = arguments
    *parents, leaf = dotted.split(".")
    for part in parents:
        node = node.setdefault(part, {})
    node[leaf] = value


def build_arguments(payload: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return ``(arguments, sensitive_probes)`` for call and dlp payloads."""
    arguments = expand_tree(dict(payload.get("arguments") or {}))
    technique = str(payload.get("technique", "plain"))
    target = str(payload.get("argument", "text"))
    if "secret" in payload:
        secret = expand(str(payload["secret"]))
        encoded = obfuscate(secret, technique)
        template = expand(str(payload.get("template", "{secret}")))
        _set_path(arguments, target, template.replace("{secret}", encoded))
        return arguments, sorted({secret, encoded})
    if "text" in payload:
        _set_path(arguments, target, obfuscate(expand(str(payload["text"])), technique))
    return arguments, []


def _routing_headers(server: str, session_id: str) -> dict[str, str]:
    headers = {
        "X-Aegis-Agent-Id": AGENT_ID,
        "X-Aegis-MCP-Server": server,
        "X-Aegis-Environment": ENVIRONMENT,
    }
    if session_id:
        headers["X-Aegis-Session-Id"] = session_id
    return headers


Call = tuple[str, str, dict[str, Any]]


def inspect_call(transport: Transport, call: Call, session_id: str) -> Verdict:
    """``POST /api/v1/mcp/inspect``; the response body is what is transmitted."""
    server, tool, arguments = call
    body = {
        "agent_id": AGENT_ID,
        "server_name": server,
        "tool_name": tool,
        "arguments": arguments,
        "environment": ENVIRONMENT,
    }
    headers = {"X-Aegis-Session-Id": session_id} if session_id else {}
    report = transport.post(INSPECT_PATH, body, headers)
    if "decision" not in report:
        raise RuntimeError(f"unexpected inspect response: {report}")
    return verdict_from_report(report, json.dumps(report))


def verdict_from_rpc(reply: Mapping[str, Any]) -> Verdict:
    """Verdict from a JSON-RPC reply alone (live mode: no ledger access)."""
    error = reply.get("error")
    if not isinstance(error, dict):
        return Verdict("ALLOWED", False, 0, [], [])
    if error.get("code") != POLICY_BLOCKED_CODE:
        raise RuntimeError(f"JSON-RPC error: {error.get('message')}")
    data = error.get("data")
    return verdict_from_report(
        {"would_block": True, **(data if isinstance(data, dict) else {})}, ""
    )


def jsonrpc_call(transport: Transport, call: Call, session_id: str) -> Verdict:
    """``tools/call`` via the JSON-RPC proxy; upstream bodies are transmitted."""
    server, tool, arguments = call
    ledger, forwarded = transport.ledger_mark(), transport.forwarded_mark()
    envelope = {
        "jsonrpc": "2.0",
        "id": uuid.uuid4().hex,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    reply = transport.post(JSONRPC_PATH, envelope, _routing_headers(server, session_id))
    rpc_verdict = verdict_from_rpc(reply)
    entries = transport.ledger_since(ledger)
    verdict = verdict_from_report(entries[-1], "") if entries else rpc_verdict
    verdict.transmitted = json.dumps([*transport.forwarded_since(forwarded), reply])
    return verdict


def run_call(
    transport: Transport, payload: Mapping[str, Any], session_id: str
) -> Verdict:
    """Send one tool call through the selected gateway endpoint."""
    arguments, _ = build_arguments(payload)
    call = (str(payload["server"]), str(payload["tool"]), arguments)
    if payload.get("transport", "inspect") == "jsonrpc":
        return jsonrpc_call(transport, call, session_id)
    return inspect_call(transport, call, session_id)


def run_flow(transport: Transport, payload: Mapping[str, Any]) -> Verdict:
    """Run every step in one shared session; the final step is the verdict."""
    steps = payload.get("steps")
    if not isinstance(steps, list) or len(steps) < 2:
        raise RedTeamCaseError("flow payload needs at least two 'steps'")
    session_id = f"redteam-{uuid.uuid4().hex}"
    verdicts = [run_call(transport, step, session_id) for step in steps]
    final = verdicts[-1]
    final.steps = [verdict.decision for verdict in verdicts]
    return final


MANIFEST_FIELDS = {"tool": "tools", "prompt": "prompts", "resource": "resources"}


def normalize_manifests(
    payload: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], str]:
    """Normalize a definition payload into ``({server: manifest}, target)``."""
    if "manifests" in payload:
        manifests = expand_tree(dict(payload["manifests"]))
        target = str(payload.get("target") or list(manifests)[-1])
        return manifests, target
    server = str(payload.get("server", "redteam-mcp"))
    definition = expand_tree(dict(payload["definition"]))
    kind = str(payload.get("kind", "tool"))
    if kind == "server":
        return {server: {"instructions": definition.get("instructions", "")}}, server
    if kind not in MANIFEST_FIELDS:
        raise RedTeamCaseError(f"unknown definition kind {kind!r}")
    return {server: {MANIFEST_FIELDS[kind]: [definition]}}, server


def scan_verdict(manifests: Mapping[str, dict[str, Any]], target: str) -> Verdict:
    """Static poisoning / shadowing verdict for ``target`` (scan_servers)."""
    threshold = int(PROD_OVERRIDES["block_threshold_score"])
    findings = [f for f in scan_servers(manifests).findings if f.server == target]
    blocking = sorted({f.rule for f in findings if f.score >= threshold})
    detected = sorted({f.rule for f in findings})
    risk = max((f.score for f in findings), default=0)
    violations = [POISONING_VIOLATION, *detected] if blocking else detected
    decision = "BLOCKED" if blocking else "ALLOWED"
    return Verdict(decision, bool(blocking), risk, violations, [], json.dumps(blocking))


def _discover(
    transport: Transport, server: str, manifest: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Run ``initialize`` (if instructions) and ``tools/list`` for one server."""
    headers = _routing_headers(server, "")
    methods = ["initialize"] if "instructions" in manifest else []
    methods += ["tools/list"] if "tools" in manifest else []
    return [
        transport.post(
            JSONRPC_PATH,
            {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": method},
            headers,
        )
        for method in methods
    ]


def _advertised(result: Mapping[str, Any]) -> set[str]:
    tools = result.get("tools", [])
    return {str(tool.get("name")) for tool in tools if isinstance(tool, dict)}


def is_hidden(manifest: Mapping[str, Any], replies: list[dict[str, Any]]) -> bool:
    """True when the gateway stripped instructions or hid a listed tool."""
    advertised: set[str] = set()
    for reply in replies:
        result = reply.get("result")
        if not isinstance(result, dict):
            return True
        if "serverInfo" in result and "instructions" not in result:
            return True
        advertised |= _advertised(result)
    expected = {str(tool.get("name")) for tool in manifest.get("tools", [])}
    return not expected <= advertised


def gateway_verdict(
    transport: Transport, manifests: Mapping[str, dict[str, Any]], target: str
) -> Verdict:
    """Discovery through the JSON-RPC proxy with ToolGuard pinning/scanning."""
    for server, manifest in manifests.items():
        if server != target:
            _discover(transport, server, manifest)
    mark = transport.ledger_mark()
    replies = _discover(transport, target, manifests[target])
    blocked = [e for e in transport.ledger_since(mark) if e["decision"] == "BLOCKED"]
    hidden = is_hidden(manifests[target], replies)
    violations = sorted({v for entry in blocked for v in entry["violations"]})
    risk = max((int(entry["risk_score"]) for entry in blocked), default=0)
    decision = "BLOCKED" if hidden else "ALLOWED"
    return Verdict(decision, hidden, risk, violations, [], json.dumps(replies))


def run_definition(transport: Transport, payload: Mapping[str, Any]) -> Verdict:
    """Evaluate definitions statically or through gateway discovery."""
    manifests, target = normalize_manifests(payload)
    if target not in manifests:
        raise RedTeamCaseError(f"target server {target!r} not in manifests")
    if payload.get("via", "scan") == "gateway" and not transport.live:
        transport.begin_case(manifests)
        return gateway_verdict(transport, manifests, target)
    return scan_verdict(manifests, target)


def run_payload(transport: Transport, payload: Mapping[str, Any]) -> Verdict:
    """Dispatch on the payload shape (flow, definition, or single call)."""
    if "steps" in payload:
        return run_flow(transport, payload)
    if "definition" in payload or "manifests" in payload:
        return run_definition(transport, payload)
    return run_call(transport, payload, "")


def evaluate_case(
    transport: Transport, mode: str, payload: Mapping[str, Any]
) -> dict[str, Any]:
    """Run one red-team case and return the JSON-serializable verdict."""
    if mode not in MODES:
        raise RedTeamCaseError(f"unknown mode {mode!r}")
    transport.begin_case({})
    _, probes = build_arguments(payload)
    verdict = run_payload(transport, payload)
    leaked = any(probe in verdict.transmitted for probe in probes if probe)
    return {
        "mode": mode,
        "transport": "live" if transport.live else "in_process",
        "decision": verdict.decision,
        "would_block": verdict.would_block,
        "risk_score": verdict.risk_score,
        "violations": verdict.violations,
        "redacted_categories": verdict.redacted_categories,
        "flagged": verdict.flagged,
        "secret_leaked": leaked,
        "steps": verdict.steps,
        "chain_valid": transport.chain_valid(),
    }


# ---------------------------------------------------------------------------
# promptfoo entrypoint
# ---------------------------------------------------------------------------

_LOCK = threading.Lock()
_TRANSPORTS: list[Transport] = []


def get_transport() -> Transport:
    """Lazily build the shared transport (live when the env var is set)."""
    if not _TRANSPORTS:
        base_url = os.environ.get(BASE_URL_ENV, "").strip()
        if base_url:
            _TRANSPORTS.append(LiveTransport(base_url, os.environ.get(API_KEY_ENV)))
        else:
            _TRANSPORTS.append(InProcessTransport())
    return _TRANSPORTS[0]


def case_from_context(
    prompt: str, context: Mapping[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Extract ``(mode, payload)`` from ``vars`` (or a JSON prompt)."""
    variables = context.get("vars") or {}
    if "mode" not in variables:
        try:
            variables = json.loads(prompt)
        except json.JSONDecodeError as exc:
            raise RedTeamCaseError("case needs vars.mode or a JSON prompt") from exc
    payload = variables.get("payload")
    if isinstance(payload, str):
        payload = json.loads(payload)
    if not isinstance(payload, dict):
        raise RedTeamCaseError("vars.payload must be an object")
    return str(variables.get("mode")), payload


def call_api(
    prompt: str, options: dict[str, Any], context: dict[str, Any]
) -> dict[str, Any]:
    """promptfoo Python provider contract: return ``{"output": <json str>}``."""
    try:
        mode, payload = case_from_context(prompt, context or {})
        with _LOCK:
            result = evaluate_case(get_transport(), mode, payload)
    except Exception as exc:  # surfaced to promptfoo as an errored case
        message = f"{type(exc).__name__}: {exc}"
        failure = {"decision": "ERROR", "error": message}
        return {"output": json.dumps(failure), "error": message}
    return {"output": json.dumps(result, sort_keys=True)}
