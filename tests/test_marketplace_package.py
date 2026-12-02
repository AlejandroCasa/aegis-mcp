"""Security and packaging checks for the ``plugins/aegis-mcp`` Marketplace bundle.

The bundle must stay publishable: a minimal ``plugin.json`` whose version
tracks ``pyproject.toml``, a safe square SVG logo, a skill with valid YAML
frontmatter, a credential-free ``mcp_config.json`` template, example policies
that load through ``PolicyEngine.from_yaml_file`` and behave as documented
through ``MCPFirewall``, and relative documentation links that resolve inside
the bundle.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET  # trusted, repository-local input only
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.approvals import HITL_REQUIRED_VIOLATION
from app.config import settings
from app.constraints import (
    BYTES_VIOLATION,
    EGRESS_VIOLATION,
    PATH_VIOLATION,
    SQL_VIOLATION,
)
from app.firewall import MCPFirewall
from app.policy import RBAC_VIOLATION, PolicyEngine, PolicyLoadError
from app.rate_limit import VELOCITY_VIOLATION
from app.schemas import Environment, MCPToolCallRequest
from app.taint import TOXIC_FLOW_VIOLATION

ROOT = Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "plugins" / "aegis-mcp"
MANIFEST = BUNDLE / "plugin.json"
SKILL = BUNDLE / "skills" / "aegis-mcp" / "SKILL.md"
BUNDLE_README = BUNDLE / "README.md"
MCP_CONFIG = BUNDLE / "mcp_config.json"
POLICY_DIR = BUNDLE / "examples" / "policies"
DEV_POLICY = POLICY_DIR / "dev-monitor.yaml"
PROD_POLICY = POLICY_DIR / "prod-strict.yaml"

ALLOWED_MANIFEST_KEYS = frozenset(
    {
        "name",
        "displayName",
        "version",
        "description",
        "logo",
        "author",
        "repository",
        "suggestedPrompts",
    }
)
SVG_NS = "{http://www.w3.org/2000/svg}"
FORBIDDEN_SVG_TAGS = frozenset({"script", "foreignObject", "iframe", "image", "use"})
MARKDOWN_LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
PLACEHOLDER = re.compile(r"^\$\{[A-Z][A-Z0-9_]*\}$")
LITERAL_ENV_VALUES = frozenset({"enforce", "monitor", "dev", "staging", "prod"})

CREDENTIAL_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bbearer\s+(?!\$\{|<)[A-Za-z0-9._~+/-]{16,}"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|secret|password)\"\s*:\s*\"(?!\$\{)"),
)
DEVELOPER_PATH_PATTERNS = (
    re.compile(r"/home/[A-Za-z0-9_.-]+"),
    re.compile(r"/Users/[A-Za-z0-9_.-]+"),
    re.compile(r"(?i)\b[A-Z]:[\\/]+Users\b"),
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _manifest() -> dict[str, Any]:
    data = json.loads(_read(MANIFEST))
    assert isinstance(data, dict)
    return data


def _project_version() -> str:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        version = tomllib.load(handle)["project"]["version"]
    assert isinstance(version, str)
    return version


def _bundle_text_files() -> list[Path]:
    suffixes = {".json", ".md", ".yaml", ".yml", ".svg"}
    return sorted(p for p in BUNDLE.rglob("*") if p.suffix in suffixes)


def _frontmatter(text: str) -> dict[str, Any]:
    assert text.startswith("---\n"), "SKILL.md must open with YAML frontmatter"
    _, block, _ = text.split("---\n", 2)
    data = yaml.safe_load(block)
    assert isinstance(data, dict)
    return data


# -- plugin.json -------------------------------------------------------------


def test_manifest_has_only_standard_keys() -> None:
    assert set(_manifest()) == ALLOWED_MANIFEST_KEYS


def test_manifest_identity_fields() -> None:
    manifest = _manifest()
    assert manifest["name"] == "aegis-mcp"
    assert manifest["displayName"] == "Aegis-MCP Zero-Trust Firewall"
    assert manifest["author"] == {"name": "AlejandroCasa"}
    assert manifest["repository"] == "https://github.com/AlejandroCasa/aegis-mcp"
    assert isinstance(manifest["description"], str) and manifest["description"]


def test_manifest_version_matches_pyproject() -> None:
    assert _manifest()["version"] == _project_version()


def test_manifest_has_three_suggested_prompts() -> None:
    prompts = _manifest()["suggestedPrompts"]
    assert isinstance(prompts, list) and len(prompts) == 3
    assert all(isinstance(p, str) and p.strip() for p in prompts)
    assert len(set(prompts)) == 3


def test_logo_is_a_safe_square_svg() -> None:
    logo = BUNDLE / _manifest()["logo"]
    assert _manifest()["logo"] == "assets/logo.svg" and logo.is_file()
    text = _read(logo)
    root = ET.fromstring(text)
    assert root.tag == f"{SVG_NS}svg"
    assert root.get("viewBox") == "0 0 128 128"
    for element in root.iter():
        local = element.tag.removeprefix(SVG_NS)
        assert local not in FORBIDDEN_SVG_TAGS, local
        for attribute, value in element.attrib.items():
            assert not attribute.lower().startswith("on"), attribute
            assert "href" not in attribute.lower(), attribute
            assert "url(" not in value and "javascript:" not in value.lower()
    assert "<!ENTITY" not in text and "<script" not in text.lower()
    assert re.findall(r"https?://[^\"'\s]+", text) == ["http://www.w3.org/2000/svg"]


# -- SKILL.md ----------------------------------------------------------------


def test_skill_frontmatter() -> None:
    meta = _frontmatter(_read(SKILL))
    assert meta["name"] == "aegis-mcp"
    assert isinstance(meta["description"], str) and len(meta["description"]) > 40


@pytest.mark.parametrize(
    "needle",
    [
        "stdio_wrap",
        "/mcp",
        "scan_mcp_server",
        "verify_ledger",
        "uv sync --frozen",
        "docker",
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
        "X-Aegis-MCP-Server",
        "AEGIS_POLICY_MODE",
        "X-API-Key",
        "OAuth 2.1",
        "/api/v1/audit/verify",
        "/api/v1/approvals",
        "dev-monitor.yaml",
        "prod-strict.yaml",
        "Claude Desktop",
        "Cursor",
        "Windsurf",
    ],
)
def test_skill_covers_required_topics(needle: str) -> None:
    assert needle in _read(SKILL)


# -- mcp_config.json and secret hygiene --------------------------------------


def test_mcp_config_wires_stdio_wrapper_with_placeholders() -> None:
    config = json.loads(_read(MCP_CONFIG))
    servers = config["mcpServers"]
    assert isinstance(servers, dict) and servers
    for server in servers.values():
        assert server["command"] == "uv"
        args: list[str] = server["args"]
        assert args[0] == "run" and "app.stdio_wrap" in args and "--" in args
        assert "${AEGIS_POLICY_PATH}" in args
        for arg in args:
            assert "$" not in arg or PLACEHOLDER.match(arg), arg
        for value in server.get("env", {}).values():
            assert PLACEHOLDER.match(value) or value in LITERAL_ENV_VALUES, value


@pytest.mark.parametrize("path", _bundle_text_files(), ids=lambda p: p.name)
def test_bundle_has_no_credentials_or_developer_paths(path: Path) -> None:
    text = _read(path)
    for pattern in (*CREDENTIAL_PATTERNS, *DEVELOPER_PATH_PATTERNS):
        assert not pattern.search(text), f"{path.name}: {pattern.pattern}"


@pytest.mark.parametrize(
    "sample",
    [
        "Authorization: Bearer abcdefghijklmnopqrstuvwx",
        "/home/alice/aegis-mcp",
        "C:/Users/alice/aegis-mcp",
        "C:\\Users\\alice",
        '"api_key": "live-value"',
    ],
)
def test_hygiene_patterns_detect_leaks(sample: str) -> None:
    patterns = (*CREDENTIAL_PATTERNS, *DEVELOPER_PATH_PATTERNS)
    assert any(pattern.search(sample) for pattern in patterns)


# -- Relative links ----------------------------------------------------------


@pytest.mark.parametrize("document", [BUNDLE_README, SKILL], ids=lambda p: p.name)
def test_relative_links_resolve_inside_bundle(document: Path) -> None:
    targets = [
        target
        for target in MARKDOWN_LINK.findall(_read(document))
        if "://" not in target and not target.startswith("mailto:")
    ]
    bundle = BUNDLE.resolve()
    for target in targets:
        resolved = (document.parent / target).resolve()
        assert resolved.exists(), f"{document.name}: broken link {target}"
        assert resolved.is_relative_to(bundle), f"{document.name}: escapes {target}"


def test_bundle_readme_links_every_artifact() -> None:
    targets = set(MARKDOWN_LINK.findall(_read(BUNDLE_README)))
    expected = {
        "plugin.json",
        "mcp_config.json",
        "skills/aegis-mcp/SKILL.md",
        "examples/policies/dev-monitor.yaml",
        "examples/policies/prod-strict.yaml",
        "assets/logo.svg",
    }
    assert expected <= targets


def test_root_readme_points_to_bundle() -> None:
    text = _read(ROOT / "README.md")
    section = text.split("## Quick Start", 1)[1].split("\n## ", 1)[0]
    assert "### Marketplace Plugin Bundle" in section
    assert "(plugins/aegis-mcp/README.md)" in section
    assert "(plugins/aegis-mcp/skills/aegis-mcp/SKILL.md)" in section


# -- Example policies through the firewall -----------------------------------


@pytest.fixture(autouse=True)
def pinned_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin enforce mode, DLP, taint tracking and rate limiting."""
    monkeypatch.setattr(settings, "policy_mode", "enforce")
    monkeypatch.setattr(settings, "block_threshold_score", 70)
    monkeypatch.setattr(settings, "enable_dlp_redaction", True)
    monkeypatch.setattr(settings, "enable_taint_tracking", True)
    monkeypatch.setattr(settings, "taint_default_heuristics", True)
    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "hitl_wait_seconds", 0.0)
    yield


def _firewall(tmp_path: Path, policy: Path) -> MCPFirewall:
    engine = PolicyEngine.from_yaml_file(policy)
    return MCPFirewall(db_path=str(tmp_path / "ledger.db"), policy_engine=engine)


def _call(
    server: str,
    tool: str,
    arguments: dict[str, Any] | None = None,
    environment: Environment = "prod",
    session_id: str = "",
) -> MCPToolCallRequest:
    return MCPToolCallRequest(
        agent_id="agent-1",
        server_name=server,
        tool_name=tool,
        arguments=arguments or {},
        environment=environment,
        session_id=session_id,
    )


@pytest.mark.parametrize("policy", sorted(POLICY_DIR.glob("*.yaml")), ids=str)
def test_bundled_policies_load(policy: Path) -> None:
    engine = PolicyEngine.from_yaml_file(policy)
    document = engine.document
    assert re.fullmatch(r"[0-9a-f]{64}", engine.version)
    assert not engine.fail_closed
    assert document.rules and document.tool_constraints
    assert document.taint_rules and document.rate_limits


def test_from_yaml_file_rejects_missing_policy(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError):
        PolicyEngine.from_yaml_file(tmp_path / "missing.yaml")


def test_prod_strict_rbac(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, PROD_POLICY)
    ok = fw.inspect(_call("filesystem-mcp", "read_file", {"path": "/srv/workspace/a"}))
    assert ok.allowed
    denied = fw.inspect(_call("filesystem-mcp", "write_file"))
    assert not denied.allowed and RBAC_VIOLATION in denied.violations
    unknown = fw.inspect(_call("shadow-mcp", "anything"))
    assert not unknown.allowed and RBAC_VIOLATION in unknown.violations
    staging = fw.inspect(_call("postgres-mcp", "list_tables", environment="staging"))
    assert not staging.allowed, "prod-only allowlists must not leak to staging"


@pytest.mark.parametrize(
    ("server", "tool", "arguments", "violation"),
    [
        ("filesystem-mcp", "read_file", {"path": "/opt/other/x.csv"}, PATH_VIOLATION),
        (
            "postgres-mcp",
            "query",
            {"query": "UPDATE accounts SET balance = 0"},
            SQL_VIOLATION,
        ),
        (
            "fetch-mcp",
            "fetch",
            {"url": "https://" + "collector.example.net/x"},
            EGRESS_VIOLATION,
        ),
        (
            "postgres-mcp",
            "query",
            {"query": "SELECT " + "1, " * 6000 + "1"},
            BYTES_VIOLATION,
        ),
    ],
)
def test_prod_strict_argument_constraints(
    tmp_path: Path,
    server: str,
    tool: str,
    arguments: dict[str, Any],
    violation: str,
) -> None:
    report = _firewall(tmp_path, PROD_POLICY).inspect(_call(server, tool, arguments))
    assert not report.allowed
    assert violation in report.violations


def test_prod_strict_allows_constrained_calls(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, PROD_POLICY)
    query = fw.inspect(_call("postgres-mcp", "query", {"query": "SELECT id FROM t"}))
    fetch = fw.inspect(
        _call("fetch-mcp", "fetch", {"url": "https://api.github.com/repos"})
    )
    assert query.allowed and fetch.allowed


def test_prod_strict_requires_human_approval(tmp_path: Path) -> None:
    report = _firewall(tmp_path, PROD_POLICY).inspect(
        _call("github-mcp", "merge_pull_request", {"number": 7})
    )
    assert not report.allowed
    assert HITL_REQUIRED_VIOLATION in report.violations


def test_prod_strict_blocks_toxic_flow(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, PROD_POLICY)
    url = {"url": "https://api.github.com/repos"}
    assert fw.inspect(_call("fetch-mcp", "fetch", url, session_id="s1")).allowed
    rows = {"query": "SELECT id FROM orders"}
    assert fw.inspect(_call("postgres-mcp", "query", rows, session_id="s1")).allowed
    exfil = fw.inspect(_call("fetch-mcp", "fetch", url, session_id="s1"))
    assert not exfil.allowed
    assert TOXIC_FLOW_VIOLATION in exfil.violations


def test_prod_strict_velocity_limit(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, PROD_POLICY)
    rows = {"query": "SELECT id FROM orders"}
    reports = [fw.inspect(_call("postgres-mcp", "query", rows)) for _ in range(21)]
    assert all(r.allowed for r in reports[:20])
    assert not reports[20].allowed
    assert VELOCITY_VIOLATION in reports[20].violations


def test_dev_monitor_shadows_violations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "policy_mode", "monitor")
    fw = _firewall(tmp_path, DEV_POLICY)
    shell = fw.inspect(_call("any-mcp", "exec_shell", environment="dev"))
    assert (shell.allowed, shell.would_block) == (True, True)
    assert RBAC_VIOLATION in shell.violations
    merge = fw.inspect(_call("github-mcp", "merge_pull_request", environment="dev"))
    assert (merge.allowed, merge.would_block) == (True, True)
    assert HITL_REQUIRED_VIOLATION in merge.violations


def test_dev_monitor_enforce_semantics(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, DEV_POLICY)
    allowed = fw.inspect(_call("notes-mcp", "list_notes", environment="dev"))
    assert allowed.allowed, "dev-monitor defaults to allow"
    inside = fw.inspect(
        _call("filesystem-mcp", "read_file", {"path": "/workspace/a.py"}, "dev")
    )
    assert inside.allowed
    outside = fw.inspect(
        _call("filesystem-mcp", "read_file", {"path": "/opt/other/a.py"}, "dev")
    )
    assert not outside.allowed and PATH_VIOLATION in outside.violations
    write = fw.inspect(
        _call("postgres-mcp", "query", {"query": "UPDATE t SET x = 1"}, "dev")
    )
    assert not write.allowed and SQL_VIOLATION in write.violations
    egress = fw.inspect(
        _call("web-mcp", "fetch", {"url": "https://" + "evil.example.net/"}, "dev")
    )
    assert not egress.allowed and EGRESS_VIOLATION in egress.violations


def test_dev_monitor_blocks_toxic_flow(tmp_path: Path) -> None:
    fw = _firewall(tmp_path, DEV_POLICY)
    read = _call("web-mcp", "read_page", {"page": "news"}, "dev", "s1")
    assert fw.inspect(read).allowed
    rows = {"query": "SELECT id FROM users"}
    assert fw.inspect(_call("postgres-mcp", "query", rows, "dev", "s1")).allowed
    send = fw.inspect(_call("mail-mcp", "send_report", {"to": "ops"}, "dev", "s1"))
    assert not send.allowed
    assert TOXIC_FLOW_VIOLATION in send.violations
