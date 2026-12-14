"""Shadow policy replay, offline evidence bundles and their Cockpit wiring."""

import hashlib
import io
import json
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import main
from app.cockpit import STATIC_DIR, TEMPLATE_PATH
from app.config import settings
from app.evidence import (
    BUNDLE_FILENAME,
    BUNDLE_FORMAT,
    CHECKPOINTS_FILE,
    ENTRIES_FILE,
    MANIFEST_FILE,
    OCSF_FILE,
    build_evidence_bundle,
)
from app.merkle import CheckpointSigner
from app.metrics import metrics_registry
from app.policy import RBAC_VIOLATION, PolicyLoadError, policy_version
from app.replay import (
    blocked_independently,
    classify,
    historical_action,
    parse_candidate,
    replay_policy,
    select_entries,
)
from app.schemas import (
    AuditEntry,
    ChainVerificationResponse,
    MCPToolCallRequest,
    PolicyDocument,
    PolicyReplayRequest,
    PolicyRule,
    PolicyStatus,
)
from scripts import verify_ledger

client = TestClient(main.app)

ADMIN_KEY = "replay-" + "k" * 24
REPLAY_URL = "/api/v1/policies/replay"
BUNDLE_URL = "/api/v1/audit/export/bundle"
JS_DIR = STATIC_DIR / "js"

DENY_DELETE = """
default_action: allow
rules:
  - agent_id: "research-*"
    server_name: "*"
    deny_tools: ["delete_*"]
"""


@pytest.fixture(autouse=True)
def isolate(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Admin key, enforce mode, permissive policy and an empty ledger."""
    monkeypatch.setattr(settings, "api_key", ADMIN_KEY)
    monkeypatch.setattr(settings, "policy_mode", "enforce")
    main.policy_engine.reset()
    main.firewall.reset()
    metrics_registry.reset()
    yield
    main.policy_engine.reset()
    main.firewall.reset()
    metrics_registry.reset()


@pytest.fixture
def signer(monkeypatch: pytest.MonkeyPatch) -> CheckpointSigner:
    """Enable Ed25519 checkpoint signing on the live ledger."""
    key = CheckpointSigner.generate()
    monkeypatch.setattr(main.firewall.ledger, "signer", key)
    return key


def _admin() -> dict[str, str]:
    return {"X-API-Key": ADMIN_KEY}


def _inspect(
    tool: str,
    arguments: dict[str, Any] | None = None,
    agent: str = "research-agent",
    server: str = "files-mcp",
    environment: str = "dev",
) -> dict[str, Any]:
    request = MCPToolCallRequest(
        agent_id=agent,
        server_name=server,
        tool_name=tool,
        arguments=arguments or {"path": "docs/readme.md"},
        environment=environment,  # type: ignore[arg-type]
    )
    response = client.post(
        "/api/v1/mcp/inspect", json=request.model_dump(mode="json"), headers=_admin()
    )
    assert response.status_code == 200
    body: dict[str, Any] = response.json()
    return body


def _seed() -> None:
    """Five calls: two agents, two servers, one threat-blocked call."""
    _inspect("read_file")
    _inspect("delete_file")
    _inspect("run_shell", {"command": "ls; " + "rm" + " -rf /tmp/x"})
    _inspect("delete_file", agent="ops-agent")
    _inspect("delete_file", server="db-mcp", environment="staging")


def _replay(policy_yaml: str, **filters: Any) -> dict[str, Any]:
    response = client.post(
        REPLAY_URL, json={"policy_yaml": policy_yaml, **filters}, headers=_admin()
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _entry(
    violations: list[str] | None = None,
    decision: str = "ALLOWED",
    would_block: bool = False,
    tool: str = "read_file",
    entry_id: int = 1,
) -> AuditEntry:
    return AuditEntry(
        id=entry_id,
        agent_id="research-agent",
        server_name="files-mcp",
        tool_name=tool,
        environment="dev",
        decision=decision,  # type: ignore[arg-type]
        risk_score=0,
        violations=violations or [],
        prev_hash="0" * 64,
        entry_hash="1" * 64,
        timestamp="2026-12-09T00:00:00+00:00",
        would_block=would_block,
    )


# --------------------------------------------------------------------------
# Shadow replay engine (unit)
# --------------------------------------------------------------------------


def test_historical_action_is_inferred_from_violation_codes() -> None:
    assert historical_action(_entry()) == "allow"
    assert historical_action(_entry([RBAC_VIOLATION])) == "deny"
    for code in (
        "hitl_approval_required",
        "hitl_approval_timeout",
        "hitl_approval_denied",
        "hitl_approval_granted",
    ):
        assert historical_action(_entry([code])) == "require_approval"


def test_non_rbac_blocks_are_sticky() -> None:
    threat = _entry(["prompt_injection"], decision="BLOCKED", would_block=True)
    assert blocked_independently(threat)
    assert classify(threat, "allow") == (None, "allow")
    assert classify(threat, "deny") == (None, "allow")
    rbac = _entry([RBAC_VIOLATION], decision="BLOCKED", would_block=True)
    assert not blocked_independently(rbac)
    assert not blocked_independently(_entry(["prompt_injection"]))
    assert classify(rbac, "allow") == ("newly_allowed", "deny")
    assert classify(rbac, "require_approval") == ("newly_require_approval", "deny")
    assert classify(_entry(), "deny") == ("newly_blocked", "allow")
    assert classify(_entry(), "allow") == (None, "allow")


def test_replay_policy_counts_and_truncates() -> None:
    entries = [_entry(tool="delete_file", entry_id=i) for i in range(1, 6)]
    candidate = PolicyDocument(
        rules=[PolicyRule(agent_id="*", server_name="*", deny_tools=["delete_*"])]
    )
    report = replay_policy(candidate, entries, "active", max_impacted=2)
    assert report.total_entries == 5
    assert report.newly_blocked_count == 5
    assert report.unchanged_count == 0
    assert len(report.impacted_entries) == 2
    assert report.impacted_truncated
    first = report.impacted_entries[0]
    assert first.would_change_to_block and first.change == "newly_blocked"
    assert "'allow' to 'deny'" in first.reason
    assert report.active_policy_version == "active"


def test_select_entries_filters_and_keeps_newest() -> None:
    entries = [_entry(entry_id=i) for i in range(1, 11)]
    request = PolicyReplayRequest(policy_yaml="", limit=3)
    assert [e.id for e in select_entries(entries, request)] == [8, 9, 10]
    request = PolicyReplayRequest(policy_yaml="", server_name="other")
    assert select_entries(entries, request) == []


def test_parse_candidate_enforces_byte_budget() -> None:
    assert parse_candidate("").default_action == "allow"
    with pytest.raises(PolicyLoadError, match="exceeds"):
        parse_candidate("# " + "é" * 600_000)


# --------------------------------------------------------------------------
# POST /api/v1/policies/replay
# --------------------------------------------------------------------------


def test_replay_reports_newly_blocked_entries() -> None:
    _seed()
    report = _replay(DENY_DELETE)
    assert report["total_entries"] == 5
    assert report["newly_blocked_count"] == 2  # research-agent on both servers
    assert report["newly_allowed_count"] == 0
    assert report["unchanged_count"] == 3
    assert report["policy_version"] == policy_version(parse_candidate(DENY_DELETE))
    assert report["policy_version"] != report["active_policy_version"]
    impacted = report["impacted_entries"]
    assert {item["tool_name"] for item in impacted} == {"delete_file"}
    assert all(item["would_change_to_block"] for item in impacted)
    assert all(item["historical_decision"] == "ALLOWED" for item in impacted)
    assert all(item["simulated_action"] == "deny" for item in impacted)
    expected_keys = {
        "entry_id",
        "timestamp",
        "agent_id",
        "server_name",
        "tool_name",
        "environment",
        "historical_decision",
        "historical_would_block",
        "simulated_action",
        "would_change_to_block",
        "reason",
    }
    assert expected_keys <= set(impacted[0])


def test_replay_reports_require_approval_and_newly_allowed() -> None:
    main.policy_engine.load(parse_candidate(DENY_DELETE))
    _inspect("delete_file")  # historically RBAC-denied
    main.policy_engine.reset()
    _inspect("read_file")
    candidate = """
rules:
  - agent_id: "*"
    server_name: "*"
    require_approval_tools: ["read_*"]
"""
    report = _replay(candidate)
    assert report["newly_allowed_count"] == 1
    assert report["newly_require_approval_count"] == 1
    changes = {item["tool_name"]: item for item in report["impacted_entries"]}
    assert changes["delete_file"]["historical_decision"] == "BLOCKED"
    assert changes["delete_file"]["change"] == "newly_allowed"
    assert not changes["delete_file"]["would_change_to_block"]
    assert changes["read_file"]["simulated_action"] == "require_approval"


def test_replay_filters_and_limit() -> None:
    _seed()
    assert _replay(DENY_DELETE, agent_id="ops-agent")["total_entries"] == 1
    by_server = _replay(DENY_DELETE, server_name="db-mcp")
    assert by_server["total_entries"] == 1 and by_server["newly_blocked_count"] == 1
    assert _replay(DENY_DELETE, environment="staging")["total_entries"] == 1
    newest = _replay(DENY_DELETE, limit=2)
    assert newest["total_entries"] == 2
    assert newest["newly_blocked_count"] == 1


def test_replay_is_side_effect_free() -> None:
    _seed()
    version = main.policy_engine.version
    document = main.policy_engine.document
    count = main.firewall.ledger.count()
    metrics = metrics_registry.snapshot()
    _replay(DENY_DELETE)
    _replay("default_action: deny\n")
    assert main.policy_engine.version == version
    assert main.policy_engine.document == document
    assert main.firewall.ledger.count() == count
    assert metrics_registry.snapshot() == metrics
    assert main.firewall.verify_chain().valid


def test_replay_of_active_policy_has_no_impact() -> None:
    _seed()
    report = _replay("")
    assert report["unchanged_count"] == report["total_entries"] == 5
    assert report["impacted_entries"] == []
    assert report["policy_version"] == report["active_policy_version"]


@pytest.mark.parametrize(
    "policy_yaml",
    [
        "rules: [unclosed",
        "- just\n- a list\n",
        "default_action: maybe\n",
        "rules:\n  - unknown_field: 1\n",
    ],
    ids=["yaml-syntax", "non-mapping", "bad-action", "bad-rule"],
)
def test_replay_rejects_invalid_policy_with_400(policy_yaml: str) -> None:
    response = client.post(
        REPLAY_URL, json={"policy_yaml": policy_yaml}, headers=_admin()
    )
    assert response.status_code == 400
    assert "policy" in response.json()["detail"].lower()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"policy_yaml": "x" * 1_048_577},
        {"policy_yaml": "", "limit": 0},
        {"policy_yaml": "", "limit": 10_001},
        {"policy_yaml": "", "agent_id": ""},
        {"policy_yaml": "", "unexpected": True},
    ],
    ids=["missing", "oversized", "limit-zero", "limit-high", "empty-filter", "extra"],
)
def test_replay_rejects_malformed_requests_with_422(body: dict[str, Any]) -> None:
    assert client.post(REPLAY_URL, json=body, headers=_admin()).status_code == 422


def test_replay_rejects_multibyte_policy_over_byte_budget() -> None:
    body = {"policy_yaml": "# " + "é" * 600_000}
    response = client.post(REPLAY_URL, json=body, headers=_admin())
    assert response.status_code == 400
    assert "exceeds" in response.json()["detail"]


def test_replay_requires_admin_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {"policy_yaml": DENY_DELETE}
    assert client.post(REPLAY_URL, json=body).status_code == 401
    wrong = {"X-API-Key": "nope"}
    assert client.post(REPLAY_URL, json=body, headers=wrong).status_code == 401
    monkeypatch.setattr(settings, "api_key", None)
    assert client.post(REPLAY_URL, json=body).status_code == 403


# --------------------------------------------------------------------------
# Evidence bundle export
# --------------------------------------------------------------------------


def _bundle(params: dict[str, str] | None = None) -> bytes:
    response = client.get(BUNDLE_URL, params=params, headers=_admin())
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    disposition = response.headers["content-disposition"]
    assert disposition == f'attachment; filename="{BUNDLE_FILENAME}"'
    content: bytes = response.content
    return content


def _members(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _pack(members: dict[str, bytes], repin: bool = True) -> bytes:
    """Rebuild an archive; ``repin`` refreshes the manifest digests."""
    members = dict(members)
    if repin and MANIFEST_FILE in members:
        manifest = json.loads(members[MANIFEST_FILE])
        for name in manifest["files"]:
            if name in members:
                manifest["files"][name] = {
                    "sha256": hashlib.sha256(members[name]).hexdigest(),
                    "bytes": len(members[name]),
                }
        members[MANIFEST_FILE] = json.dumps(manifest).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _verify(tmp_path: Path, data: bytes, *extra: str) -> int:
    path = tmp_path / BUNDLE_FILENAME
    path.write_bytes(data)
    return verify_ledger.main(["--bundle", str(path), *extra])


def _signed_ledger(signer: CheckpointSigner) -> None:
    """Traffic with two chained checkpoints and entries after the last one."""
    _seed()
    assert client.post("/api/v1/audit/checkpoints", headers=_admin()).status_code == 200
    _inspect("list_dir")
    assert client.post("/api/v1/audit/checkpoints", headers=_admin()).status_code == 200
    _inspect("read_file", agent="ops-agent")
    assert signer.public_key


def test_bundle_contains_manifest_ledger_ocsf_and_checkpoints(
    signer: CheckpointSigner,
) -> None:
    _signed_ledger(signer)
    members = _members(_bundle())
    assert set(members) == {MANIFEST_FILE, ENTRIES_FILE, OCSF_FILE, CHECKPOINTS_FILE}
    manifest = json.loads(members[MANIFEST_FILE])
    assert manifest["format"] == BUNDLE_FORMAT
    assert manifest["format_version"] == 1
    assert manifest["entry_count"] == 7
    assert manifest["checkpoint_count"] == 2
    assert manifest["ocsf_event_count"] == 7
    assert manifest["chain_verification"]["valid"] is True
    assert manifest["policy_status"]["policy_mode"] == "enforce"
    assert manifest["exported_at"].endswith("+00:00")
    for name in (ENTRIES_FILE, OCSF_FILE, CHECKPOINTS_FILE):
        digest = hashlib.sha256(members[name]).hexdigest()
        assert manifest["files"][name]["sha256"] == digest
    entries = json.loads(members[ENTRIES_FILE])
    assert [entry["id"] for entry in entries] == sorted(e["id"] for e in entries)
    assert entries[0]["prev_hash"] == "0" * 64
    checkpoints = json.loads(members[CHECKPOINTS_FILE])
    for key in (
        "public_key",
        "signature",
        "root_hash",
        "tree_size",
        "checkpoint_hash",
        "prev_checkpoint_hash",
    ):
        assert key in checkpoints[0]
    assert checkpoints[0]["public_key"] == signer.public_key.hex()
    events = [json.loads(line) for line in members[OCSF_FILE].splitlines()]
    assert all(event["class_uid"] == 6003 for event in events)


def test_bundle_agent_filter_narrows_ocsf_only(
    signer: CheckpointSigner, tmp_path: Path
) -> None:
    _signed_ledger(signer)
    data = _bundle({"agent_id": "ops-agent"})
    members = _members(data)
    manifest = json.loads(members[MANIFEST_FILE])
    assert manifest["agent_id_filter"] == "ops-agent"
    assert manifest["entry_count"] == 7
    assert manifest["ocsf_event_count"] == 2
    assert _verify(tmp_path, data) == verify_ledger.EXIT_VALID


def test_bundle_requires_authentication() -> None:
    assert client.get(BUNDLE_URL).status_code == 401
    assert client.get(BUNDLE_URL, headers={"X-API-Key": "nope"}).status_code == 401


def test_bundle_is_deterministic() -> None:
    _seed()
    entries = main.firewall.list_audit_entries()
    kwargs: dict[str, Any] = {
        "chain_verification": main.firewall.verify_chain(),
        "policy_status": PolicyStatus(
            policy_version="v",
            policy_mode="enforce",
            environment="dev",
            fail_closed=False,
        ),
        "exported_at": "2026-12-09T00:00:00+00:00",
    }
    first = build_evidence_bundle(entries, [], **kwargs)
    assert first == build_evidence_bundle(entries, [], **kwargs)
    with zipfile.ZipFile(io.BytesIO(first)) as archive:
        assert archive.namelist()[0] == MANIFEST_FILE
        assert {info.date_time for info in archive.infolist()} == {
            (1980, 1, 1, 0, 0, 0)
        }


def test_empty_ledger_bundle_verifies(tmp_path: Path) -> None:
    data = _bundle()
    manifest = json.loads(_members(data)[MANIFEST_FILE])
    assert manifest["entry_count"] == 0
    assert _verify(tmp_path, data) == verify_ledger.EXIT_VALID


# --------------------------------------------------------------------------
# scripts/verify_ledger.py --bundle (offline)
# --------------------------------------------------------------------------


def test_verify_bundle_valid_and_pinned_key(
    signer: CheckpointSigner, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _signed_ledger(signer)
    data = _bundle()
    assert _verify(tmp_path, data) == verify_ledger.EXIT_VALID
    output = capsys.readouterr().out
    assert "manifest digests verified" in output
    assert "2 signed checkpoints verified" in output
    assert "7 OCSF events match" in output
    assert output.strip().endswith("VALID")
    pinned = tmp_path / "signing.pub"
    pinned.write_bytes(signer.public_key_pem())
    assert _verify(tmp_path, data, "--pubkey", str(pinned)) == 0
    other = tmp_path / "other.pub"
    other.write_text(CheckpointSigner.generate().public_key.hex())
    assert _verify(tmp_path, data, "--pubkey", str(other)) == 1


def test_verify_bundle_json_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed()
    assert _verify(tmp_path, _bundle(), "--json") == 0
    document = json.loads(capsys.readouterr().out)
    assert document["valid"] is True
    assert any("no signed checkpoints" in note for note in document["notes"])


def _edit_json(name: str, mutate: Callable[[Any], None]) -> Callable[..., None]:
    def apply(members: dict[str, bytes]) -> None:
        document = json.loads(members[name])
        mutate(document)
        members[name] = json.dumps(document).encode()

    return apply


def _set(path: tuple[Any, ...], value: Any) -> Callable[[Any], None]:
    def mutate(document: Any) -> None:
        for key in path[:-1]:
            document = document[key]
        document[path[-1]] = value

    return mutate


def _flip_signature(document: Any) -> None:
    signature = document[0]["signature"]
    document[0]["signature"] = ("0" if signature[0] != "0" else "1") + signature[1:]


def _drop_last(document: Any) -> None:
    document.pop()


def _alter_ocsf(members: dict[str, bytes]) -> None:
    lines = members[OCSF_FILE].splitlines()
    event = json.loads(lines[0])
    event["metadata"]["uid"] = "f" * 64
    lines[0] = json.dumps(event).encode()
    members[OCSF_FILE] = b"\n".join(lines) + b"\n"


def _garble_ocsf(members: dict[str, bytes]) -> None:
    lines = members[OCSF_FILE].splitlines()
    lines[1] = b"{not json"
    members[OCSF_FILE] = b"\n".join(lines) + b"\n"


def _drop_ocsf_line(members: dict[str, bytes]) -> None:
    members[OCSF_FILE] = b"\n".join(members[OCSF_FILE].splitlines()[1:]) + b"\n"


def _extra_member(members: dict[str, bytes]) -> None:
    members["notes.txt"] = b"unpinned"


def _drop_manifest(members: dict[str, bytes]) -> None:
    del members[MANIFEST_FILE]


def _drop_entries(members: dict[str, bytes]) -> None:
    del members[ENTRIES_FILE]


def _garble_entries(members: dict[str, bytes]) -> None:
    members[ENTRIES_FILE] = b"[{"


def _invalid_entry_schema(members: dict[str, bytes]) -> None:
    members[ENTRIES_FILE] = b'[{"id": "x"}]'


def _checkpoints_not_list(members: dict[str, bytes]) -> None:
    members[CHECKPOINTS_FILE] = b'{"tree_size": 1}'


TAMPERING: dict[str, tuple[Callable[[dict[str, bytes]], None], bool]] = {
    "entry-field": (_edit_json(ENTRIES_FILE, _set((1, "risk_score"), 99)), True),
    "entry-unpinned": (_edit_json(ENTRIES_FILE, _set((1, "risk_score"), 99)), False),
    "entry-dropped": (_edit_json(ENTRIES_FILE, _drop_last), True),
    "signature": (_edit_json(CHECKPOINTS_FILE, _flip_signature), True),
    "root-hash": (_edit_json(CHECKPOINTS_FILE, _set((0, "root_hash"), "a" * 64)), True),
    "checkpoint-hash": (
        _edit_json(CHECKPOINTS_FILE, _set((0, "checkpoint_hash"), "b" * 64)),
        True,
    ),
    "checkpoint-dropped": (_edit_json(CHECKPOINTS_FILE, _drop_last), True),
    "checkpoints-not-list": (_checkpoints_not_list, True),
    "ocsf-altered": (_alter_ocsf, True),
    "ocsf-garbled": (_garble_ocsf, True),
    "ocsf-count": (_drop_ocsf_line, True),
    "manifest-format": (_edit_json(MANIFEST_FILE, _set(("format",), "other")), False),
    "manifest-count": (_edit_json(MANIFEST_FILE, _set(("entry_count",), 1)), False),
    "manifest-head": (
        _edit_json(MANIFEST_FILE, _set(("chain_verification", "head_hash"), "c")),
        False,
    ),
    "manifest-size": (
        _edit_json(MANIFEST_FILE, _set(("files", OCSF_FILE, "bytes"), 1)),
        False,
    ),
    "manifest-unpinned-file": (
        _edit_json(MANIFEST_FILE, lambda doc: doc["files"].pop(OCSF_FILE)),
        False,
    ),
    "extra-member": (_extra_member, True),
    "missing-manifest": (_drop_manifest, False),
    "missing-entries": (_drop_entries, False),
    "entries-not-json": (_garble_entries, True),
    "entries-bad-schema": (_invalid_entry_schema, True),
}


@pytest.mark.parametrize("case", sorted(TAMPERING), ids=str)
def test_verify_bundle_detects_tampering(
    case: str, signer: CheckpointSigner, tmp_path: Path
) -> None:
    _signed_ledger(signer)
    members = _members(_bundle())
    mutate, repin = TAMPERING[case]
    mutate(members)
    assert _verify(tmp_path, _pack(members, repin)) == verify_ledger.EXIT_TAMPERED


def test_repacked_untouched_bundle_still_verifies(
    signer: CheckpointSigner, tmp_path: Path
) -> None:
    _signed_ledger(signer)
    members = _members(_bundle())
    assert _verify(tmp_path, _pack(members)) == verify_ledger.EXIT_VALID


def test_verify_bundle_usage_and_io_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "missing.zip"
    assert verify_ledger.main(["--bundle", str(missing)]) == verify_ledger.EXIT_ERROR
    assert "evidence bundle not found" in capsys.readouterr().err
    not_zip = tmp_path / "bundle.zip"
    not_zip.write_bytes(b"plain text")
    assert verify_ledger.main(["--bundle", str(not_zip)]) == verify_ledger.EXIT_ERROR
    assert "not a valid zip" in capsys.readouterr().err
    _seed()
    data = _bundle()
    monkeypatch.setattr(verify_ledger, "MAX_BUNDLE_MEMBER_BYTES", 16)
    assert _verify(tmp_path, data) == verify_ledger.EXIT_ERROR
    assert "too large" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        verify_ledger.main(["--bundle", str(not_zip), "--entry-id", "1"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        verify_ledger.main(["--bundle", str(not_zip), "--db", str(not_zip)])


def test_db_mode_still_works(tmp_path: Path) -> None:
    _seed()
    db = Path(main.firewall.ledger.db_path)
    assert verify_ledger.main(["--db", str(db)]) == verify_ledger.EXIT_VALID
    assert verify_ledger.main(["--db", str(tmp_path / "x.db")]) == 2


def test_chain_verification_response_is_shared_with_ledger() -> None:
    _seed()
    members = _members(_bundle())
    recorded = ChainVerificationResponse.model_validate(
        json.loads(members[MANIFEST_FILE])["chain_verification"]
    )
    assert recorded == main.firewall.verify_chain()


# --------------------------------------------------------------------------
# Cockpit UI
# --------------------------------------------------------------------------


def test_cockpit_exposes_export_and_replay_controls() -> None:
    page = client.get("/").text
    assert page == TEMPLATE_PATH.read_text(encoding="utf-8")
    for element_id in (
        'id="export-bundle"',
        'id="bundle-status"',
        'id="replay-form"',
        'id="replay-policy"',
        'id="replay-run"',
        'id="replay-result"',
        'id="replay-body"',
    ):
        assert element_id in page
    assert "Export evidence bundle" in page
    assert "Run shadow replay" in page
    assert "<script>" not in page and "<style" not in page
    assert " onclick=" not in page and " onsubmit=" not in page
    chain_panel = page.split('id="chain-heading"')[1].split("</section>")[0]
    assert 'id="export-bundle"' in chain_panel


def test_cockpit_scripts_call_bundle_and_replay_endpoints() -> None:
    api = (JS_DIR / "api.js").read_text(encoding="utf-8")
    assert '"/api/v1/audit/export/bundle"' in api
    assert '"/api/v1/policies/replay"' in api
    assert "response.blob()" in api
    main_js = (JS_DIR / "main.js").read_text(encoding="utf-8")
    assert "URL.createObjectURL" in main_js
    assert "URL.revokeObjectURL" in main_js
    assert '"aegis-evidence-bundle.zip"' in main_js
    panels = (JS_DIR / "panels.js").read_text(encoding="utf-8")
    for field in (
        "total_entries",
        "newly_blocked_count",
        "newly_require_approval_count",
        "newly_allowed_count",
        "impacted_entries",
    ):
        assert field in panels
    css = (STATIC_DIR / "css" / "cockpit.css").read_text(encoding="utf-8")
    assert ".panel--replay" in css and ".bundle-export" in css
