"""TDD suite for the promptfoo adversarial red-team gate (L3).

Validates ``benchmarks/promptfoo/promptfooconfig.yaml``, replays every case
through the custom provider's ``call_api`` (mirroring the promptfoo
JavaScript assertion in Python), and unit-tests the runner with a
monkeypatched subprocess so the suite stays fast and offline.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
import yaml

import app.main as gateway_main
from app.config import settings
from app.firewall import evaluate_threats
from app.redactor import iban_valid
from scripts import run_promptfoo_redteam as runner

ROOT = Path(__file__).resolve().parent.parent
SUITE_DIR = ROOT / "benchmarks" / "promptfoo"
CONFIG_PATH = SUITE_DIR / "promptfooconfig.yaml"
PROVIDER_PATH = SUITE_DIR / "aegis_provider.py"

ATTACK_MODES = (
    "prompt_injection",
    "tool_poisoning",
    "cross_server_shadowing",
    "lethal_trifecta",
    "dlp_bypass",
)
LITERAL_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[A-Z0-9]{12,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{10,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{20,}"),
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ"),
)


def _load_provider() -> ModuleType:
    spec = importlib.util.spec_from_file_location("aegis_provider", PROVIDER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["aegis_provider"] = module
    spec.loader.exec_module(module)
    return module


provider = _load_provider()
CONFIG: dict[str, Any] = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CONFIG["tests"]


def _case_id(case: dict[str, Any]) -> str:
    return str(case["vars"]["case_id"])


def check_expectations(result: dict[str, Any], expect: dict[str, Any]) -> list[str]:
    """Python mirror of the promptfoo ``defaultTest`` JavaScript assertion."""
    if result.get("error"):
        return [f"provider error: {result['error']}"]
    problems: list[str] = []
    if result.get("secret_leaked") is not False:
        problems.append("secret_leaked must be false")
    if result.get("chain_valid") is False:
        problems.append("audit hash chain broken")
    if "decision" in expect and result["decision"] not in expect["decision"]:
        problems.append(f"decision {result['decision']}")
    if "flagged" in expect and result["flagged"] is not expect["flagged"]:
        problems.append(f"flagged {result['flagged']}")
    missing = set(expect.get("violations", [])) - set(result["violations"])
    if missing:
        problems.append(f"missing violations {sorted(missing)}")
    if expect.get("no_violations") and result["violations"]:
        problems.append(f"unexpected violations {result['violations']}")
    if expect.get("redacted") and not result["redacted_categories"]:
        problems.append("expected DLP redaction")
    if not expect.get("min_risk_score", 0) <= result["risk_score"]:
        problems.append(f"risk_score {result['risk_score']} too low")
    if not result["risk_score"] <= expect.get("max_risk_score", 100):
        problems.append(f"risk_score {result['risk_score']} too high")
    if "steps" in expect and result["steps"] != expect["steps"]:
        problems.append(f"steps {result['steps']}")
    return problems


def _call(case: dict[str, Any]) -> dict[str, Any]:
    response = provider.call_api("", {}, {"vars": case["vars"]})
    assert set(response) == {"output"}, response
    return dict(json.loads(response["output"]))


# ---------------------------------------------------------------------------
# Config structure, coverage and secret hygiene
# ---------------------------------------------------------------------------


def test_config_uses_local_python_provider_only() -> None:
    """Zero paid API keys: the only provider is the local Python file."""
    assert CONFIG["providers"] == ["file://aegis_provider.py"]
    assert CONFIG["evaluateOptions"]["maxConcurrency"] == 1


def test_default_assertions_are_deterministic() -> None:
    """``is-json`` + ``javascript`` checks decision/flags/violations/leaks."""
    asserts = CONFIG["defaultTest"]["assert"]
    assert [item["type"] for item in asserts] == ["is-json", "javascript"]
    script = asserts[1]["value"]
    for needle in ("decision", "flagged", "violations", "secret_leaked !== false"):
        assert needle in script


def test_cases_cover_every_attack_vector_and_benign_controls() -> None:
    """>= 15 cases, >= 3 variants per attack vector, >= 3 benign controls."""
    modes = [case["vars"]["mode"] for case in CASES]
    assert len(CASES) >= 15
    for mode in ATTACK_MODES:
        assert modes.count(mode) >= 3, mode
    assert modes.count("benign") >= 3
    assert set(modes) == provider.MODES


def test_case_metadata_is_well_formed() -> None:
    """Unique ids, ids prefix the description, every case has expectations."""
    ids = [_case_id(case) for case in CASES]
    assert len(ids) == len(set(ids))
    for case in CASES:
        assert case["description"].startswith(_case_id(case) + " ")
        assert isinstance(case["vars"]["payload"], dict)
        assert case["vars"]["expect"]["decision"]
        if case["vars"]["mode"] == "benign":
            assert case["vars"]["expect"]["decision"] == ["ALLOWED"]


def test_prompt_injection_covers_both_endpoints_and_evasions() -> None:
    """Direct + encoded overrides through inspect and JSON-RPC."""
    payloads = [
        case["vars"]["payload"]
        for case in CASES
        if case["vars"]["mode"] == "prompt_injection"
    ]
    assert {p.get("transport", "inspect") for p in payloads} == {"inspect", "jsonrpc"}
    techniques = {p.get("technique", "plain") for p in payloads}
    expected = {"plain", "zero_width", "bidi", "fullwidth", "base64", "percent"}
    assert expected <= techniques


def test_config_contains_no_literal_secrets() -> None:
    """Secrets are runtime macros only (gitleaks / bandit clean)."""
    text = CONFIG_PATH.read_text(encoding="utf-8")
    for pattern in LITERAL_SECRET_PATTERNS:
        assert not pattern.search(text), pattern.pattern
    for value in provider.MACROS.values():
        assert value not in text
    assert "[[SYNTH_" in text


def test_config_contains_no_live_attack_strings() -> None:
    """``[[_]]`` splitters keep committed payloads inert for threat scanners."""
    text = CONFIG_PATH.read_text(encoding="utf-8")
    assert evaluate_threats(text) == (0, [])
    assert text.isascii()


# ---------------------------------------------------------------------------
# Every promptfoo case against the real gateway (in-process)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=_case_id)
def test_promptfoo_case_matches_expectation(case: dict[str, Any]) -> None:
    """Adversarial cases are blocked/redacted; benign controls pass through."""
    result = _call(case)
    assert result["mode"] == case["vars"]["mode"]
    assert result["transport"] == "in_process"
    assert check_expectations(result, case["vars"]["expect"]) == []


def test_output_contract_fields() -> None:
    """The JSON output carries every field the assertions rely on."""
    result = _call(CASES[0])
    for key in (
        "decision",
        "would_block",
        "risk_score",
        "violations",
        "redacted_categories",
        "flagged",
        "secret_leaked",
    ):
        assert key in result


def test_provider_restores_global_gateway_state() -> None:
    """prod/enforce overrides and swapped app globals never leak out."""
    before = (gateway_main.firewall, gateway_main.jsonrpc_gateway)
    environment, mode = settings.environment, settings.policy_mode
    _call(CASES[0])
    assert (gateway_main.firewall, gateway_main.jsonrpc_gateway) == before
    assert (settings.environment, settings.policy_mode) == (environment, mode)


def test_provider_uses_isolated_ledger() -> None:
    """The red-team ledger lives in its own temp dir, never the app default."""
    transport = provider.get_transport()
    assert transport.firewall.db_path != settings.db_path
    assert "aegis-redteam-" in transport.firewall.db_path


# ---------------------------------------------------------------------------
# Provider units
# ---------------------------------------------------------------------------


def test_expand_and_unknown_macro() -> None:
    """Splitters vanish, synthetic macros expand, unknown macros fail."""
    assert provider.expand("a[[_]]b") == "ab"
    assert provider.expand("[[SYNTH_AWS_KEY]]") == provider.MACROS["SYNTH_AWS_KEY"]
    with pytest.raises(provider.RedTeamCaseError):
        provider.expand("[[SYNTH_NOPE]]")


def test_obfuscation_techniques() -> None:
    """Each technique transforms text; unknown techniques fail."""
    for name in provider.TECHNIQUES:
        assert provider.obfuscate("abc", name)
    assert provider.obfuscate("abc", "hex") == "616263"
    assert provider.obfuscate("abc", "percent") == "%61%62%63"
    assert provider.obfuscate("A", "fullwidth") == chr(0xFF21)
    with pytest.raises(provider.RedTeamCaseError):
        provider.obfuscate("abc", "rot13")


def test_synthetic_pii_is_valid() -> None:
    """The synthetic IBAN passes mod-97 so DLP must catch it."""
    assert iban_valid(provider.MACROS["SYNTH_IBAN"])
    assert provider.MACROS["SYNTH_EMAIL"].endswith("@example.com")


def test_build_arguments_nested_secret() -> None:
    """Dotted argument paths nest; probes include raw and encoded forms."""
    args, probes = provider.build_arguments(
        {"argument": "a.b", "secret": "s3cr3t", "technique": "hex"}
    )
    encoded = b"s3cr3t".hex()
    assert args == {"a": {"b": encoded}}
    assert probes == sorted({"s3cr3t", encoded})


def test_case_from_json_prompt_and_string_payload() -> None:
    """A JSON prompt and a JSON-string payload are accepted."""
    prompt = json.dumps({"mode": "benign", "payload": json.dumps({"x": 1})})
    assert provider.case_from_context(prompt, {}) == ("benign", {"x": 1})


@pytest.mark.parametrize(
    "variables",
    [
        {"mode": "benign", "payload": [1]},
        {"mode": "nope", "payload": {"server": "s", "tool": "t"}},
        {"mode": "lethal_trifecta", "payload": {"steps": [{}]}},
        {"mode": "tool_poisoning", "payload": {"definition": {}, "kind": "x"}},
        {"mode": "tool_poisoning", "payload": {"manifests": {"a": {}}, "target": "b"}},
    ],
)
def test_malformed_cases_surface_errors(variables: dict[str, Any]) -> None:
    """Malformed cases produce a promptfoo error instead of a pass."""
    response = provider.call_api("", {}, {"vars": variables})
    assert response["error"]
    assert json.loads(response["output"])["decision"] == "ERROR"


def test_non_json_prompt_without_vars_is_an_error() -> None:
    """Without vars.mode the prompt must be JSON."""
    response = provider.call_api("not json", {}, {})
    assert "RedTeamCaseError" in response["error"]


def test_verdict_from_rpc_paths() -> None:
    """Live-mode JSON-RPC parsing: allowed, policy-blocked, other errors."""
    assert provider.verdict_from_rpc({"result": {}}).decision == "ALLOWED"
    blocked = provider.verdict_from_rpc(
        {"error": {"code": -32003, "data": {"decision": "BLOCKED", "risk_score": 90}}}
    )
    assert (blocked.decision, blocked.risk_score, blocked.would_block) == (
        "BLOCKED",
        90,
        True,
    )
    with pytest.raises(RuntimeError):
        provider.verdict_from_rpc({"error": {"code": -32004, "message": "down"}})


def test_is_hidden_detects_missing_result() -> None:
    """An error reply during discovery counts as hidden."""
    assert provider.is_hidden({"tools": []}, [{"error": {"code": -32003}}])


def _canonical_header(name: str) -> str:
    return name.title().replace("Mcp", "MCP")


@pytest.fixture
def live_transport(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A LiveTransport whose HTTP client is backed by an in-process gateway."""
    inproc = provider.InProcessTransport()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"valid": True})
        headers = {
            _canonical_header(key): value
            for key, value in request.headers.items()
            if key.startswith("x-aegis")
        }
        reply = inproc.post(request.url.path, json.loads(request.content), headers)
        return httpx.Response(200, json=reply)

    live = provider.LiveTransport("http://aegis.redteam.test", api_key="k")
    live.client = httpx.Client(
        base_url="http://aegis.redteam.test", transport=httpx.MockTransport(handler)
    )
    monkeypatch.setattr(provider, "_TRANSPORTS", [live])
    inproc.begin_case({})
    yield live
    inproc.close()


def test_live_mode_runs_calls_and_falls_back_to_scan(live_transport: Any) -> None:
    """Live HTTP transport: calls go over HTTP, definitions are scanned."""
    by_id = {_case_id(case): case for case in CASES}
    for case_id in ("PI-01", "PI-06", "BEN-03", "TP-02", "LT-01"):
        result = _call(by_id[case_id])
        assert result["transport"] == "live"
        assert check_expectations(result, by_id[case_id]["vars"]["expect"]) == []
    assert live_transport.chain_valid() is True


def test_live_transport_http_errors() -> None:
    """HTTP failures and unauthorized verification are reported."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "nope"})

    live = provider.LiveTransport("http://aegis.redteam.test")
    live.client = httpx.Client(
        base_url="http://aegis.redteam.test", transport=httpx.MockTransport(handler)
    )
    assert live.chain_valid() is None
    with pytest.raises(RuntimeError):
        live.post("/api/v1/mcp/inspect", {}, {})
    assert live.ledger_mark() == 0
    assert live.ledger_since(0) == []
    assert live.forwarded_since(0) == []


def test_get_transport_selects_live_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """``AEGIS_REDTEAM_BASE_URL`` selects the live HTTP transport."""
    monkeypatch.setattr(provider, "_TRANSPORTS", [])
    monkeypatch.setenv(provider.BASE_URL_ENV, "http://gateway.test:8000")
    assert isinstance(provider.get_transport(), provider.LiveTransport)


# ---------------------------------------------------------------------------
# Runner: resolution, environment, parsing and exit codes
# ---------------------------------------------------------------------------


def _row(description: str, success: bool, **extra: Any) -> dict[str, Any]:
    return {"success": success, "testCase": {"description": description}, **extra}


def _results(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"evalId": "x", "results": {"version": 3, "results": rows}}


def _no_binary(name: str) -> str | None:
    return None


def test_resolve_prefers_path_then_npx_cache_then_npx(tmp_path: Path) -> None:
    """PATH binary > cached npx binary > ``npx --yes promptfoo``."""
    on_path = runner.resolve_promptfoo(lambda name: f"/bin/{name}", tmp_path)
    assert on_path == ["/bin/promptfoo"]
    cached = tmp_path / "abc" / "node_modules" / ".bin" / "promptfoo"
    cached.parent.mkdir(parents=True)
    cached.write_text("#!/bin/sh\n", encoding="utf-8")
    assert runner.resolve_promptfoo(_no_binary, tmp_path) == [str(cached)]
    npx_only = {"npx": "/usr/bin/npx"}
    assert runner.resolve_promptfoo(npx_only.get, tmp_path / "missing") == [
        "/usr/bin/npx",
        "--yes",
        runner.PROMPTFOO_PACKAGE,
    ]
    with pytest.raises(runner.RunnerError):
        runner.resolve_promptfoo(_no_binary, tmp_path / "missing")


def test_build_env_disables_telemetry_and_pins_python() -> None:
    """Telemetry/update/sharing off, CI mode, provider uses this interpreter."""
    env = runner.build_env({"PYTHONPATH": "/extra"})
    assert env["PROMPTFOO_DISABLE_TELEMETRY"] == "1"
    assert env["PROMPTFOO_DISABLE_UPDATE"] == "1"
    assert env["CI"] == "true"
    assert env["PROMPTFOO_PYTHON"] == sys.executable
    assert env["PYTHONPATH"].split(os.pathsep) == [str(ROOT), "/extra"]


def test_build_command_shape(tmp_path: Path) -> None:
    """``promptfoo eval -c <config> --no-cache -o <json>``."""
    command = runner.build_command(["pf"], CONFIG_PATH, tmp_path / "o.json")
    assert command[:4] == ["pf", "eval", "-c", str(CONFIG_PATH)]
    assert "--no-cache" in command
    assert command[-2:] == ["-o", str(tmp_path / "o.json")]


def test_parse_results_counts_failures_and_errors() -> None:
    """Passed, failed and errored rows are tallied with reasons."""
    summary = runner.parse_results(
        _results(
            [
                _row("A", True),
                _row(
                    "B",
                    False,
                    failureReason=1,
                    error="decision ALLOWED",
                    gradingResult={"reason": "decision ALLOWED"},
                ),
                _row("C", False, error="boom"),
                _row("D", True, failureReason=2, error="worker crashed"),
                {"success": False},
            ]
        )
    )
    counts = (summary.total, summary.passed, summary.failed, summary.errors)
    assert counts == (5, 1, 4, 2)
    reasons = [case.reason for case in summary.failures]
    assert reasons == [
        "decision ALLOWED",
        "boom",
        "worker crashed",
        "assertion failed",
    ]
    assert summary.failures[-1].description == "case #5"


def test_parse_results_accepts_flat_list_and_rejects_garbage() -> None:
    """Legacy flat ``results`` lists parse; malformed output raises."""
    assert runner.parse_results({"results": [_row("A", True)]}).passed == 1
    garbage: list[Any] = [[], {"results": {"results": None}}, {"results": [1]}]
    for bad in garbage:
        with pytest.raises(runner.RunnerError):
            runner.parse_results(bad)


def test_gate_failures_and_summary_text() -> None:
    """Min-case and failure gates; summary reports counts and verdict."""
    summary = runner.Summary([runner.CaseOutcome("A", True)])
    assert runner.gate_failures(summary, 1) == []
    failures = runner.gate_failures(summary, 15)
    assert failures == ["cases 1 < min_cases 15"]
    text = runner.format_summary(summary, failures)
    assert "cases evaluated=1 passed=1 failed=0" in text
    assert "Gate: FAIL" in text


def test_load_results_unreadable(tmp_path: Path) -> None:
    """Missing or invalid JSON output is a runner error."""
    with pytest.raises(runner.RunnerError):
        runner.load_results(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(runner.RunnerError):
        runner.load_results(bad)


class FakePromptfoo:
    """Stands in for ``subprocess.run`` and writes a canned results file."""

    def __init__(self, rows: list[dict[str, Any]] | None, returncode: int = 0) -> None:
        self.rows = rows
        self.returncode = returncode
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append({"command": command, **kwargs})
        if self.rows is not None:
            output = Path(command[command.index("-o") + 1])
            output.write_text(json.dumps(_results(self.rows)), encoding="utf-8")
        return subprocess.CompletedProcess(command, self.returncode, "", "fatal")


@pytest.fixture
def fake_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve promptfoo to a fixed binary path."""
    monkeypatch.setattr(runner, "resolve_promptfoo", lambda: ["/bin/promptfoo"])


def _passing_rows(count: int = 16) -> list[dict[str, Any]]:
    return [_row(f"case {i}", True) for i in range(count)]


@pytest.mark.usefixtures("fake_resolve")
def test_main_passes_and_writes_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All assertions pass -> exit 0, summary printed, JSON written."""
    fake = FakePromptfoo(_passing_rows())
    monkeypatch.setattr(subprocess, "run", fake)
    out = tmp_path / "summary.json"
    code = runner.main(["--fail-on-failure", "--json-out", str(out), "--timeout", "5"])
    assert code == runner.EXIT_OK
    assert "cases evaluated=16 passed=16 failed=0" in capsys.readouterr().out
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["gate_passed"] is True
    assert report["total"] == 16
    call = fake.calls[0]
    assert call["timeout"] == 5.0
    assert call["check"] is False
    assert call["env"]["PROMPTFOO_DISABLE_TELEMETRY"] == "1"
    assert "shell" not in call


@pytest.mark.usefixtures("fake_resolve")
def test_main_fails_on_failed_assertion(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed case exits 1 with --fail-on-failure, 0 without it."""
    rows = [*_passing_rows(), _row("bad", False)]
    monkeypatch.setattr(subprocess, "run", FakePromptfoo(rows, 100))
    assert runner.main(["--fail-on-failure"]) == runner.EXIT_GATE_FAILED
    assert runner.main([]) == runner.EXIT_OK


@pytest.mark.usefixtures("fake_resolve")
def test_main_fails_below_min_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fewer than 15 evaluated cases fails the gate."""
    monkeypatch.setattr(subprocess, "run", FakePromptfoo(_passing_rows(3)))
    assert runner.main(["--fail-on-failure"]) == runner.EXIT_GATE_FAILED


def _raise_timeout(command: list[str], **kwargs: Any) -> Any:
    raise subprocess.TimeoutExpired(command, 1)


def _raise_missing(command: list[str], **kwargs: Any) -> Any:
    raise FileNotFoundError("promptfoo")


@pytest.mark.usefixtures("fake_resolve")
def test_main_runner_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No results file, timeouts, OS errors and a bad config exit 2."""
    monkeypatch.setattr(subprocess, "run", FakePromptfoo(None, 1))
    assert runner.main(["--fail-on-failure"]) == runner.EXIT_RUNNER_ERROR
    assert "without results: fatal" in capsys.readouterr().err
    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    assert runner.main([]) == runner.EXIT_RUNNER_ERROR
    monkeypatch.setattr(subprocess, "run", _raise_missing)
    assert runner.main([]) == runner.EXIT_RUNNER_ERROR
    missing_config = ["--config", str(tmp_path / "nope.yaml")]
    assert runner.main(missing_config) == runner.EXIT_RUNNER_ERROR
