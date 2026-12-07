"""Tests for the reproducible latency benchmark and its CI p99 gate."""

import json
import tempfile
from pathlib import Path

import pytest

from scripts import benchmark_latency as bench
from scripts.evaluate_detection import percentile


def _stats(suite: str, scenario: str, p99: float) -> bench.LatencyStats:
    return bench.LatencyStats(suite, scenario, 10, p99, p99, p99, p99, 100.0)


def _parse_json(stdout: str) -> dict[str, object]:
    """The JSON report precedes the blank line and the Markdown table."""
    payload, _, _ = stdout.partition("\n\n| Suite")
    return dict(json.loads(payload))


# ---------------------------------------------------------------------------
# Percentiles and summaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pct", "expected"),
    [(50, 50.0), (95, 95.0), (99, 99.0), (100, 100.0)],
)
def test_percentile_nearest_rank(pct: float, expected: float) -> None:
    """Nearest-rank percentiles over 1..100 are exact and order-independent."""
    values = [float(v) for v in range(100, 0, -1)]
    assert percentile(values, pct) == expected


def test_percentile_small_and_empty_samples() -> None:
    """Tiny samples round up to the next rank; empty samples are 0."""
    assert percentile([3.0, 1.0, 2.0], 50) == 2.0
    assert percentile([3.0, 1.0, 2.0], 99) == 3.0
    assert percentile([], 99) == 0.0


def test_summarize_computes_distribution_and_throughput() -> None:
    """p50/p95/p99/max and rps derive from the raw samples and wall time."""
    samples = [float(v) for v in range(1, 101)]
    stats = bench.summarize("inspect", "benign", samples, wall_seconds=0.5)
    assert (stats.p50_ms, stats.p95_ms, stats.p99_ms) == (50.0, 95.0, 99.0)
    assert stats.max_ms == 100.0
    assert stats.iterations == 100
    assert stats.throughput_rps == 200.0


def test_summarize_zero_wall_time_and_empty_samples() -> None:
    """Degenerate runs never divide by zero."""
    stats = bench.summarize("inspect", "benign", [], wall_seconds=0.0)
    assert stats.throughput_rps == 0.0
    assert stats.max_ms == 0.0


def test_measure_runs_warmup_then_timed_iterations() -> None:
    """Warmup calls are untimed; every timed call yields one sample."""
    calls: list[int] = []
    stats = bench.measure("inspect", "x", lambda: calls.append(1), 7, 3)
    assert len(calls) == 10
    assert stats.iterations == 7
    assert stats.p99_ms >= stats.p50_ms >= 0.0


# ---------------------------------------------------------------------------
# Workload sanity
# ---------------------------------------------------------------------------


def test_workload_scenarios_exercise_intended_paths() -> None:
    """Benign passes, DLP-heavy redacts, obfuscated and blocked are blocked."""
    with bench.bench_firewall() as firewall:
        verdicts = {
            name: firewall.inspect(bench.build_request(name))
            for name in bench.INSPECT_SCENARIOS
        }
        assert firewall.verify_chain().valid
    assert not verdicts["benign"].would_block
    assert not verdicts["benign"].redacted_categories
    assert len(verdicts["dlp_heavy"].redacted_categories) >= 3
    assert verdicts["obfuscated"].would_block
    assert verdicts["blocked"].would_block


def test_asgi_suite_measures_both_endpoints() -> None:
    """The HTTP suite hits /inspect and /jsonrpc and restores app globals."""
    import app.main as main

    original = (main.firewall, main.jsonrpc_gateway)
    results = bench.run_asgi_suite(iterations=3, warmup=1)
    assert [r.scenario for r in results] == [
        "POST /api/v1/mcp/inspect",
        "POST /api/v1/mcp/jsonrpc",
    ]
    assert all(r.suite == "asgi" and r.iterations == 3 for r in results)
    assert (main.firewall, main.jsonrpc_gateway) == original


def test_asgi_post_raises_on_http_error() -> None:
    """A non-200 response aborts the benchmark instead of timing errors."""
    with bench.asgi_client() as client:
        operation = bench._post(client, "/api/v1/does-not-exist", {})
        with pytest.raises(RuntimeError, match="HTTP 404"):
            operation()


def test_http_headers_forward_configured_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When ``AEGIS_API_KEY`` is configured the benchmark authenticates."""
    from app.config import settings

    monkeypatch.setattr(settings, "api_key", "bench-key")
    assert bench._http_headers()["X-API-Key"] == "bench-key"
    monkeypatch.setattr(settings, "api_key", None)
    assert "X-API-Key" not in bench._http_headers()


# ---------------------------------------------------------------------------
# Gate
# ---------------------------------------------------------------------------


def test_gate_uses_worst_inspect_scenario_and_ignores_asgi() -> None:
    """HTTP numbers never fail the gate; the worst inspect p99 does."""
    results = [
        _stats("inspect", "benign", 1.0),
        _stats("inspect", "dlp_heavy", 4.0),
        _stats("asgi", "POST /api/v1/mcp/inspect", 500.0),
    ]
    gate = bench.check_gate(results, max_ms=5.0, enforced=True)
    assert gate.passed
    assert gate.gate_percentile == 99
    assert (gate.worst_scenario, gate.observed_p99_ms) == ("dlp_heavy", 4.0)
    failing = bench.check_gate(results, max_ms=3.0, enforced=True)
    assert not failing.passed


def test_gate_without_inspect_results_passes() -> None:
    """An empty inspect suite reports 0 ms and passes."""
    gate = bench.check_gate([], max_ms=1.0, enforced=False)
    assert gate.passed
    assert gate.worst_scenario == ""


def test_markdown_table_lists_every_scenario_and_verdict() -> None:
    """The Markdown summary has one row per scenario plus the verdict."""
    results = [_stats("inspect", "benign", 1.0), _stats("asgi", "POST /x", 2.0)]
    gate = bench.check_gate(results, max_ms=0.5, enforced=False)
    table = bench.format_markdown(results, gate)
    assert "| inspect | benign | 10 |" in table
    assert "| asgi | POST /x | 10 |" in table
    assert "FAIL" in table


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_pass_threshold_emits_json_and_markdown(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A generous budget passes with exit 0 and a complete JSON report."""
    out = tmp_path / "bench.json"
    argv = ["--iterations", "5", "--warmup", "1", "--max-p99-ms", "10000"]
    code = bench.main([*argv, "--fail-on-regression", "--json-out", str(out)])
    assert code == 0
    stdout = capsys.readouterr().out
    report = _parse_json(stdout)
    assert json.loads(out.read_text(encoding="utf-8")) == report
    assert report["config"] == {"iterations": 5, "warmup": 1, "ledger": "sqlite-wal"}
    gate = report["gate"]
    assert isinstance(gate, dict) and gate["passed"] and gate["enforced"]
    results = report["results"]
    assert isinstance(results, list)
    suites = {(r["suite"], r["scenario"]) for r in results}
    assert {("inspect", name) for name in bench.INSPECT_SCENARIOS} <= suites
    assert ("asgi", "POST /api/v1/mcp/jsonrpc") in suites
    for row in results:
        assert set(row) >= {"p50_ms", "p95_ms", "p99_ms", "max_ms", "throughput_rps"}
    assert "| Suite | Scenario |" in stdout
    assert "PASS" in stdout


def test_cli_fail_on_regression_exits_non_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An impossible budget with ``--fail-on-regression`` exits 1."""
    argv = ["--iterations", "3", "--warmup", "0", "--max-p99-ms", "0", "--skip-asgi"]
    assert bench.main([*argv, "--fail-on-regression"]) == 1
    captured = capsys.readouterr()
    assert "Latency regression" in captured.err
    gate = _parse_json(captured.out)["gate"]
    assert isinstance(gate, dict) and not gate["passed"]


def test_cli_regression_is_report_only_without_flag(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without ``--fail-on-regression`` an exceeded budget still exits 0."""
    argv = ["--iterations", "3", "--warmup", "0", "--max-p99-ms", "0", "--skip-asgi"]
    assert bench.main(argv) == 0
    report = _parse_json(capsys.readouterr().out)
    results = report["results"]
    assert isinstance(results, list)
    assert {r["suite"] for r in results} == {"inspect"}


def test_cli_defaults_and_argument_validation() -> None:
    """Defaults match the documented budget; invalid counts are rejected."""
    args = bench.build_parser().parse_args([])
    assert (args.iterations, args.warmup, args.max_ms) == (500, 50, 10.0)
    assert args.gate_percentile == 99
    assert not args.fail_on_regression
    with pytest.raises(SystemExit):
        bench.build_parser().parse_args(["--iterations", "0"])
    with pytest.raises(SystemExit):
        bench.build_parser().parse_args(["--warmup", "-1"])


# ---------------------------------------------------------------------------
# p95 / p99 gate selection
# ---------------------------------------------------------------------------


def _tail_stats(scenario: str, p95: float, p99: float) -> bench.LatencyStats:
    return bench.LatencyStats("inspect", scenario, 100, 1.0, p95, p99, p99, 50.0)


def test_gate_p95_passes_despite_p99_spike_and_reports_p99() -> None:
    """A single shared-runner p99 spike fails p99 gating but not p95 gating."""
    results = [_tail_stats("benign", 2.0, 3.0), _tail_stats("dlp_heavy", 2.66, 42.0)]
    p95 = bench.check_gate(results, max_ms=10.0, enforced=True, gate_percentile=95)
    assert p95.passed and p95.gate_percentile == 95
    assert (p95.worst_scenario, p95.observed_ms) == ("dlp_heavy", 2.66)
    assert p95.observed_p99_ms == 42.0
    p99 = bench.check_gate(results, max_ms=10.0, enforced=True, gate_percentile=99)
    assert not p99.passed
    assert p99.observed_ms == p99.observed_p99_ms == 42.0


def test_gate_p95_reports_worst_p99_across_scenarios() -> None:
    """observed_p99_ms is the worst inspect p99, even from another scenario."""
    results = [_tail_stats("benign", 5.0, 6.0), _tail_stats("blocked", 1.0, 9.0)]
    gate = bench.check_gate(results, max_ms=4.0, enforced=False, gate_percentile=95)
    assert not gate.passed
    assert (gate.worst_scenario, gate.observed_ms) == ("benign", 5.0)
    assert gate.observed_p99_ms == 9.0


def test_gate_rejects_unsupported_percentile() -> None:
    """Only p95 and p99 can be gated."""
    with pytest.raises(ValueError, match="gate_percentile"):
        bench.check_gate([], max_ms=1.0, enforced=False, gate_percentile=50)


@pytest.mark.parametrize(
    ("percentile_", "note"), [(95, "reported, not gated"), (99, "gated")]
)
def test_markdown_names_gated_percentile_and_p99(percentile_: int, note: str) -> None:
    """The verdict line states the gated percentile and the observed p99."""
    results = [_tail_stats("benign", 2.5, 7.25)]
    gate = bench.check_gate(results, 10.0, True, gate_percentile=percentile_)
    verdict = bench.format_markdown(results, gate).splitlines()[-1]
    assert f"p{percentile_} <= 10.0 ms: PASS" in verdict
    assert "worst inspect p99 = 7.250 ms" in verdict
    assert note in verdict


def test_cli_gate_percentile_choices() -> None:
    """``--gate-percentile`` accepts 95/99; ``--max-p99-ms`` stays an alias."""
    parser = bench.build_parser()
    args = parser.parse_args(["--gate-percentile", "95", "--max-p99-ms", "7.5"])
    assert (args.gate_percentile, args.max_ms) == (95, 7.5)
    assert parser.parse_args(["--max-ms", "3"]).max_ms == 3.0
    with pytest.raises(SystemExit):
        parser.parse_args(["--gate-percentile", "50"])


def test_cli_gate_p95_reports_all_percentiles(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Gating p95 still emits p50/p95/p99/max in JSON and Markdown."""
    argv = ["--iterations", "3", "--warmup", "0", "--skip-asgi"]
    argv += ["--gate-percentile", "95", "--max-ms", "0", "--fail-on-regression"]
    assert bench.main(argv) == 1
    captured = capsys.readouterr()
    assert "Latency regression: inspect p95" in captured.err
    report = _parse_json(captured.out)
    assert report["config"] == {"iterations": 3, "warmup": 0, "ledger": "sqlite-wal"}
    gate = report["gate"]
    assert isinstance(gate, dict)
    assert gate["gate_percentile"] == 95 and not gate["passed"]
    assert {"observed_ms", "observed_p99_ms", "max_ms"} <= set(gate)
    results = report["results"]
    assert isinstance(results, list)
    for row in results:
        assert {"p50_ms", "p95_ms", "p99_ms", "max_ms"} <= set(row)
    assert "| p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |" in captured.out
    assert "worst inspect p99 =" in captured.out


# ---------------------------------------------------------------------------
# tmpfs (/dev/shm) ledger placement
# ---------------------------------------------------------------------------


def test_select_temp_root_prefers_writable_tmpfs_on_linux(tmp_path: Path) -> None:
    """A writable directory is chosen on Linux."""
    assert bench.select_temp_root(tmp_path, system="linux") == tmp_path


@pytest.mark.parametrize("system", ["darwin", "win32", "cygwin"])
def test_select_temp_root_ignores_non_linux(tmp_path: Path, system: str) -> None:
    """Non-Linux platforms always use the default temporary directory."""
    assert bench.select_temp_root(tmp_path, system=system) is None


def test_select_temp_root_falls_back_when_missing(tmp_path: Path) -> None:
    """A missing (or non-directory) candidate falls back to the default."""
    assert bench.select_temp_root(tmp_path / "absent", system="linux") is None
    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    assert bench.select_temp_root(regular, system="linux") is None


def test_select_temp_root_falls_back_when_not_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read-only candidate falls back to the default."""
    monkeypatch.setattr("scripts.benchmark_latency.os.access", lambda *_a: False)
    assert bench.select_temp_root(tmp_path, system="linux") is None


def test_select_temp_root_defaults_to_dev_shm() -> None:
    """The default candidate is /dev/shm and is used on Linux when present."""
    assert Path("/dev/shm") == bench.TMPFS_ROOT
    expected = bench.select_temp_root(bench.TMPFS_ROOT)
    assert bench.select_temp_root() == expected


def test_ledger_directory_uses_selected_root(tmp_path: Path) -> None:
    """The private ledger directory is created under the tmpfs root."""
    with bench.ledger_directory(tmp_path) as ledger:
        assert ledger.parent == tmp_path and ledger.is_dir()
        assert ledger.name.startswith("aegis-latency-")
    assert not ledger.exists()


def test_ledger_directory_falls_back_on_os_error(tmp_path: Path) -> None:
    """An unusable root (e.g. full or vanished /dev/shm) falls back cleanly."""
    with bench.ledger_directory(tmp_path / "vanished") as ledger:
        assert ledger.is_dir()
        assert ledger.parent == Path(tempfile.gettempdir())
    assert not ledger.exists()


def test_bench_firewall_places_ledger_on_selected_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """bench_firewall writes its WAL ledger under the selected tmpfs root."""
    monkeypatch.setattr(bench, "select_temp_root", lambda: tmp_path)
    with bench.bench_firewall() as firewall:
        firewall.inspect(bench.build_request("benign"))
        assert list(tmp_path.glob("aegis-latency-*/bench_audit.db"))
    assert not list(tmp_path.glob("aegis-latency-*"))


@pytest.mark.parametrize(
    ("root", "tmpfs"), [(Path("/dev/shm"), "true"), (None, "false")]
)
def test_environment_reports_ledger_placement(
    monkeypatch: pytest.MonkeyPatch, root: Path | None, tmpfs: str
) -> None:
    """The JSON environment records where the ledger lives."""
    monkeypatch.setattr(bench, "select_temp_root", lambda: root)
    env = bench.environment_info()
    assert env["tmpfs"] == tmpfs
    assert env["temp_root"] == str(root or tempfile.gettempdir())
