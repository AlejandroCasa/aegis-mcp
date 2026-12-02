"""promptfoo adversarial red-team gate for the Aegis-MCP gateway (L3).

Runs ``promptfoo eval`` on ``benchmarks/promptfoo/promptfooconfig.yaml``
(custom Python provider, zero paid LLM API keys), parses the evaluation JSON
and prints a concise pass/fail summary. The promptfoo CLI is resolved from
``PATH``, then the ``~/.npm/_npx`` cache, then ``npx --yes promptfoo``.

Exit codes: ``0`` every assertion passed (and at least ``--min-cases`` cases
ran) or ``--fail-on-failure`` is off; ``1`` the gate failed; ``2`` promptfoo
could not be run or produced no parseable results. Usage::

    uv run python -m scripts.run_promptfoo_redteam --fail-on-failure \
        [--json-out PATH] [--timeout 120]
"""

import argparse
import json
import os
import shutil
import subprocess  # nosec B404 - fixed argv, no shell, trusted local binary
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "benchmarks" / "promptfoo" / "promptfooconfig.yaml"
DEFAULT_NPX_CACHE = Path.home() / ".npm" / "_npx"
PROMPTFOO_PACKAGE = "promptfoo@0.126.0"
MIN_CASES = 15
PROMPTFOO_ERROR_REASON = 2  # ResultFailureReason.ERROR (1 = ASSERT)
DEFAULT_TIMEOUT = 600.0

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_RUNNER_ERROR = 2

Which = Callable[[str], str | None]


class RunnerError(RuntimeError):
    """promptfoo could not be executed or its output could not be parsed."""


# ---------------------------------------------------------------------------
# promptfoo resolution and execution
# ---------------------------------------------------------------------------


def _npx_cached_binaries(cache_dir: Path) -> list[Path]:
    """Return cached ``promptfoo`` binaries, most recently installed first."""
    if not cache_dir.is_dir():
        return []
    found = [p for p in cache_dir.glob("*/node_modules/.bin/promptfoo") if p.exists()]
    return sorted(found, key=lambda path: path.stat().st_mtime, reverse=True)


def resolve_promptfoo(
    which: Which = shutil.which, npx_cache: Path = DEFAULT_NPX_CACHE
) -> list[str]:
    """Return the argv prefix that runs the promptfoo CLI."""
    installed = which("promptfoo")
    if installed:
        return [installed]
    cached = _npx_cached_binaries(npx_cache)
    if cached:
        return [str(cached[0])]
    npx = which("npx")
    if npx:
        return [npx, "--yes", PROMPTFOO_PACKAGE]
    raise RunnerError(
        "promptfoo CLI not found: install Node.js 22 (npx) or `npm i -g promptfoo`"
    )


def build_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Offline-friendly, telemetry-free environment for the promptfoo run."""
    env = dict(os.environ if base is None else base)
    env.update(
        {
            "PROMPTFOO_DISABLE_TELEMETRY": "1",
            "PROMPTFOO_DISABLE_UPDATE": "1",
            "PROMPTFOO_DISABLE_SHARING": "1",
            "CI": "true",
            "PROMPTFOO_PYTHON": sys.executable,
        }
    )
    pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT), pythonpath]))
    return env


def build_command(prefix: Sequence[str], config: Path, output: Path) -> list[str]:
    """Full ``promptfoo eval`` argv."""
    return [
        *prefix,
        "eval",
        "-c",
        str(config),
        "--no-cache",
        "--no-table",
        "--no-progress-bar",
        "-o",
        str(output),
    ]


def run_promptfoo(
    command: Sequence[str], env: Mapping[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Execute promptfoo (non-zero exit is expected when assertions fail)."""
    try:
        return subprocess.run(  # nosec B603 - argv list, shell=False
            list(command),
            cwd=ROOT,
            env=dict(env),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RunnerError(f"promptfoo timed out after {timeout:.0f}s") from exc
    except OSError as exc:
        raise RunnerError(f"cannot execute promptfoo: {exc}") from exc


# ---------------------------------------------------------------------------
# Result parsing
# ---------------------------------------------------------------------------


@dataclass
class CaseOutcome:
    """One evaluated promptfoo test case."""

    description: str
    passed: bool
    reason: str = ""


@dataclass
class Summary:
    """Aggregated promptfoo evaluation results."""

    cases: list[CaseOutcome] = field(default_factory=list)
    errors: int = 0

    @property
    def total(self) -> int:
        """Number of evaluated cases."""
        return len(self.cases)

    @property
    def passed(self) -> int:
        """Cases whose every assertion passed."""
        return sum(1 for case in self.cases if case.passed)

    @property
    def failed(self) -> int:
        """Cases with a failed assertion or provider error."""
        return self.total - self.passed

    @property
    def failures(self) -> list[CaseOutcome]:
        """The failing cases."""
        return [case for case in self.cases if not case.passed]

    def as_dict(self) -> dict[str, Any]:
        """JSON-serializable view (``--json-out``)."""
        return {
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "errors": self.errors,
            "failures": [
                {"description": case.description, "reason": case.reason}
                for case in self.failures
            ],
        }


def _result_rows(data: Any) -> list[Any]:
    """Locate the per-case rows (promptfoo v3+ nests them under results)."""
    if not isinstance(data, dict):
        raise RunnerError("promptfoo output is not a JSON object")
    results = data.get("results")
    if isinstance(results, dict):
        results = results.get("results")
    if not isinstance(results, list):
        raise RunnerError("promptfoo output has no results list")
    return results


def _describe(row: Mapping[str, Any], index: int) -> str:
    test_case = row.get("testCase")
    if isinstance(test_case, dict) and test_case.get("description"):
        return str(test_case["description"])
    return str(row.get("description") or f"case #{index + 1}")


def _reason(row: Mapping[str, Any]) -> str:
    grading = row.get("gradingResult")
    if isinstance(grading, dict) and grading.get("reason"):
        return str(grading["reason"])
    if row.get("error"):
        return str(row["error"])
    return "assertion failed"


def _is_error(row: Mapping[str, Any]) -> bool:
    """Provider/runtime error (promptfoo ``failureReason`` 2), not an assert."""
    failure_reason = row.get("failureReason")
    if isinstance(failure_reason, int):
        return failure_reason == PROMPTFOO_ERROR_REASON
    return bool(row.get("error")) and not isinstance(row.get("gradingResult"), dict)


def parse_results(data: Any) -> Summary:
    """Parse promptfoo ``-o results.json`` output into a :class:`Summary`."""
    summary = Summary()
    for index, row in enumerate(_result_rows(data)):
        if not isinstance(row, dict):
            raise RunnerError(f"promptfoo result #{index + 1} is not an object")
        passed = row.get("success") is True and not _is_error(row)
        summary.errors += 1 if _is_error(row) else 0
        reason = "" if passed else _reason(row)
        summary.cases.append(CaseOutcome(_describe(row, index), passed, reason))
    return summary


def load_results(path: Path) -> Summary:
    """Read and parse the promptfoo JSON output file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunnerError(f"cannot read promptfoo results {path}: {exc}") from exc
    return parse_results(data)


def gate_failures(summary: Summary, min_cases: int) -> list[str]:
    """Human-readable gate failures (empty when the gate passes)."""
    failures: list[str] = []
    if summary.total < min_cases:
        failures.append(f"cases {summary.total} < min_cases {min_cases}")
    if summary.failed:
        failures.append(f"{summary.failed} case(s) failed")
    return failures


def format_summary(summary: Summary, failures: list[str]) -> str:
    """Concise console report."""
    lines = [
        "Aegis-MCP promptfoo red-team",
        f"  cases evaluated={summary.total} passed={summary.passed} "
        f"failed={summary.failed} errors={summary.errors}",
    ]
    lines.extend(f"  FAIL {c.description}: {c.reason}" for c in summary.failures)
    verdict = "PASS" if not failures else "FAIL: " + "; ".join(failures)
    lines.append(f"Gate: {verdict}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """CLI argument parser."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument(
        "--fail-on-failure",
        action="store_true",
        help="Exit 1 when any case fails or fewer than --min-cases ran.",
    )
    parser.add_argument("--json-out", type=Path, help="Write a JSON summary here.")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--min-cases", type=int, default=MIN_CASES)
    return parser


def evaluate(config: Path, timeout: float) -> Summary:
    """Run promptfoo on ``config`` and parse its results."""
    if not config.is_file():
        raise RunnerError(f"promptfoo config not found: {config}")
    prefix = resolve_promptfoo()
    with tempfile.TemporaryDirectory(prefix="aegis-promptfoo-") as tmp:
        output = Path(tmp) / "results.json"
        completed = run_promptfoo(
            build_command(prefix, config, output), build_env(), timeout
        )
        if not output.is_file():
            detail = (completed.stderr or completed.stdout).strip()[-2000:]
            raise RunnerError(
                f"promptfoo exited {completed.returncode} without results: {detail}"
            )
        return load_results(output)


def main(argv: list[str] | None = None) -> int:
    """Run the red-team gate; returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        summary = evaluate(args.config.resolve(), args.timeout)
    except RunnerError as exc:
        print(f"promptfoo red-team error: {exc}", file=sys.stderr)
        return EXIT_RUNNER_ERROR
    failures = gate_failures(summary, args.min_cases)
    print(format_summary(summary, failures))
    if args.json_out:
        report: dict[str, Any] = {"gate_passed": not failures}
        report.update(gate_failures=failures, **summary.as_dict())
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if failures and args.fail_on_failure:
        return EXIT_GATE_FAILED
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
