"""Docs/legal-only PR classification and CI latency-gate workflow wiring."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import ci_changed_files as changes

ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


# ---------------------------------------------------------------------------
# scripts.ci_changed_files
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/README.md",
        "docs/adr/0001-RECORD.MD",
        "LICENSE",
        "license",
        "third_party/License",
        ".gitignore",
        "benchmarks/.GITIGNORE",
        "  CHANGELOG.md  ",
        "docs\\windows\\notes.md",
    ],
)
def test_docs_files_are_recognized(path: str) -> None:
    """Markdown, LICENSE and .gitignore match in any directory and case."""
    assert changes.is_docs_file(path)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "   ",
        "app/main.py",
        "Makefile",
        ".github/workflows/ci.yml",
        "LICENSE.txt",
        "LICENSES/apache.txt",
        "docs/md",
        "notes.markdown",
        ".gitignore.bak",
        ".dockerignore",
        "README.md.py",
    ],
)
def test_non_docs_files_are_rejected(path: str) -> None:
    """Code, config and look-alike names are never docs files."""
    assert not changes.is_docs_file(path)


@pytest.mark.parametrize(
    ("paths", "expected"),
    [
        (["README.md", "LICENSE", ".gitignore", "docs/README.md"], True),
        (["docs/guide.md", ""], True),
        (["README.md", "app/main.py"], False),
        (["scripts/benchmark_latency.py"], False),
        ([], False),
        (["", "  "], False),
    ],
)
def test_is_docs_only(paths: list[str], expected: bool) -> None:
    """Only a non-empty, all-docs change set is docs-only (fail safe)."""
    assert changes.is_docs_only(paths) is expected


@pytest.mark.parametrize(
    ("stdin", "expected"),
    [
        ("README.md\ndocs/README.md\nLICENSE\n", "docs_only=true"),
        ("README.md\napp/firewall.py\n", "docs_only=false"),
        ("", "docs_only=false"),
    ],
)
def test_main_prints_github_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stdin: str,
    expected: str,
) -> None:
    """stdout is exactly one ``$GITHUB_OUTPUT`` line; diagnostics go to stderr."""
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert changes.main() == 0
    captured = capsys.readouterr()
    assert captured.out == expected + "\n"
    assert "changed file(s)" in captured.err


# ---------------------------------------------------------------------------
# .github/workflows/ci.yml
# ---------------------------------------------------------------------------


def _steps() -> list[dict[str, Any]]:
    workflow = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["quality-gates"]["steps"]
    assert isinstance(steps, list)
    return steps


def _step(step_id: str) -> dict[str, Any]:
    matches = [step for step in _steps() if step.get("id") == step_id]
    assert len(matches) == 1, step_id
    return matches[0]


def test_no_expression_interpolation_inside_run_scripts() -> None:
    """Script-injection guard: ``${{ }}`` never appears inside ``run:``."""
    for step in _steps():
        assert "${{" not in str(step.get("run", "")), step.get("name")


def test_latency_gate_gates_p95_and_keeps_reporting_p99() -> None:
    """CI gates inspect p95 at 10 ms with --fail-on-regression."""
    gate = _step("latency-gate")
    run = str(gate["run"])
    assert "scripts.benchmark_latency" in run
    assert re.search(r"--gate-percentile\s+95\b", run)
    assert re.search(r"--max-ms\s+10(\.0)?\b", run)
    assert "--fail-on-regression" in run
    assert "--skip-asgi" not in run


def test_latency_gate_is_skipped_only_for_docs_only_prs() -> None:
    """The gate runs unless the PR change detector reports docs-only."""
    gate = _step("latency-gate")
    assert gate["if"] == "steps.changes.outputs.docs_only != 'true'"
    detector = _step("changes")
    assert detector["if"] == "github.event_name == 'pull_request'"
    assert detector["shell"] == "bash"  # implies -eo pipefail
    assert detector["env"] == {"BASE_SHA": "${{ github.event.pull_request.base.sha }}"}
    run = str(detector["run"])
    assert 'git diff --name-only "$BASE_SHA" HEAD' in run
    assert "scripts.ci_changed_files" in run
    assert '>> "$GITHUB_OUTPUT"' in run
    names = [step.get("id") for step in _steps()]
    assert names.index("changes") < names.index("latency-gate")


def test_other_gates_never_depend_on_docs_only_detection() -> None:
    """Docs-only PRs still run every other quality and docs gate."""
    for step in _steps():
        if step.get("id") == "latency-gate":
            continue
        assert "docs_only" not in str(step.get("if", "")), step.get("name")
