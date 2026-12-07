"""PyPI distribution: console scripts, server.json packages, release OIDC job.

Covers the ``uvx aegis-mcp-gateway`` packaging contract: ``[project.scripts]`` entry
points resolve to callable ``main`` functions, the wheel ships only ``app``,
``server.json`` advertises both the ``oci`` and ``pypi`` packages, the release
workflow publishes via PyPI Trusted Publishing with least privilege, and the
historical ``scripts.scan_mcp_server`` module stays an alias of ``app.scan``.
"""

from __future__ import annotations

import importlib
import json
import re
import subprocess
import sys
import tomllib
from importlib import metadata
from pathlib import Path
from typing import Any

import pytest
import yaml

import app.scan
from scripts import check_release_version as crv

ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SERVER_NAME = "io.github.AlejandroCasa/aegis-mcp"
_PINNED_REF = re.compile(r"@(?:v\d+\.\d+\.\d+|[0-9a-f]{40})$")

EXPECTED_SCRIPTS = {
    "aegis-mcp-gateway": "app.mcp_server:main",
    "aegis-mcp": "app.mcp_server:main",
    "aegis-mcp-wrap": "app.stdio_wrap:main",
    "aegis-mcp-scan": "app.scan:main",
}
EXPECTED_ENV = [
    "AEGIS_ENVIRONMENT",
    "AEGIS_POLICY_MODE",
    "AEGIS_ENABLE_DLP_REDACTION",
]


@pytest.fixture(scope="module")
def pyproject() -> dict[str, Any]:
    loaded: dict[str, Any] = tomllib.loads(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    return loaded


@pytest.fixture(scope="module")
def server() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(
        (ROOT / "server.json").read_text(encoding="utf-8")
    )
    return loaded


@pytest.fixture(scope="module")
def pypi_job() -> dict[str, Any]:
    workflow = yaml.safe_load(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    job: dict[str, Any] = workflow["jobs"]["pypi"]
    return job


# --------------------------------------------------------------------------
# pyproject.toml: build backend and console scripts
# --------------------------------------------------------------------------


def test_project_scripts_are_declared(pyproject: dict[str, Any]) -> None:
    assert pyproject["project"]["scripts"] == EXPECTED_SCRIPTS


@pytest.mark.parametrize(("name", "target"), sorted(EXPECTED_SCRIPTS.items()))
def test_project_scripts_resolve_to_callable_main(name: str, target: str) -> None:
    module_name, _, attribute = target.partition(":")
    entry = getattr(importlib.import_module(module_name), attribute)
    assert attribute == "main", name
    assert callable(entry), name


def test_installed_distribution_exposes_console_scripts() -> None:
    entry_points = metadata.distribution("aegis-mcp-gateway").entry_points
    scripts = {
        ep.name: ep.value for ep in entry_points if ep.group == "console_scripts"
    }
    assert scripts == EXPECTED_SCRIPTS
    for ep in entry_points:
        assert callable(ep.load()), ep.name


def test_build_backend_ships_only_the_app_package(pyproject: dict[str, Any]) -> None:
    assert pyproject["build-system"]["build-backend"] == "uv_build"
    uv = pyproject["tool"]["uv"]
    assert uv["package"] is True
    assert uv["build-backend"] == {"module-root": "", "module-name": "app"}
    assert pyproject["project"]["license-files"] == ["LICENSE"]


def test_build_artifacts_are_gitignored() -> None:
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "dist/" in ignored


def test_dockerfile_still_installs_dependencies_without_the_project() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "uv sync --frozen --no-dev --no-install-project" in dockerfile
    assert "COPY app ./app" in dockerfile


# --------------------------------------------------------------------------
# server.json: oci + pypi packages (MCP Registry schema 2025-12-11)
# --------------------------------------------------------------------------


def _packages(server: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {pkg["registryType"]: pkg for pkg in server["packages"]}


def test_server_json_lists_oci_and_pypi_stdio_packages(
    server: dict[str, Any],
) -> None:
    assert "2025-12-11" in server["$schema"]
    packages = _packages(server)
    assert set(packages) == {"oci", "pypi"}
    for pkg in packages.values():
        assert pkg["transport"] == {"type": "stdio"}


def test_server_json_pypi_package_matches_project(
    server: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    pypi = _packages(server)["pypi"]
    assert pypi["identifier"] == pyproject["project"]["name"] == "aegis-mcp-gateway"
    assert pypi["version"] == pyproject["project"]["version"] == server["version"]
    assert pypi["registryBaseUrl"] == "https://pypi.org"
    assert pypi["runtimeHint"] == "uvx"


def test_server_json_packages_share_environment_variables(
    server: dict[str, Any],
) -> None:
    packages = _packages(server)
    names = {
        kind: [env["name"] for env in pkg["environmentVariables"]]
        for kind, pkg in packages.items()
    }
    assert names == {"oci": EXPECTED_ENV, "pypi": EXPECTED_ENV}
    assert (
        packages["oci"]["environmentVariables"]
        == packages["pypi"]["environmentVariables"]
    )


def test_readme_carries_mcp_registry_pypi_ownership_marker() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"mcp-name: {SERVER_NAME}" in readme
    assert "uvx aegis-mcp-gateway" in readme
    assert "aegis-mcp-wrap" in readme
    assert "aegis-mcp-scan" in readme


# --------------------------------------------------------------------------
# Release-train version parity includes server.json
# --------------------------------------------------------------------------


def test_release_versions_include_every_server_json_version() -> None:
    versions = crv.read_versions(ROOT)
    labels = [label for label, _ in versions.server]
    assert labels == [
        "server.json version",
        "server.json oci image tag",
        "server.json pypi version",
    ]
    assert crv.check(versions, "v0.2.0") == []


def test_release_check_flags_stale_server_json(tmp_path: Path) -> None:
    (tmp_path / "server.json").write_text(
        json.dumps(
            {
                "version": "1.2.3",
                "packages": [
                    {"registryType": "oci", "identifier": "ghcr.io/x/y:1.2.2"},
                    {"registryType": "pypi", "identifier": "y", "version": "1.2.1"},
                    {"registryType": "npm", "identifier": "z"},
                ],
            }
        ),
        encoding="utf-8",
    )
    server = crv._server_versions(tmp_path / "server.json")
    versions = crv.ReleaseVersions(
        pyproject="1.2.3",
        chart="1.2.3",
        app="1.2.3",
        changelog=("1.2.3",),
        server=server,
    )
    assert crv.check(versions, "v1.2.3") == [
        "server.json oci image tag is '1.2.2', expected '1.2.3'",
        "server.json pypi version is '1.2.1', expected '1.2.3'",
    ]


def test_release_check_tolerates_missing_server_json(tmp_path: Path) -> None:
    assert crv._server_versions(tmp_path / "server.json") == ()


# --------------------------------------------------------------------------
# release.yml: PyPI Trusted Publishing (OIDC) job
# --------------------------------------------------------------------------


def test_pypi_job_runs_after_chart_gate_with_least_privilege(
    pypi_job: dict[str, Any],
) -> None:
    assert pypi_job["needs"] == "chart"
    assert pypi_job["permissions"] == {"contents": "read", "id-token": "write"}
    assert pypi_job["environment"]["name"] == "pypi"
    assert (
        pypi_job["environment"]["url"] == "https://pypi.org/project/aegis-mcp-gateway/"
    )


def test_pypi_job_actions_are_pinned(pypi_job: dict[str, Any]) -> None:
    refs = [step["uses"] for step in pypi_job["steps"] if "uses" in step]
    assert "pypa/gh-action-pypi-publish@v1.12.4" in refs
    assert any(ref.startswith("astral-sh/setup-uv@v") for ref in refs)
    for ref in refs:
        assert _PINNED_REF.search(ref), ref


def test_pypi_job_builds_smoke_checks_and_publishes_without_tokens(
    pypi_job: dict[str, Any],
) -> None:
    steps = pypi_job["steps"]
    runs = "\n".join(step.get("run", "") for step in steps)
    assert "uv build" in runs
    for script in EXPECTED_SCRIPTS:
        assert script in runs
    assert "unzip -Z1" in runs
    assert "${{" not in runs
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/"))
    assert checkout["with"]["persist-credentials"] is False
    setup_uv = next(s for s in steps if "astral-sh/setup-uv" in s.get("uses", ""))
    assert setup_uv["with"]["enable-cache"] is False
    publish = steps[-1]
    assert publish["uses"].startswith("pypa/gh-action-pypi-publish@")
    assert "password" not in publish.get("with", {})
    assert "secrets." not in json.dumps(pypi_job)


# --------------------------------------------------------------------------
# scripts/scan_mcp_server.py stays a backwards-compatible alias of app.scan
# --------------------------------------------------------------------------


def test_legacy_scanner_module_is_app_scan() -> None:
    from scripts import scan_mcp_server
    from scripts.scan_mcp_server import McpHttpClient, main

    assert scan_mcp_server is app.scan
    assert sys.modules["scripts.scan_mcp_server"] is app.scan
    assert main is app.scan.main
    assert McpHttpClient is app.scan.McpHttpClient


def test_legacy_scanner_patches_reach_the_implementation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import scan_mcp_server

    monkeypatch.setattr(scan_mcp_server, "MAX_PAGES", 3)
    assert app.scan.MAX_PAGES == 3


@pytest.mark.parametrize("module", ["scripts.scan_mcp_server", "app.scan"])
def test_scanner_module_entrypoints_run(module: str, tmp_path: Path) -> None:
    manifest = tmp_path / "clean.json"
    manifest.write_text(
        json.dumps({"tools": [{"name": "add", "description": "Add numbers."}]}),
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-m", module, "--manifest", str(manifest), "--json"],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
        timeout=60,
    )
    assert result.returncode == app.scan.EXIT_CLEAN, result.stderr
    assert json.loads(result.stdout)["findings"] == []
