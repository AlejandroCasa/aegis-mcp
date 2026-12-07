"""Release gate: tag == pyproject == chart == server.json == CHANGELOG.

Run by ``.github/workflows/release.yml`` before any image is built::

    python -m scripts.check_release_version --tag "$GITHUB_REF_NAME"

Without ``--tag`` it only checks that the repository's own version sources
agree with each other (useful before cutting the tag).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHART_PATH = Path("deploy/helm/aegis-mcp/Chart.yaml")
SERVER_JSON_PATH = Path("server.json")
_CHANGELOG_HEADING = re.compile(r"^## \[(?P<version>[^\]]+)\]", re.MULTILINE)
# Top-level scalar keys of Chart.yaml (stdlib only: runs on a bare runner).
_CHART_KEY = r"^{key}:\s*[\"']?(?P<value>[^\"'\s#]+)[\"']?\s*(?:#.*)?$"


def _chart_field(chart: str, key: str) -> str:
    """Return the top-level ``key`` scalar of a Chart.yaml document."""
    match = re.search(_CHART_KEY.format(key=key), chart, re.MULTILINE)
    return match.group("value") if match else ""


def _server_versions(path: Path) -> tuple[tuple[str, str], ...]:
    """Return ``(label, version)`` pairs declared by an MCP Registry server.json.

    Covers the top-level ``version``, the OCI image tag and every package
    carrying an explicit ``version`` (e.g. ``pypi``). A missing file yields no
    pairs, so repositories without a registry manifest are still checkable.
    """
    if not path.is_file():
        return ()
    document = json.loads(path.read_text(encoding="utf-8"))
    pairs = [("server.json version", str(document.get("version", "")))]
    for package in document.get("packages", []):
        kind = str(package.get("registryType", "?"))
        if kind == "oci":
            tag = str(package.get("identifier", "")).rpartition(":")[2]
            pairs.append(("server.json oci image tag", tag))
        elif "version" in package:
            pairs.append((f"server.json {kind} version", str(package["version"])))
    return tuple(pairs)


@dataclass(frozen=True)
class ReleaseVersions:
    """Every version string the release train must keep in lockstep."""

    pyproject: str
    chart: str
    app: str
    changelog: tuple[str, ...]
    server: tuple[tuple[str, str], ...] = ()


def read_versions(root: Path = ROOT) -> ReleaseVersions:
    """Collect the version declared by each release artifact under ``root``."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    chart = (root / CHART_PATH).read_text(encoding="utf-8")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    return ReleaseVersions(
        pyproject=str(project["project"]["version"]),
        chart=_chart_field(chart, "version"),
        app=_chart_field(chart, "appVersion"),
        changelog=tuple(_CHANGELOG_HEADING.findall(changelog)),
        server=_server_versions(root / SERVER_JSON_PATH),
    )


def check(versions: ReleaseVersions, tag: str | None = None) -> list[str]:
    """Return human-readable inconsistencies (empty when releasable)."""
    expected = tag.removeprefix("v") if tag else versions.pyproject
    errors = [
        f"{label} is {value!r}, expected {expected!r}"
        for label, value in (
            ("pyproject.toml version", versions.pyproject),
            ("Chart.yaml version", versions.chart),
            ("Chart.yaml appVersion", versions.app),
            *versions.server,
        )
        if value != expected
    ]
    if expected not in versions.changelog:
        errors.append(f"CHANGELOG.md has no '## [{expected}]' section")
    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; exit status 1 on any inconsistency."""
    parser = argparse.ArgumentParser(
        description=(
            "Check tag, pyproject, Helm chart, server.json and CHANGELOG agree."
        )
    )
    parser.add_argument("--tag", help="git tag being released, e.g. v0.2.0")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    errors = check(read_versions(args.root), args.tag)
    for error in errors:
        print(f"release-version: {error}", file=sys.stderr)
    if not errors:
        print("release-version: consistent")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
