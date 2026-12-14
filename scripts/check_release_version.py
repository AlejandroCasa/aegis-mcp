"""Release gate: tag == pyproject == chart == server.json == CHANGELOG.

Run by ``.github/workflows/release.yml`` before any image is built::

    python -m scripts.check_release_version --tag "$GITHUB_REF_NAME" \
        --require-server-json

Without ``--tag`` it only checks that the repository's own version sources
agree with each other (useful before cutting the tag). ``server.json`` must
declare a top-level ``version`` and at least one package, every OCI package
must carry an image tag and every other package an explicit ``version``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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


def _package_version(package: dict[str, Any]) -> tuple[str, str]:
    """Return ``(label, version)`` for one server.json package entry.

    OCI packages carry their version as the image tag (``repo:tag``); every
    other registry type (``pypi``, ``npm``, ...) needs an explicit ``version``.
    An absent tag/version yields ``""`` so the caller can report it.
    """
    kind = str(package.get("registryType", "?"))
    if kind == "oci":
        repository, sep, tag = str(package.get("identifier", "")).rpartition(":")
        # "host:5000/repo" has a colon but no tag: a tag never contains "/".
        if not sep or not repository or "/" in tag:
            tag = ""
        return f"server.json {kind} image tag", tag
    return f"server.json {kind} version", str(package.get("version") or "")


def _packages(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the well-formed (object) entries of server.json ``packages``."""
    raw = document.get("packages")
    if not isinstance(raw, list):
        return []
    return [package for package in raw if isinstance(package, dict)]


def _server_manifest(
    path: Path, required: bool = False
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    """Return ``(version pairs, structural errors)`` for an MCP server.json.

    Pairs cover the top-level ``version`` and every package's version (OCI
    image tag, ``pypi`` version, ...). Missing values are structural errors,
    not pairs, so each defect is reported exactly once. A missing file is an
    error only when ``required`` (the release gate passes
    ``--require-server-json`` so a deleted manifest cannot silently pass).
    """
    if not path.is_file():
        return (), (("server.json is missing",) if required else ())
    document = json.loads(path.read_text(encoding="utf-8"))
    packages = _packages(document)
    candidates = [("server.json version", str(document.get("version") or ""))]
    candidates += [_package_version(p) for p in packages]
    pairs = tuple((label, value) for label, value in candidates if value)
    errors = tuple(f"{label} is missing or empty" for label, v in candidates if not v)
    if not packages:
        errors += ("server.json declares no packages (expected oci and/or pypi)",)
    return pairs, errors


def _server_versions(path: Path) -> tuple[tuple[str, str], ...]:
    """Return only the ``(label, version)`` pairs of ``_server_manifest``."""
    return _server_manifest(path)[0]


@dataclass(frozen=True)
class ReleaseVersions:
    """Every version string the release train must keep in lockstep."""

    pyproject: str
    chart: str
    app: str
    changelog: tuple[str, ...]
    server: tuple[tuple[str, str], ...] = ()
    server_errors: tuple[str, ...] = ()


def read_versions(
    root: Path = ROOT, require_server_json: bool = False
) -> ReleaseVersions:
    """Collect the version declared by each release artifact under ``root``."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    chart = (root / CHART_PATH).read_text(encoding="utf-8")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    server, server_errors = _server_manifest(
        root / SERVER_JSON_PATH, required=require_server_json
    )
    return ReleaseVersions(
        pyproject=str(project["project"]["version"]),
        chart=_chart_field(chart, "version"),
        app=_chart_field(chart, "appVersion"),
        changelog=tuple(_CHANGELOG_HEADING.findall(changelog)),
        server=server,
        server_errors=server_errors,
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
    errors.extend(versions.server_errors)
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
    parser.add_argument(
        "--require-server-json",
        action="store_true",
        help="fail when server.json (MCP Registry manifest) is absent",
    )
    args = parser.parse_args(argv)
    errors = check(read_versions(args.root, args.require_server_json), args.tag)
    for error in errors:
        print(f"release-version: {error}", file=sys.stderr)
    if not errors:
        print("release-version: consistent")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
