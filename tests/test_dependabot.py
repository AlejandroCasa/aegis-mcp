"""Static, deterministic checks for ``.github/dependabot.yml``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPENDABOT = ROOT / ".github" / "dependabot.yml"

REQUIRED_ECOSYSTEMS = ("uv", "github-actions", "docker")
ALLOWED_PREFIXES = {"chore", "ci"}
ALLOWED_INTERVALS = {"daily", "weekly", "monthly"}
WEEKDAYS = {
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
}


def _config() -> dict[str, Any]:
    data = yaml.safe_load(DEPENDABOT.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _updates() -> dict[str, dict[str, Any]]:
    updates = _config()["updates"]
    assert isinstance(updates, list)
    return {entry["package-ecosystem"]: entry for entry in updates}


def test_dependabot_config_exists_and_is_version_2() -> None:
    assert DEPENDABOT.is_file()
    assert _config()["version"] == 2


def test_dependabot_has_no_duplicate_ecosystem_directory_pairs() -> None:
    pairs = [
        (entry["package-ecosystem"], entry["directory"])
        for entry in _config()["updates"]
    ]
    assert len(pairs) == len(set(pairs))


@pytest.mark.parametrize("ecosystem", REQUIRED_ECOSYSTEMS)
def test_dependabot_covers_ecosystem_at_root(ecosystem: str) -> None:
    updates = _updates()
    assert ecosystem in updates
    assert updates[ecosystem]["directory"] == "/"


@pytest.mark.parametrize("ecosystem", REQUIRED_ECOSYSTEMS)
def test_dependabot_schedule_is_valid(ecosystem: str) -> None:
    schedule = _updates()[ecosystem]["schedule"]
    assert schedule["interval"] == "weekly"
    assert schedule["interval"] in ALLOWED_INTERVALS
    assert schedule["day"] in WEEKDAYS
    assert schedule.get("timezone", "Etc/UTC") == "Etc/UTC"


@pytest.mark.parametrize("ecosystem", REQUIRED_ECOSYSTEMS)
def test_dependabot_commit_message_uses_conventional_prefix(ecosystem: str) -> None:
    commit_message = _updates()[ecosystem]["commit-message"]
    assert commit_message["prefix"] in ALLOWED_PREFIXES
    # "scope" makes Dependabot emit `<prefix>(deps): ...` / `(deps-dev)`.
    assert commit_message["include"] == "scope"


@pytest.mark.parametrize("ecosystem", REQUIRED_ECOSYSTEMS)
def test_dependabot_pr_limit_is_bounded(ecosystem: str) -> None:
    limit = _updates()[ecosystem]["open-pull-requests-limit"]
    assert isinstance(limit, int)
    assert 1 <= limit <= 10


@pytest.mark.parametrize("ecosystem", REQUIRED_ECOSYSTEMS)
def test_dependabot_groups_never_batch_security_updates(ecosystem: str) -> None:
    groups = _updates()[ecosystem].get("groups", {})
    assert groups, "expected grouping to reduce version-update PR noise"
    for group in groups.values():
        assert group["applies-to"] == "version-updates"
        assert "major" not in group.get("update-types", [])
