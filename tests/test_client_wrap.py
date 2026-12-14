"""Tests for ``aegis-mcp-wrap --install`` / ``--unwrap`` client onboarding."""

import copy
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from app import client_wrap, stdio_wrap
from app.client_wrap import (
    STARTER_POLICY,
    STATE_ENV,
    ClientWrapError,
    WrapOptions,
    atomic_write_text,
    backup_path,
    claude_config_path,
    cursor_config_paths,
    is_onboarding_argv,
    is_wrapped,
    resolve_targets,
    transform_document,
    unwrap_entry,
    wrapper_server_name,
)
from app.policy import PolicyEngine

WRAPPER = "/opt/bin/aegis-mcp-wrap"

CLAUDE_SAMPLE: dict[str, Any] = {
    "globalShortcut": "Ctrl+Space",
    "mcpServers": {
        "filesystem": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv"],
        },
        "github": {
            "command": "docker",
            "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"],
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "placeholder"},
        },
        "bare": {"command": "my-server"},
        "custom-mode": {
            "command": "srv",
            "args": [],
            "env": {"AEGIS_POLICY_MODE": "enforce"},
        },
    },
}

CURSOR_SAMPLE: dict[str, Any] = {
    "mcpServers": {
        "remote": {"url": "https://mcp.example.com/sse"},
        "local": {"command": "uvx", "args": ["mcp-server-git"], "type": "stdio"},
        "prewrapped": {
            "command": "aegis-mcp-wrap.exe",
            "args": ["--", "srv"],
        },
    },
    "unrelated": {"keep": [1, 2, 3]},
}


def write_json(path: Path, document: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.aegis-backup.*"))


def cli(config: Path, policy: Path, *extra: str) -> int:
    argv = [*extra, "--config", str(config), "--policy", str(policy)]
    return stdio_wrap.main([*argv, "--wrapper-command", WRAPPER])


# -- argv routing ------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--install"], True),
        (["--unwrap", "--dry-run"], True),
        (["--policy", "p.yaml", "--install"], True),
        (["--server-name", "--install", "--", "srv"], False),
        (["--", "srv", "--install"], False),
        (["node", "server.js", "--install"], False),
        (["--policy=p.yaml", "--unwrap"], True),
        ([], False),
    ],
)
def test_is_onboarding_argv(argv: list[str], expected: bool) -> None:
    assert is_onboarding_argv(argv) is expected


def test_relay_main_still_runs_wrapped_command(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(config: stdio_wrap.WrapConfig, stdin: Any, stdout: Any) -> int:
        seen.append(config.command)
        return 0

    monkeypatch.setattr(stdio_wrap, "run", fake_run)
    assert stdio_wrap.main(["--", "srv", "--install"]) == 0
    assert seen == [["srv", "--install"]]


def test_main_reads_sys_argv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = write_json(tmp_path / "mcp.json", {"mcpServers": {}})
    monkeypatch.setattr(
        "sys.argv", ["aegis-mcp-wrap", "--unwrap", "--config", str(config)]
    )
    assert stdio_wrap.main() == 0
    assert "no changes" in capsys.readouterr().out


# -- install -----------------------------------------------------------------


def test_install_claude_sample(tmp_path: Path) -> None:
    config = write_json(tmp_path / "claude_desktop_config.json", CLAUDE_SAMPLE)
    policy = tmp_path / "policy" / "monitor.yaml"
    assert cli(config, policy, "--install") == 0

    result = read_json(config)
    assert result["globalShortcut"] == "Ctrl+Space"
    fs = result["mcpServers"]["filesystem"]
    assert fs["command"] == WRAPPER
    assert fs["args"] == [
        "--server-name",
        "filesystem",
        "--policy",
        str(policy.resolve()),
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/srv",
    ]
    assert fs["env"]["AEGIS_POLICY_MODE"] == "monitor"
    github_env = result["mcpServers"]["github"]["env"]
    assert github_env["GITHUB_PERSONAL_ACCESS_TOKEN"] == "placeholder"
    assert github_env["AEGIS_POLICY_MODE"] == "monitor"
    # A user-chosen mode is never overridden.
    custom_env = result["mcpServers"]["custom-mode"]["env"]
    assert custom_env["AEGIS_POLICY_MODE"] == "enforce"
    assert all(is_wrapped(entry) for entry in result["mcpServers"].values())
    # The wrapped argv parses with the relay CLI.
    parsed = stdio_wrap.parse_args(fs["args"])
    assert parsed.server_name == "filesystem"
    assert parsed.command[0] == "npx"
    assert len(backups(config)) == 1
    assert read_json(backups(config)[0]) == CLAUDE_SAMPLE
    assert config.read_text(encoding="utf-8").endswith("}\n")


def test_install_cursor_skips_remote_and_prewrapped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = write_json(tmp_path / ".cursor" / "mcp.json", CURSOR_SAMPLE)
    assert cli(config, tmp_path / "p.yaml", "--install") == 0
    result = read_json(config)
    servers = result["mcpServers"]
    assert servers["remote"] == CURSOR_SAMPLE["mcpServers"]["remote"]
    assert servers["prewrapped"] == CURSOR_SAMPLE["mcpServers"]["prewrapped"]
    assert servers["local"]["type"] == "stdio"
    assert servers["local"]["command"] == WRAPPER
    assert result["unrelated"] == {"keep": [1, 2, 3]}
    out = capsys.readouterr().out
    assert "skipped: remote (remote or non-stdio entry)" in out
    assert "skipped: prewrapped (already wrapped)" in out


def test_install_is_idempotent(tmp_path: Path) -> None:
    config = write_json(tmp_path / "mcp.json", CLAUDE_SAMPLE)
    policy = tmp_path / "p.yaml"
    assert cli(config, policy, "--install") == 0
    first = config.read_text(encoding="utf-8")
    assert cli(config, policy, "--install") == 0
    assert config.read_text(encoding="utf-8") == first
    assert len(backups(config)) == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_install_preserves_file_permissions(tmp_path: Path) -> None:
    config = write_json(tmp_path / "mcp.json", CURSOR_SAMPLE)
    config.chmod(0o600)
    assert cli(config, tmp_path / "p.yaml", "--install") == 0
    assert stat.S_IMODE(config.stat().st_mode) == 0o600


def test_dry_run_has_no_side_effects(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = write_json(tmp_path / "mcp.json", CLAUDE_SAMPLE)
    before = config.read_bytes()
    policy = tmp_path / "policy" / "monitor.yaml"
    assert cli(config, policy, "--install", "--dry-run") == 0
    assert config.read_bytes() == before
    assert backups(config) == []
    assert not policy.exists()
    assert not policy.parent.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mcp.json"]
    out = capsys.readouterr().out
    assert "would create starter monitor policy" in out
    assert "dry-run: no files written" in out
    assert '+      "command": "/opt/bin/aegis-mcp-wrap"' in out


def test_unwrap_dry_run_has_no_side_effects(tmp_path: Path) -> None:
    config = write_json(tmp_path / "mcp.json", CLAUDE_SAMPLE)
    policy = tmp_path / "p.yaml"
    assert cli(config, policy, "--install") == 0
    wrapped = config.read_bytes()
    assert cli(config, policy, "--unwrap", "--dry-run") == 0
    assert config.read_bytes() == wrapped
    assert len(backups(config)) == 1


# -- starter policy ----------------------------------------------------------


def test_starter_policy_is_valid_and_created(tmp_path: Path) -> None:
    config = write_json(tmp_path / "mcp.json", CURSOR_SAMPLE)
    policy = tmp_path / "nested" / "monitor-policy.yaml"
    assert cli(config, policy, "--install") == 0
    assert policy.read_text(encoding="utf-8") == STARTER_POLICY
    engine = PolicyEngine.from_yaml_file(policy)
    assert engine.document.default_action == "allow"
    assert not engine.is_allowed("a", "srv", "exec_shell", "dev")
    assert engine.is_allowed("a", "srv", "read_file", "dev")


def test_existing_policy_is_never_overwritten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = write_json(tmp_path / "mcp.json", CURSOR_SAMPLE)
    policy = tmp_path / "mine.yaml"
    policy.write_text("default_action: deny\n", encoding="utf-8")
    assert cli(config, policy, "--install") == 0
    assert policy.read_text(encoding="utf-8") == "default_action: deny\n"
    assert "keeping existing" in capsys.readouterr().out


def test_starter_policy_race_keeps_existing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "p.yaml"
    real_exists = Path.exists

    def racing_exists(self: Path) -> bool:
        if self == policy:
            self.write_text("default_action: deny\n", encoding="utf-8")
            return False
        return real_exists(self)

    monkeypatch.setattr(Path, "exists", racing_exists)
    message = client_wrap.ensure_starter_policy(policy, dry_run=False)
    assert "keeping existing" in message
    assert policy.read_text(encoding="utf-8") == "default_action: deny\n"


def test_unwrap_does_not_create_policy(tmp_path: Path) -> None:
    config = write_json(tmp_path / "mcp.json", CURSOR_SAMPLE)
    policy = tmp_path / "p.yaml"
    assert cli(config, policy, "--unwrap") == 0
    assert not policy.exists()


# -- unwrap ------------------------------------------------------------------


@pytest.mark.parametrize("sample", [CLAUDE_SAMPLE, CURSOR_SAMPLE])
def test_install_unwrap_round_trip(tmp_path: Path, sample: dict[str, Any]) -> None:
    config = write_json(tmp_path / "mcp.json", sample)
    policy = tmp_path / "p.yaml"
    assert cli(config, policy, "--install") == 0
    assert cli(config, policy, "--unwrap") == 0
    restored = read_json(config)
    expected = copy.deepcopy(sample)
    # A pre-existing third-party wrap without "--server-name" is also unwrapped.
    if "prewrapped" in expected["mcpServers"]:
        expected["mcpServers"]["prewrapped"] = {"command": "srv", "args": []}
    assert restored == expected
    # Unwrap is idempotent.
    after = config.read_bytes()
    assert cli(config, policy, "--unwrap") == 0
    assert config.read_bytes() == after


def test_round_trip_preserves_empty_env(tmp_path: Path) -> None:
    sample = {"mcpServers": {"s": {"command": "srv", "env": {}}}}
    config = write_json(tmp_path / "mcp.json", sample)
    assert cli(config, tmp_path / "p.yaml", "--install") == 0
    assert cli(config, tmp_path / "p.yaml", "--unwrap") == 0
    assert read_json(config) == sample


def test_unwrap_manual_wrap_without_state() -> None:
    entry: dict[str, Any] = {
        "command": "aegis-mcp-wrap",
        "args": ["--server-name", "x", "--", "node", "a.js"],
        "env": {"KEEP": "1"},
    }
    assert unwrap_entry(entry)
    assert entry == {"command": "node", "args": ["a.js"], "env": {"KEEP": "1"}}


@pytest.mark.parametrize(
    "entry",
    [
        {"command": "aegis-mcp-wrap", "args": ["--server-name", "x"]},
        {"command": "aegis-mcp-wrap", "args": ["--"]},
        {"command": "aegis-mcp-wrap"},
    ],
)
def test_unwrap_skips_wrapped_entry_without_command(entry: dict[str, Any]) -> None:
    document = {"mcpServers": {"x": entry}}
    options = WrapOptions(WRAPPER, "/p.yaml")
    updated, changed, skipped = transform_document(document, "unwrap", options)
    assert changed == []
    assert updated == document
    assert "no '-- <command>'" in skipped[0]


def test_unwrap_tolerates_corrupt_state() -> None:
    for raw in ("{not json", "[1]", 5):
        entry: dict[str, Any] = {
            "command": WRAPPER,
            "args": ["--", "srv"],
            "env": {STATE_ENV: raw, "A": "1"},
        }
        assert unwrap_entry(entry)
        assert entry == {"command": "srv", "args": [], "env": {"A": "1"}}


def test_unwrap_with_non_dict_env_is_left_alone() -> None:
    entry: dict[str, Any] = {"command": WRAPPER, "args": ["--", "srv"], "env": None}
    assert unwrap_entry(entry)
    assert entry == {"command": "srv", "args": [], "env": None}


# -- transforms --------------------------------------------------------------


def test_transform_without_servers_and_with_invalid_servers() -> None:
    options = WrapOptions(WRAPPER, "/p.yaml")
    assert transform_document({"a": 1}, "install", options) == ({"a": 1}, [], [])
    with pytest.raises(ClientWrapError, match="mcpServers"):
        transform_document({"mcpServers": []}, "install", options)


def test_transform_skips_invalid_stdio_entries() -> None:
    document = {
        "mcpServers": {
            "empty": {"command": ""},
            "badargs": {"command": "x", "args": "nope"},
            "notdict": "x",
        }
    }
    options = WrapOptions(WRAPPER, "/p.yaml")
    updated, changed, skipped = transform_document(document, "install", options)
    assert updated == document
    assert changed == []
    assert len(skipped) == 3


def test_is_wrapped_detection() -> None:
    assert is_wrapped({"command": "C:\\tools\\aegis-mcp-wrap.exe"})
    assert is_wrapped({"command": "x", "env": {STATE_ENV: "{}"}})
    assert not is_wrapped({"command": "npx"})
    assert not is_wrapped({"url": "https://x"})


def test_wrapper_server_name_bounds() -> None:
    assert wrapper_server_name("github") == "github"
    assert wrapper_server_name("") == "stdio-server"
    assert len(wrapper_server_name("a" * 300)) == 256


# -- errors ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{not json", "malformed JSON"),
        (b"\xff\xfe", "malformed JSON"),
        (b"[1, 2]", "JSON root must be an object"),
        (b'{"mcpServers": 3}', "mcpServers"),
    ],
)
def test_malformed_config_is_rejected_untouched(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: bytes,
    message: str,
) -> None:
    config = tmp_path / "mcp.json"
    config.write_bytes(content)
    policy = tmp_path / "p.yaml"
    assert cli(config, policy, "--install") == 1
    assert config.read_bytes() == content
    assert backups(config) == []
    assert not policy.exists()
    assert message in capsys.readouterr().err


def test_missing_and_oversized_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli(tmp_path / "missing.json", tmp_path / "p.yaml", "--install") == 1
    assert "cannot read" in capsys.readouterr().err
    config = write_json(tmp_path / "mcp.json", {"mcpServers": {}})
    monkeypatch.setattr(client_wrap, "MAX_CONFIG_BYTES", 4)
    assert cli(config, tmp_path / "p.yaml", "--install") == 1
    assert "exceeds" in capsys.readouterr().err


def test_install_and_unwrap_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as excinfo:
        client_wrap.main(["--install", "--unwrap"])
    assert excinfo.value.code == 2


# -- path resolution ---------------------------------------------------------


def test_claude_config_paths_per_os(tmp_path: Path) -> None:
    home = tmp_path
    name = "claude_desktop_config.json"
    assert claude_config_path("win32", {"APPDATA": "C:/Roaming"}, home) == Path(
        "C:/Roaming", "Claude", name
    )
    assert claude_config_path("win32", {}, home) == (
        home / "AppData" / "Roaming" / "Claude" / name
    )
    assert claude_config_path("darwin", {}, home) == (
        home / "Library" / "Application Support" / "Claude" / name
    )
    assert claude_config_path("linux", {}, home) == home / ".config" / "Claude" / name


def test_cursor_config_paths_dedupe(tmp_path: Path) -> None:
    assert cursor_config_paths(tmp_path, tmp_path) == [tmp_path / ".cursor/mcp.json"]
    other = tmp_path / "proj"
    assert cursor_config_paths(tmp_path, other) == [
        tmp_path / ".cursor" / "mcp.json",
        other / ".cursor" / "mcp.json",
    ]


def _resolve(client: str, home: Path, cwd: Path) -> list[Path]:
    return resolve_targets(client, platform="linux", environ={}, home=home, cwd=cwd)


def test_resolve_targets(tmp_path: Path) -> None:
    home, cwd = tmp_path / "home", tmp_path / "proj"
    with pytest.raises(ClientWrapError, match="pass --config"):
        _resolve("auto", home, cwd)
    claude = write_json(home / ".config/Claude/claude_desktop_config.json", {})
    assert _resolve("auto", home, cwd) == [claude]
    assert _resolve("claude", home, cwd) == [claude]
    with pytest.raises(ClientWrapError, match="no cursor"):
        _resolve("cursor", home, cwd)
    with pytest.raises(ClientWrapError, match="no cursor"):
        _resolve("all", home, cwd)
    project = write_json(cwd / ".cursor" / "mcp.json", {})
    assert _resolve("cursor", home, cwd) == [project]
    assert _resolve("all", home, cwd) == [claude, project]


def test_as_client_rejects_unknown() -> None:
    with pytest.raises(ClientWrapError):
        client_wrap._as_client("windsurf")


def test_cli_auto_discovers_home_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, cwd = tmp_path / "home", tmp_path / "proj"
    cwd.mkdir()
    cursor = write_json(home / ".cursor" / "mcp.json", CURSOR_SAMPLE)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(cwd)
    monkeypatch.setattr("app.client_wrap.sys.platform", "linux")
    monkeypatch.setattr("app.client_wrap.shutil.which", lambda name: None)
    assert client_wrap.main(["--install", "--client", "cursor"]) == 0
    local = read_json(cursor)["mcpServers"]["local"]
    assert local["command"] == "aegis-mcp-wrap"
    policy = home / ".config" / "aegis-mcp" / "monitor-policy.yaml"
    assert str(policy.resolve()) in local["args"]
    assert policy.is_file()


# -- file helpers ------------------------------------------------------------


def test_backup_path_is_unique(tmp_path: Path) -> None:
    config = tmp_path / "mcp.json"
    now = datetime(2026, 12, 7, 1, 2, 3, 456789, tzinfo=UTC)
    first = backup_path(config, now)
    assert first.name == "mcp.json.aegis-backup.20261207T010203456789Z"
    first.write_text("x", encoding="utf-8")
    second = backup_path(config, now)
    assert second.name.endswith("-1")


def test_atomic_write_cleans_up_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "new.json"

    def boom(src: str, dst: Path) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr("app.client_wrap.os.replace", boom)
    with pytest.raises(OSError, match="replace failed"):
        atomic_write_text(target, "{}\n")
    assert list(tmp_path.iterdir()) == []


def test_atomic_write_creates_new_file(tmp_path: Path) -> None:
    target = tmp_path / "new.json"
    atomic_write_text(target, "{}\n")
    assert target.read_text(encoding="utf-8") == "{}\n"
