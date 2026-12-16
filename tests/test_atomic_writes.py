"""Unit tests for consolidated atomic file writes in mailgw.config."""

import ast
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from mailgw import __main__ as main_mod
from mailgw import config, gate, setup_ui
from mailgw.errors import GatewayError
from mailgw.history import History
from mailgw.service import ALL_TOOLS, MailService


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _tmp_entries(directory: Path) -> list[str]:
    return [name for name in os.listdir(directory) if ".tmp" in name]


def test_write_atomic_modes_overwrite_and_flags(tmp_path, monkeypatch):
    target = tmp_path / "state.bin"
    seen_flags: list[int] = []
    fsync_calls: list[int] = []
    real_open = os.open
    real_fsync = os.fsync

    def spy_open(path, flags, *args, **kwargs):
        seen_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    def spy_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "fsync", spy_fsync)

    config.write_atomic(str(target), b"first")
    assert target.read_bytes() == b"first"
    assert _mode(target) == 0o600
    assert _tmp_entries(tmp_path) == []

    expected = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    assert seen_flags and (seen_flags[-1] & expected) == expected
    assert len(fsync_calls) == 1

    config.write_atomic(str(target), b"second", mode=0o400)
    assert target.read_bytes() == b"second"
    assert _mode(target) == 0o400
    assert _tmp_entries(tmp_path) == []


def test_write_atomic_rejects_symlink_and_cleans_up(tmp_path):
    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"untouched")
    link = tmp_path / "link.txt"
    link.symlink_to(real_file)

    with pytest.raises(OSError):
        config.write_atomic(str(link), b"overwritten")

    assert link.is_symlink()
    assert real_file.read_bytes() == b"untouched"
    assert _tmp_entries(tmp_path) == []

    dangling = tmp_path / "dangling.txt"
    dangling.symlink_to(tmp_path / "missing.txt")
    with pytest.raises(OSError):
        config.write_atomic(str(dangling), b"payload")
    assert dangling.is_symlink()
    assert _tmp_entries(tmp_path) == []


def test_write_atomic_rejects_directory_and_cleans_up(tmp_path):
    subdir = tmp_path / "dir_target"
    subdir.mkdir()

    with pytest.raises(OSError):
        config.write_atomic(str(subdir), b"payload")

    assert subdir.is_dir()
    assert _tmp_entries(tmp_path) == []


@pytest.mark.parametrize("exc_cls", [OSError, KeyboardInterrupt])
def test_write_atomic_cleans_up_temp_on_replace_failure(tmp_path, monkeypatch, exc_cls):
    target = tmp_path / "data.txt"
    target.write_bytes(b"original")

    def boom(src, dst):
        raise exc_cls("replace failed")

    monkeypatch.setattr(os, "replace", boom)

    with pytest.raises(exc_cls):
        config.write_atomic(str(target), b"new")

    assert target.read_bytes() == b"original"
    assert _tmp_entries(tmp_path) == []


def test_write_atomic_cleans_up_temp_on_fsync_failure(tmp_path, monkeypatch):
    target = tmp_path / "data.txt"

    def boom(fd):
        raise OSError("fsync failed")

    monkeypatch.setattr(os, "fsync", boom)

    with pytest.raises(OSError):
        config.write_atomic(str(target), b"new")

    assert not target.exists()
    assert _tmp_entries(tmp_path) == []


def test_write_secret_validates_and_writes_0400(tmp_path):
    config.write_secret(str(tmp_path), "gmail1-refresh", "tok-\u00e8-utf8")
    secret_path = tmp_path / "gmail1-refresh"
    assert secret_path.read_text(encoding="utf-8") == "tok-\u00e8-utf8"
    assert _mode(secret_path) == 0o400
    assert _tmp_entries(tmp_path) == []

    with pytest.raises(GatewayError):
        config.write_secret(str(tmp_path), "../escape", "bad")
    assert _tmp_entries(tmp_path) == []


def test_write_json_atomic_formatting_mode_and_reexport(tmp_path):
    assert setup_ui.write_json_atomic is config.write_json_atomic
    target = tmp_path / "state.json"
    data = {"z": 1, "a": ["x", "y"]}

    config.write_json_atomic(str(target), data)

    assert (
        target.read_text(encoding="utf-8")
        == json.dumps(data, indent=2, sort_keys=True) + "\n"
    )
    assert _mode(target) == 0o600
    assert _tmp_entries(tmp_path) == []


def test_gate_has_no_setup_ui_import_and_persists_modes(tmp_path):
    gate_source = Path(gate.__file__).read_text(encoding="utf-8")
    tree = ast.parse(gate_source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all("setup_ui" not in alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "setup_ui" and (
                node.module is None or "setup_ui" not in node.module
            )

    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    service = MailService({}, enabled_tools=list(ALL_TOOLS))
    history = History(None)
    g = gate.Gate(service, lambda: (b"", b""), history, state_dir=str(state_dir))

    g.set_mode("create_draft", gate.OFF)

    settings_path = state_dir / config.SETTINGS_NAME
    modes_path = state_dir / gate.MODES_NAME
    assert _mode(settings_path) == 0o600
    assert _mode(modes_path) == 0o600
    assert (
        "create_draft"
        not in json.loads(settings_path.read_text(encoding="utf-8"))["enabled_tools"]
    )
    assert (
        json.loads(modes_path.read_text(encoding="utf-8"))["modes"]["create_draft"]
        == gate.OFF
    )
    assert _tmp_entries(state_dir) == []


def test_write_pidfile_writes_0600_and_handles_noop(tmp_path):
    main_mod.write_pidfile(None)
    main_mod.write_pidfile("")

    accounts_file = tmp_path / "accounts.json"
    main_mod.write_pidfile(str(accounts_file))
    pid_path = tmp_path / config.PID_NAME
    assert pid_path.read_text(encoding="ascii") == str(os.getpid())
    assert _mode(pid_path) == 0o600
    assert _tmp_entries(tmp_path) == []


def test_write_pidfile_non_fatal_and_cleans_up_on_error(tmp_path, monkeypatch, caplog):
    accounts_file = tmp_path / "accounts.json"
    pid_path = tmp_path / config.PID_NAME

    # Failure during os.replace leaves no orphaned temp files and does not raise.
    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with caplog.at_level(logging.WARNING, logger="mailgw"):
        main_mod.write_pidfile(str(accounts_file))

    assert not pid_path.exists()
    assert _tmp_entries(tmp_path) == []
    assert any("pid file non scritto" in rec.message for rec in caplog.records)

    # Symlink target is rejected non-fatally and leaves no orphaned temp files.
    monkeypatch.undo()
    victim = tmp_path / "victim"
    victim.write_text("keep")
    pid_path.symlink_to(victim)

    main_mod.write_pidfile(str(accounts_file))
    assert pid_path.is_symlink()
    assert victim.read_text() == "keep"
    assert _tmp_entries(tmp_path) == []
