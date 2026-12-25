"""add-account.sh in modalità prova (senza root, senza launchd)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "add-account.sh"


@pytest.fixture
def root(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "secrets").mkdir()
    (tmp_path / "etc" / "config.json").write_text(
        json.dumps({"socket_path": "/x", "allowed_uids": [501], "accounts": {}})
    )
    return tmp_path


def run(root, *args):
    env = {
        "PATH": "/usr/bin:/bin",
        "MAILGW_TEST_ROOT": str(root),
        "MAILGW_TEST_PY": sys.executable,
    }
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def secrets(root, *names):
    for n in names:
        (root / "secrets" / n).write_text("x")


def cfg(root):
    return json.loads((root / "etc" / "config.json").read_text())


def test_adds_gmail_account_and_keeps_backup(root):
    secrets(root, "gmail1-id", "gmail1-secret", "gmail1-refresh")
    r = run(root, "gmail", "gmail1", "me@gmail.com")
    assert r.returncode == 0, r.stderr
    assert cfg(root)["accounts"]["gmail1"] == {
        "type": "gmail",
        "address": "me@gmail.com",
        "client_id_name": "gmail1-id",
        "client_secret_name": "gmail1-secret",
        "refresh_token_name": "gmail1-refresh",
    }
    assert cfg(root)["socket_path"] == "/x"
    assert json.loads((root / "etc" / "config.json.prev").read_text())["accounts"] == {}
    assert oct((root / "etc" / "config.json").stat().st_mode & 0o777) == "0o644"
    assert not list((root / "etc").glob(".config.*"))


def test_update_is_idempotent(root):
    secrets(root, "gmail1-id", "gmail1-secret", "gmail1-refresh")
    assert run(root, "gmail", "gmail1", "me@gmail.com").returncode == 0
    assert run(root, "gmail", "gmail1", "new@gmail.com").returncode == 0
    assert cfg(root)["accounts"]["gmail1"]["address"] == "new@gmail.com"
    assert len(cfg(root)["accounts"]) == 1


def test_update_keeps_description_and_default(root):
    secrets(root, "gmail1-id", "gmail1-secret", "gmail1-refresh")
    assert run(root, "gmail", "gmail1", "me@gmail.com").returncode == 0
    data = cfg(root)
    data["accounts"]["gmail1"].update(description="Casella di lavoro", default=True)
    (root / "etc" / "config.json").write_text(json.dumps(data))
    r = run(root, "gmail", "gmail1", "new@gmail.com")
    assert r.returncode == 0, r.stderr
    item = cfg(root)["accounts"]["gmail1"]
    assert item["address"] == "new@gmail.com"
    assert (item.get("description"), item.get("default")) == (
        "Casella di lavoro",
        True,
    ), item


def test_outlook_secret_optional(root):
    secrets(root, "o1-id", "o1-refresh")
    assert run(root, "outlook", "o1", "me@outlook.com", "consumers").returncode == 0
    item = cfg(root)["accounts"]["o1"]
    assert item["tenant"] == "consumers" and "client_secret_name" not in item


def test_missing_secret_blocks_and_leaves_config_untouched(root):
    secrets(root, "gmail1-id", "gmail1-refresh")
    before = (root / "etc" / "config.json").read_text()
    r = run(root, "gmail", "gmail1", "me@gmail.com")
    assert r.returncode == 1 and "gmail1-secret" in r.stderr
    assert (root / "etc" / "config.json").read_text() == before


@pytest.mark.parametrize(
    "args",
    [
        ("gmail", "Bad Name", "a@b.com"),
        ("gmail", "../x", "a@b.com"),
        ("gmail", "g", "no-at"),
        ("gmail", "g", "a@b.com; rm"),
        ("sms", "g", "a@b.com"),
        ("gmail", "g"),
        ("outlook", "o", "a@b.com"),
        ("outlook", "o", "a@b.com", "x/y"),
    ],
)
def test_bad_arguments(root, args):
    before = (root / "etc" / "config.json").read_text()
    assert run(root, *args).returncode == 2
    assert (root / "etc" / "config.json").read_text() == before


def test_test_mode_refused_for_root(root):
    if os.getuid() == 0:
        assert run(root, "gmail", "g", "a@b.com").returncode == 1
