"""Linux attachment quarantine, platform-aware paths, systemd unit, and Linux deploy script tests."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from mailgw.errors import GatewayError
from mailgw.register_key import KEY_PATH, default_key_path
from mailgw_proxy import attachments as attachments_mod
from mailgw_proxy.__main__ import DEFAULT_SOCKET, default_socket
from mailgw_proxy.__main__ import main as proxy_main
from mailgw_proxy.attachments import (
    LINUX_QUARANTINE,
    LINUX_QUARANTINE_VALUE,
    AttachmentStore,
    safe_name,
)

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _make_root(tmp_path: Path) -> Path:
    root = tmp_path / "att-root"
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    return root


# ---- Linux attachment quarantine & ACTIVE extensions ----------------------------------------


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="Linux-specific xattr behavior"
)
def test_linux_attachment_save_real_xattr_and_0600_mode(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    store = AttachmentStore(str(root), 1024)
    seen_calls: list[tuple[int, str, bytes]] = []
    real_setxattr = os.setxattr

    def spy_setxattr(fd, name, value, *args, **kwargs):
        seen_calls.append((fd, name, value))
        return real_setxattr(fd, name, value, *args, **kwargs)

    monkeypatch.setattr(os, "setxattr", spy_setxattr)

    rel = store.save("test.txt", b"hello")
    expected_prefix = hashlib.sha256(b"hello").hexdigest()[:8]
    assert rel == f"mail-attachments/{expected_prefix}-test.txt"

    saved = root / rel
    assert saved.read_bytes() == b"hello"
    mode = stat.S_IMODE(saved.stat().st_mode)
    assert mode == 0o600
    assert (mode & 0o111) == 0
    assert len(seen_calls) == 1
    assert seen_calls[0][1] == LINUX_QUARANTINE
    assert seen_calls[0][2] == LINUX_QUARANTINE_VALUE

    # If the backing filesystem supports user.* xattrs, verify the attribute is persisted.
    probe = root / "probe"
    probe.write_bytes(b"p")
    xattr_supported = False
    try:
        real_setxattr(probe, "user.mailgw.probe", b"1")
        xattr_supported = True
    except OSError as exc:
        if exc.errno not in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS):
            raise
    finally:
        probe.unlink()

    if xattr_supported:
        assert os.getxattr(saved, LINUX_QUARANTINE) == LINUX_QUARANTINE_VALUE


@pytest.mark.parametrize("err_no", [errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS])
def test_linux_quarantine_fallback_on_unsupported_fs(tmp_path, monkeypatch, err_no):
    root = _make_root(tmp_path)
    monkeypatch.setattr(attachments_mod.sys, "platform", "linux")

    def fake_setxattr(fd, name, value):
        raise OSError(err_no, "operation not supported")

    monkeypatch.setattr(os, "setxattr", fake_setxattr, raising=False)

    rel = AttachmentStore(str(root), 1024).save("test.txt", b"hello")
    saved = root / rel
    assert saved.read_bytes() == b"hello"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600


@pytest.mark.parametrize("err_no", [errno.EACCES, errno.EIO, errno.ENOSPC])
def test_linux_quarantine_fails_closed_on_other_oserror(tmp_path, monkeypatch, err_no):
    root = _make_root(tmp_path)
    monkeypatch.setattr(attachments_mod.sys, "platform", "linux")

    def fake_setxattr(fd, name, value):
        raise OSError(err_no, "unexpected failure")

    monkeypatch.setattr(os, "setxattr", fake_setxattr, raising=False)

    with pytest.raises(GatewayError) as caught:
        AttachmentStore(str(root), 1024).save("test.txt", b"hello")
    assert caught.value.code == "INTERNAL"
    assert list((root / "mail-attachments").iterdir()) == []


def test_darwin_quarantine_uses_6_arg_fsetxattr_and_fails_closed(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(attachments_mod.sys, "platform", "darwin")

    calls: list[tuple] = []

    class FakeLibC:
        def __init__(self, rc: int):
            self._rc = rc

        def fsetxattr(self, fd, name, value, size, pos, options):
            calls.append((fd, name, value, size, pos, options))
            return self._rc

    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_kw: FakeLibC(0))
    rel = AttachmentStore(str(root), 1024).save("doc.txt", b"abc")
    assert (root / rel).read_bytes() == b"abc"
    assert len(calls) == 1
    _fd, name, value, size, pos, options = calls[0]
    assert name == b"com.apple.quarantine"
    assert value.startswith(b"0081;") and value.endswith(b";mailgw;")
    assert isinstance(size, ctypes.c_size_t) and size.value == len(value)
    assert pos == 0 and options == 0

    # Non-zero return must fail closed and unlink the newly created file.
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_kw: FakeLibC(-1))
    with pytest.raises(GatewayError) as caught:
        AttachmentStore(str(root), 1024).save("fail.txt", b"xyz")
    assert caught.value.code == "INTERNAL"
    assert not any("fail.txt" in p.name for p in (root / "mail-attachments").iterdir())


def test_unknown_platform_quarantine_fails_closed(tmp_path, monkeypatch):
    root = _make_root(tmp_path)
    monkeypatch.setattr(attachments_mod.sys, "platform", "win32")
    with pytest.raises(GatewayError) as caught:
        AttachmentStore(str(root), 1024).save("doc.txt", b"abc")
    assert caught.value.code == "INTERNAL"
    assert list((root / "mail-attachments").iterdir()) == []


@pytest.mark.parametrize(
    "filename",
    [
        "payload.desktop",
        "PAYLOAD.DESKTOP",
        "installer.AppImage",
        "app.appimage",
        "package.deb",
        "package.rpm",
        "setup.run",
    ],
)
def test_linux_active_extensions_blocked(tmp_path, filename):
    assert safe_name(filename).endswith(".bloccato")
    if sys.platform.startswith("linux"):
        root = _make_root(tmp_path)
        rel = AttachmentStore(str(root), 1024).save(filename, b"payload")
        assert rel.endswith(f"-{filename}.bloccato")
        assert stat.S_IMODE((root / rel).stat().st_mode) == 0o600


# ---- Platform-aware default paths -----------------------------------------------------------


def test_platform_aware_default_paths(capsys):
    assert default_socket("linux") == "/run/mailgw/mailgw.sock"
    assert default_socket("linux2") == "/run/mailgw/mailgw.sock"
    assert default_socket("darwin") == "/var/db/mailgw-run/mailgw.sock"

    assert default_key_path("linux") == "/etc/mailgw/keys.json"
    assert (
        default_key_path("darwin")
        == "/Library/Application Support/mailgw/etc/keys.json"
    )

    if sys.platform.startswith("linux"):
        assert DEFAULT_SOCKET == "/run/mailgw/mailgw.sock"
        assert KEY_PATH == "/etc/mailgw/keys.json"
        # Passing Linux default omits --socket; passing macOS path includes --socket.
        assert (
            proxy_main(
                [
                    "--print-config",
                    "claude-code",
                    "--socket",
                    "/run/mailgw/mailgw.sock",
                ],
                server_uid=lambda: None,
            )
            == 0
        )
        assert "--socket" not in capsys.readouterr().out
        assert (
            proxy_main(
                [
                    "--print-config",
                    "claude-code",
                    "--socket",
                    "/var/db/mailgw-run/mailgw.sock",
                ],
                server_uid=lambda: None,
            )
            == 0
        )
        assert "--socket /var/db/mailgw-run/mailgw.sock" in capsys.readouterr().out
    elif sys.platform == "darwin":
        assert DEFAULT_SOCKET == "/var/db/mailgw-run/mailgw.sock"
        assert KEY_PATH == "/Library/Application Support/mailgw/etc/keys.json"


# ---- systemd unit & Linux deploy scripts ----------------------------------------------------


def test_systemd_unit_contains_required_hardening_directives():
    unit = (DEPLOY / "mailgw.service").read_text()
    for required in (
        "User=_mailgw",
        "Group=mailgwclients",
        "-I -B",
        "/opt/mailgw/app/launch.py",
        "--config /etc/mailgw/config.json",
        "RuntimeDirectory=mailgw",
        "RuntimeDirectoryMode=0750",
        "UMask=0077",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "ExecReload=/bin/kill -HUP $MAINPID",
    ):
        assert required in unit, f"missing {required!r} in deploy/mailgw.service"


def _copy_project(dst: Path) -> Path:
    shutil.copytree(ROOT / "src/mailgw", dst / "src/mailgw")
    shutil.copytree(DEPLOY, dst / "deploy")
    return dst


def _prepare_linux_installer(
    box: Path,
    *,
    manifest_uid: int = 0,
    existing_user: bool = False,
    existing_group: str | None = None,
    service_starts: bool = True,
):
    stubs = box / "bin"
    stubs.mkdir(parents=True, exist_ok=True)
    log = box / "calls.log"
    base = box / "opt-mailgw"
    etc = box / "etc-mailgw"
    run_dir = box / "run-mailgw"
    unit = box / "mailgw.service"

    stat_body = (
        'case "$2" in '
        f'%u) case "$3" in *manifest.sh) echo {manifest_uid};; *) echo 0;; esac;; '
        '*) echo "root 644";; '
        "esac"
    )
    getent_body = (
        'case "$1:$2" in\n'
        f"  passwd:_mailgw) {'echo _mailgw:x:999:999::/nonexistent:/usr/sbin/nologin; exit 0' if existing_user else 'exit 2'};;\n"
        f'  group:{existing_group or "__none__"}) echo "{existing_group}:x:998:"; exit 0;;\n'
        "  group:mailgwclients)\n"
        f'    if [ -f "{box}/made-mailgwclients" ]; then echo "mailgwclients:x:998:"; exit 0; fi\n'
        "    exit 2;;\n"
        "  *) exit 2;;\n"
        "esac"
    )
    sock_create = (
        f'mkdir -p "{run_dir}" && '
        f'"{sys.executable}" -c \'import socket,os; p="{run_dir}/mailgw.sock"; '
        "os.path.exists(p) or socket.socket(socket.AF_UNIX).bind(p)'"
        if service_starts
        else "true"
    )
    systemctl_body = (
        f'printf "systemctl %s\\n" "$*" >> "{log}"\n'
        f'if [ "$1" = "enable" ]; then {sock_create}; fi\n'
        "exit 0"
    )
    stub_defs = {
        "id": 'case "${1:-}" in -un) echo client;; -u) if [ "${2:-}" = "_mailgw" ]; then echo 999; else echo 0; fi;; *) echo 0;; esac',
        "stat": stat_body,
        "getent": getent_body,
        "groupadd": f'printf "groupadd %s\\n" "$*" >> "{log}"; if [ "$2" = "mailgwclients" ]; then touch "{box}/made-mailgwclients"; fi; exit 0',
        "groupdel": f'printf "groupdel %s\\n" "$*" >> "{log}"; exit 0',
        "useradd": f'printf "useradd %s\\n" "$*" >> "{log}"; exit 0',
        "userdel": f'printf "userdel %s\\n" "$*" >> "{log}"; exit 0',
        "usermod": f'printf "usermod %s\\n" "$*" >> "{log}"; exit 0',
        "sudo": 'shift 2; exec "$@"',
        "chown": "exit 0",
        "install": 'a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; exec /usr/bin/install "${a[@]}"',
        "systemctl": systemctl_body,
        "journalctl": "exit 0",
        "sleep": "exit 0",
    }
    for name, body in stub_defs.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)

    text = (DEPLOY / "install-linux.sh").read_text()
    for old, new in (
        ("export PATH=", f"export PATH={stubs}:"),
        ("BASE=/opt/mailgw", f"BASE={base}"),
        ("ETC=/etc/mailgw", f"ETC={etc}"),
        ("RUN=/run/mailgw", f"RUN={run_dir}"),
        ("UNIT=/etc/systemd/system/mailgw.service", f"UNIT={unit}"),
        ("PY=/usr/bin/python3", f"PY={sys.executable}"),
        ("/root/mailgw-stage", f"{box}/stage"),
    ):
        assert old in text, old
        text = text.replace(old, new)

    target = box / "install-linux.sh"
    target.write_text(text)
    target.chmod(0o755)
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)

    def run(src: Path, digest: str):
        return subprocess.run(
            ["/bin/bash", str(target), "--esegui", str(src), digest, "1000"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )

    return base, etc, run_dir, unit, log, run


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() == 0,
    reason="Linux non-root simulation",
)
def test_install_linux_happy_path_and_manifest_verification():
    with tempfile.TemporaryDirectory(prefix="mgwl", dir="/tmp") as d:
        box = Path(d)
        src = _copy_project(box / "src")
        manifest = subprocess.run(
            ["/bin/bash", str(DEPLOY / "manifest.sh"), str(src)],
            capture_output=True,
            check=True,
        ).stdout
        digest = hashlib.sha256(manifest).hexdigest()

        base, etc, run_dir, unit, log, run = _prepare_linux_installer(
            box, service_starts=True
        )
        # Wrong digest rejected
        bad = run(src, "0" * 64)
        assert bad.returncode != 0
        assert "il codice non coincide con quello revisionato" in bad.stderr
        assert not base.exists()

        # Valid digest installs cleanly
        ok = run(src, digest)
        assert ok.returncode == 0, ok.stderr
        assert (base / "app/launch.py").is_file()
        assert (base / "app/mailgw/__main__.py").is_file()
        assert stat.S_IMODE((base / "secrets").stat().st_mode) == 0o700
        assert stat.S_IMODE((base / "state").stat().st_mode) == 0o700
        assert unit.read_bytes() == (DEPLOY / "mailgw.service").read_bytes()
        cfg = json.loads((etc / "config.json").read_text())
        assert cfg["socket_path"] == f"{run_dir}/mailgw.sock"
        assert cfg["socket_gid"] == 998
        assert cfg["allowed_uids"] == [1000]
        assert cfg["secrets_dir"] == f"{base}/secrets"
        assert cfg["accounts_file"] == f"{base}/state/accounts.json"
        calls = log.read_text().splitlines()
        assert "groupadd --system _mailgw" in calls
        assert "groupadd --system mailgwclients" in calls
        assert any(c.startswith("useradd --system --gid _mailgw") for c in calls)
        assert "usermod -aG mailgwclients _mailgw" in calls
        assert "usermod -aG mailgwclients client" in calls
        assert "systemctl daemon-reload" in calls
        assert "systemctl enable --now mailgw.service" in calls


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() == 0,
    reason="Linux non-root simulation",
)
def test_install_linux_refuses_preexisting_user_or_group():
    with tempfile.TemporaryDirectory(prefix="mgwl", dir="/tmp") as d:
        box = Path(d)
        _b, _e, _r, _u, _l, run = _prepare_linux_installer(box, existing_user=True)
        res = run(ROOT, "0" * 64)
        assert res.returncode != 0
        assert "l'utente _mailgw esiste già" in res.stderr

    with tempfile.TemporaryDirectory(prefix="mgwl", dir="/tmp") as d:
        box = Path(d)
        _b, _e, _r, _u, _l, run = _prepare_linux_installer(
            box, existing_group="mailgwclients"
        )
        res = run(ROOT, "0" * 64)
        assert res.returncode != 0
        assert "il gruppo mailgwclients esiste già" in res.stderr


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() == 0,
    reason="Linux non-root simulation",
)
def test_install_linux_rolls_back_on_service_start_failure():
    with tempfile.TemporaryDirectory(prefix="mgwl", dir="/tmp") as d:
        box = Path(d)
        src = _copy_project(box / "src")
        manifest = subprocess.run(
            ["/bin/bash", str(DEPLOY / "manifest.sh"), str(src)],
            capture_output=True,
            check=True,
        ).stdout
        digest = hashlib.sha256(manifest).hexdigest()

        base, etc, _run_dir, unit, log, run = _prepare_linux_installer(
            box, service_starts=False
        )
        res = run(src, digest)
        assert res.returncode != 0
        assert "il servizio non parte" in res.stderr
        assert "installazione fallita: ripristino" in res.stderr
        assert not base.exists()
        assert not etc.exists()
        assert not unit.exists()
        calls = log.read_text().splitlines()
        assert "systemctl disable --now mailgw.service" in calls
        assert "userdel _mailgw" in calls
        assert "groupdel _mailgw" in calls
        assert "groupdel mailgwclients" in calls


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() == 0,
    reason="Linux non-root simulation",
)
def test_linux_admin_scripts_use_stat_c_and_systemctl():
    with tempfile.TemporaryDirectory(prefix="mgwl", dir="/tmp") as d:
        box = Path(d)
        base, etc, stubs = box / "opt-mailgw", box / "etc-mailgw", box / "bin"
        (base / "app").mkdir(parents=True)
        (base / "secrets").mkdir(mode=0o700)
        etc.mkdir(parents=True)
        stubs.mkdir(parents=True)
        shutil.copytree(ROOT / "src/mailgw", base / "app/mailgw")
        sock = box / "mailgw.sock"
        (etc / "config.json").write_text(
            json.dumps(
                {
                    "socket_path": str(sock),
                    "allowed_uids": [1000],
                    "secrets_dir": str(base / "secrets"),
                    "accounts": {},
                }
            )
        )
        for name in ("g1-id", "g1-secret", "g1-refresh"):
            p = base / "secrets" / name
            p.write_text("val")
            os.chmod(p, 0o400)

        systemctl_log = box / "systemctl.log"
        stat_log = box / "stat.log"
        sock_cmd = (
            f'"{sys.executable}" -c \'import socket,os; p="{sock}"; '
            "os.path.exists(p) or socket.socket(socket.AF_UNIX).bind(p)'"
        )
        stub_defs = {
            "id": "echo 0",
            "stat": (
                f'printf "%s\\n" "$*" >> "{stat_log}"\n'
                'if [ "$1" != "-c" ]; then echo "unexpected stat flag: $1" >&2; exit 99; fi\n'
                'case "$2" in\n'
                "  %u) echo 0;;\n"
                '  *) case "$3" in *secrets) echo "_mailgw 700";; *) echo "root 644";; esac;;\n'
                "esac"
            ),
            "sudo": 'shift 2; exec "$@"',
            "chown": "exit 0",
            "systemctl": (
                f'printf "%s\\n" "$*" >> "{systemctl_log}"\n'
                f'if [ "$1" = "restart" ]; then {sock_cmd}; fi\n'
                "exit 0"
            ),
            "launchctl": 'echo "launchctl must not be called on Linux" >&2; exit 98',
            "sleep": "exit 0",
        }
        for name, body in stub_defs.items():
            (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
            (stubs / name).chmod(0o755)

        commit_text = (DEPLOY / "commit-config.sh").read_text()
        old_load = "from mailgw import config\ncfg = config.load"
        commit_text = commit_text.replace(
            old_load,
            "from mailgw import config\nconfig.require_root_owned = lambda p: None\ncfg = config.load",
        )
        (box / "commit-config.sh").write_text(commit_text)
        (box / "commit-config.sh").chmod(0o755)

        for script_name in ("add-account.sh", "set-tools.sh"):
            text = (DEPLOY / script_name).read_text()
            text = text.replace("export PATH=", f"export PATH={stubs}:")
            text = text.replace('BASE="/opt/mailgw"', f'BASE="{base}"')
            text = text.replace(
                'CFG="/etc/mailgw/config.json"', f'CFG="{etc}/config.json"'
            )
            text = text.replace('PY="/usr/bin/python3"', f'PY="{sys.executable}"')
            dst = box / script_name
            dst.write_text(text)
            dst.chmod(0o755)

        res_add = subprocess.run(
            ["/bin/bash", str(box / "add-account.sh"), "gmail", "g1", "me@gmail.com"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_add.returncode == 0, res_add.stderr
        assert (
            "gmail"
            == json.loads((etc / "config.json").read_text())["accounts"]["g1"]["type"]
        )

        res_tools = subprocess.run(
            [
                "/bin/bash",
                str(box / "set-tools.sh"),
                "set",
                "list_accounts,read_message",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_tools.returncode == 0, res_tools.stderr
        assert json.loads((etc / "config.json").read_text())["enabled_tools"] == [
            "list_accounts",
            "read_message",
        ]

        # Verify set-secret.sh uses stat -c (and rejects non-tty cleanly without stat -f errors)
        secret_text = (DEPLOY / "set-secret.sh").read_text()
        secret_text = secret_text.replace("export PATH=", f"export PATH={stubs}:")
        secret_text = secret_text.replace(
            'DIR="/opt/mailgw/secrets"', f'DIR="{base}/secrets"'
        )
        secret_dst = box / "set-secret.sh"
        secret_dst.write_text(secret_text)
        secret_dst.chmod(0o755)
        res_secret = subprocess.run(
            ["/bin/bash", str(secret_dst), "g1-token"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_secret.returncode == 1
        assert "serve un terminale" in res_secret.stderr

        sc_calls = systemctl_log.read_text().splitlines()
        assert "restart mailgw.service" in sc_calls
        assert "is-active --quiet mailgw.service" in sc_calls
        assert "reload mailgw.service" in sc_calls
        assert all(line.startswith("-c ") for line in stat_log.read_text().splitlines())
