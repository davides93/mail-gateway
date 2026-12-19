"""Script di deploy: prova senza privilegi del launcher e coerenza dell'elenco verificato."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
APP = ROOT / "app"


def test_scripts_pass_bash_syntax_check():
    scripts = sorted(DEPLOY.glob("*.sh"))
    assert scripts
    for script in scripts:
        subprocess.run(["/bin/bash", "-n", str(script)], check=True)


def test_app_scripts_pass_posix_sh_syntax_check():
    scripts = sorted(APP.glob("*.sh"))
    assert scripts
    for script in scripts:
        subprocess.run(["/bin/sh", "-n", str(script)], check=True)


def _prepare_installer(box: Path, script: str, *, manifest_uid: int = 0,
                       commit_uid: int = 0, copy_commit: bool = True):
    """Prepara install.sh o upgrade.sh in una cartella temporanea con comandi di sistema simulati."""
    stubs = box / "bin"
    stubs.mkdir(parents=True, exist_ok=True)
    stat_body = (
        'case "$2" in '
        f'%u) case "$3" in *manifest.sh) echo {manifest_uid};; *commit-config.sh) echo {commit_uid};; *) echo 0;; esac;; '
        '*) case "$3" in *secrets) echo "_mailgw 700";; *) echo "root 644";; esac;; '
        'esac'
    )
    scripts = {
        "id": 'case "${1:-}" in -un) echo client;; *) echo 0;; esac',
        "stat": stat_body,
        "dscl": "exit 1",
    }
    for name, body in scripts.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)
    text = (DEPLOY / script).read_text()
    base = box / "base"
    if script == "install.sh":
        py_tar = box / "python.tar.gz"
        py_tar.write_bytes(b"fake-python")
        replacements = (
            ("export PATH=", f"export PATH={stubs}:"),
            ('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"'),
            ("RUN=/var/db/mailgw-run", f"RUN={box}/run"),
            ("PLIST=/Library/LaunchDaemons/it.mailgw.plist", f"PLIST={box}/it.mailgw.plist"),
            ("/var/root/mailgw-stage", f"{box}/stage"),
            ("LOG=/var/log/mailgw.log", f"LOG={box}/log"),
        )
    else:
        for d in ("app", "etc", "secrets", "python/bin"):
            (base / d).mkdir(parents=True, exist_ok=True)
        (base / "etc/config.json").write_text("{}")
        (base / "python/bin/python3").symlink_to(sys.executable)
        # Plist diverso da quello nel progetto: lo script si ferma subito dopo la verifica del manifest.
        (box / "it.mailgw.plist").write_text("differente\n")
        replacements = (
            ("export PATH=", f"export PATH={stubs}:"),
            ('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"'),
            ("PLIST=/Library/LaunchDaemons/it.mailgw.plist", f"PLIST={box}/it.mailgw.plist"),
            ('APP="$BASE/Configura Mail Gateway.app"', f'APP="{box}/Configura.app"'),
            ("/var/root/mailgw-stage", f"{box}/stage"),
            ("/var/log/mailgw.log", f"{box}/log"),
        )
    for old, new in replacements:
        assert old in text, old
        text = text.replace(old, new)
    target = box / script
    target.write_text(text)
    target.chmod(0o755)
    if script == "upgrade.sh" and copy_commit:
        commit_dst = box / "commit-config.sh"
        if not commit_dst.exists() and not commit_dst.is_symlink():
            shutil.copy2(DEPLOY / "commit-config.sh", commit_dst)
            commit_dst.chmod(0o755)

    def run(src: Path, digest: str, flag: str = "--execute"):
        if script == "install.sh":
            args = ["/bin/bash", str(target), flag, str(src), digest,
                    str(box / "python.tar.gz"), "0" * 64, "501"]
        else:
            args = ["/bin/bash", str(target), flag, str(src), digest]
        return subprocess.run(args, capture_output=True, text=True, timeout=30)

    return run


def _copy_project(dst: Path) -> Path:
    shutil.copytree(ROOT / "src/mailgw", dst / "src/mailgw")
    shutil.copytree(DEPLOY, dst / "deploy")
    return dst


def test_manifest_digest_parity_and_no_duplicate_pipeline():
    default_out = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh")],
                                 capture_output=True, check=True).stdout
    explicit_out = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh"), str(ROOT)],
                                  capture_output=True, check=True).stdout
    assert default_out == explicit_out
    listed = {line.split("  ", 1)[1] for line in default_out.decode().splitlines()}
    assert "deploy/register-key.sh" in listed
    assert not ({"deploy/setup-ui.sh", "deploy/setup-app.applescript"} & listed)
    for script in ("install.sh", "upgrade.sh"):
        text = (DEPLOY / script).read_text()
        assert "printf '%s\\n' deploy/" not in text
        assert "while read -r f; do shasum -a 256" not in text


def test_manifest_rejects_whitespace_filenames(tmp_path):
    proj = _copy_project(tmp_path / "proj")
    (proj / "src/mailgw/nome con spazio.py").write_text("x = 1\n")
    res = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh"), str(proj)],
                         capture_output=True, text=True, timeout=30)
    assert res.returncode != 0
    assert "nome di file non ammesso" in res.stderr


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_installers_invoke_sibling_manifest_and_verify_digest(box, script):
    src = _copy_project(box / "src")
    poison_marker = box / "poisoned"
    (src / "deploy/manifest.sh").write_text(f"#!/bin/bash\ntouch '{poison_marker}'\nexit 99\n")
    (src / "deploy/manifest.sh").chmod(0o755)

    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    run = _prepare_installer(box, script)

    manifest = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh"), str(src)],
                              capture_output=True, check=True).stdout
    digest = hashlib.sha256(manifest).hexdigest()

    # Digest corretto: supera il controllo del manifest senza mai eseguire src/deploy/manifest.sh.
    ok = run(src, digest)
    assert "il codice non coincide con quello revisionato" not in ok.stderr
    assert "manifest.sh" not in ok.stderr
    assert not poison_marker.exists()

    # Digest errato: rifiutato.
    bad = run(src, "0" * 64)
    assert bad.returncode != 0
    assert "il codice non coincide con quello revisionato" in bad.stderr
    assert not poison_marker.exists()

    # Verifica esplicita che lo script invochi il fratello $HERE/manifest.sh passandogli $STAGE.
    spy_arg = box / "spy_arg"
    (box / "manifest.sh").write_text(f"#!/bin/bash\nprintf '%s' \"$1\" > '{spy_arg}'\necho spy\n")
    (box / "manifest.sh").chmod(0o755)
    spy_digest = hashlib.sha256(b"spy\n").hexdigest()
    spy_res = run(src, spy_digest)
    assert "il codice non coincide con quello revisionato" not in spy_res.stderr
    assert spy_arg.read_text().startswith(f"{box}/stage.")
    assert not poison_marker.exists()


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
@pytest.mark.parametrize("mode", ["missing", "symlink", "non_root"])
def test_installers_reject_unverified_sibling_manifest(box, script, mode):
    manifest_uid = 501 if mode == "non_root" else 0
    run = _prepare_installer(box, script, manifest_uid=manifest_uid)
    if mode == "symlink":
        (box / "manifest.sh").symlink_to(DEPLOY / "manifest.sh")
    elif mode == "non_root":
        shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
        (box / "manifest.sh").chmod(0o755)
    res = run(ROOT, "0" * 64)
    assert res.returncode != 0
    assert "manifest.sh" in res.stderr


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_installers_reject_whitespace_filenames_via_sibling_manifest(box, script):
    src = _copy_project(box / "src")
    (src / "src/mailgw/nome con spazio.py").write_text("x = 1\n")
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    run = _prepare_installer(box, script)
    res = run(src, "0" * 64)
    assert res.returncode != 0
    assert "nome di file non ammesso" in res.stderr
    assert "il codice non coincide con quello revisionato" not in res.stderr


def _fake_v2(box: Path, healthy: bool):
    """Installazione v2 finta e upgrade.sh con percorsi spostati e comandi privilegiati simulati."""
    base, stubs = box / "base", box / "bin"
    for d in ("app/mailgw", "etc", "secrets", "python/bin", "../bin", "../run"):
        (base / d).mkdir(parents=True, exist_ok=True)
    os.chmod(base / "secrets", 0o700)
    (base / "app/mailgw/vecchio").write_text("v2")
    (base / "python/bin/python3").symlink_to(sys.executable)
    for name, value in (("gmail1-id", "FINTO-id"), ("gmail1-secret", "FINTO-secret")):
        (base / "secrets" / name).write_text(value)
        os.chmod(base / "secrets" / name, 0o400)
    cfg = {"socket_path": str(box / "run/s"), "socket_gid": 20, "allowed_uids": [501],
           "secrets_dir": str(base / "secrets"), "accounts": {}}
    (base / "etc/config.json").write_text(json.dumps(cfg))
    (box / "it.mailgw.plist").write_bytes((DEPLOY / "it.mailgw.plist").read_bytes())
    sock = (f"{sys.executable} -c 'import socket,os\np=\"{box}/run/s\"\n"
            "os.path.exists(p) or socket.socket(socket.AF_UNIX).bind(p)'")
    # guasto simulato: parte solo il codice vecchio
    kick = (f"{sock}\ntouch '{base}/state/mailgw.pid'" if healthy else
            f"[ -e '{base}/app/mailgw/vecchio' ] || exit 1\n{sock}")
    scripts = {
        "id": "echo 0",
        "stat": 'case "$2" in %u) echo 0;; *) case "$3" in *secrets) echo "_mailgw 700";; *) echo "root 644";; esac;; esac',
        "sudo": 'shift 2; exec "$@"',
        "chown": "exit 0",
        "install": 'a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; exec /usr/bin/install "${a[@]}"',
        "launchctl": f'case "$1" in print) echo "state = running";; kickstart) {kick};; esac',
        "sleep": "exit 0",
    }
    for name, body in scripts.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)
    text = (DEPLOY / "upgrade.sh").read_text()
    for old, new in (
        ("export PATH=", f"export PATH={stubs}:"),
        ('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"'),
        ("PLIST=/Library/LaunchDaemons/it.mailgw.plist", f"PLIST={box}/it.mailgw.plist"),
        ('APP="$BASE/Configura Mail Gateway.app"', f'APP="{box}/Configura.app"'),
        ("/var/root/mailgw-stage", f"{box}/stage"),
        ("/var/log/mailgw.log", f"{box}/log"),
    ):
        assert old in text, old
        text = text.replace(old, new)
    (box / "upgrade.sh").write_text(text)
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    commit_text = (DEPLOY / "commit-config.sh").read_text()
    old_load = "from mailgw import config\ncfg = config.load"
    assert old_load in commit_text
    commit_text = commit_text.replace(
        old_load,
        "from mailgw import config\nconfig.require_root_owned = lambda p: None\ncfg = config.load",
    )
    (box / "commit-config.sh").write_text(commit_text)
    (box / "commit-config.sh").chmod(0o755)
    manifest = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh")], capture_output=True, check=True).stdout
    digest = hashlib.sha256(manifest).hexdigest()

    def run():
        return subprocess.run(["/bin/bash", str(box / "upgrade.sh"), "--esegui", str(ROOT), digest],
                              capture_output=True, text=True, timeout=60)
    return base, cfg, run


@pytest.fixture
def box():
    with tempfile.TemporaryDirectory(prefix="mgw", dir="/tmp") as d:   # percorso corto per il socket
        yield Path(d)


@pytest.mark.macos
@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_dry_run_reuses_google_app_and_is_repeatable(box):
    base, cfg, run = _fake_v2(box, healthy=True)
    # Simula un'installazione precedente con settings.json e Configura Mail Gateway.app
    (base / "state").mkdir(mode=0o700)
    os.chmod(base / "state", 0o700)
    settings = base / "state/settings.json"
    settings.write_text(json.dumps({"enabled_tools": ["list_accounts", "create_draft"]}))
    os.chmod(settings, 0o600)
    (box / "Configura.app").mkdir()
    for _ in range(2):
        result = run()
        assert result.returncode == 0, result.stderr
    secrets = base / "secrets"
    assert (secrets / "google-client-id").read_text() == "FINTO-id"
    assert (secrets / "google-client-secret").read_text() == "FINTO-secret"
    assert (secrets / "gmail1-id").exists()
    new = json.loads((base / "etc/config.json").read_text())
    assert new["accounts_file"] == f"{base}/state/accounts.json" and "google" in new["providers"]
    assert json.loads((base / "state/accounts.json").read_text()) == {"accounts": {}}
    assert not settings.exists()
    modes = json.loads((base / "state/modes.json").read_text())["modes"]
    assert modes["list_accounts"] == "free" and modes["create_draft"] == "ask"
    assert modes["read_message"] == "off" and modes["save_attachment"] == "off"
    assert not (base / "app/setup-ui.sh").exists() and not (base / "app.prev").exists()
    assert not (box / "Configura.app").exists() and "FINTO" not in result.stdout + result.stderr


@pytest.mark.macos
@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_dry_run_restores_previous_install_if_service_fails(box):
    base, cfg, run = _fake_v2(box, healthy=False)
    result = run()
    assert result.returncode != 0 and "ripristino" in result.stderr, result.stderr
    assert (base / "app/mailgw/vecchio").exists() and "RIPRISTINO FALLITO" not in result.stderr
    assert json.loads((base / "etc/config.json").read_text()) == cfg
    assert not (box / "Configura.app").exists()


def test_register_key_wrapper_finds_the_installed_module(tmp_path):
    """`python -I` non vede la cartella corrente né PYTHONPATH: il lanciatore deve indicare il codice."""
    base = tmp_path / "base"
    (base / "python/bin").mkdir(parents=True)
    (base / "python/bin/python3").symlink_to(sys.executable)
    (base / "app").mkdir()
    shutil.copytree(ROOT / "src/mailgw", base / "app/mailgw")
    text = (DEPLOY / "register-key.sh").read_text()
    old = 'BASE="/Library/Application Support/mailgw"'
    assert old in text
    script = tmp_path / "register-key.sh"
    script.write_text(text.replace(old, f'BASE="{base}"'))
    run = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True,
                         env={"PYTHONPATH": "/nonexistent"}, cwd="/", timeout=30)
    assert run.returncode == 2 and run.stderr.startswith("uso: register-key.sh"), run.stderr
    for installer in ("install.sh", "upgrade.sh"):
        assert "/register-key.sh" in (DEPLOY / installer).read_text()


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_installers_do_not_build_legacy_setup_app(script):
    text = (DEPLOY / script).read_text()
    assert "osacompile" not in text
    assert "setup-ui.sh" not in text
    assert "setup-app.applescript" not in text


def test_config_commit_delegated_with_no_duplication():
    for script in ("add-account.sh", "set-tools.sh", "upgrade.sh"):
        text = (DEPLOY / script).read_text()
        assert '"$HERE/commit-config.sh"' in text, script
        assert "config.load(" not in text, script
        assert 'cp -p "$CFG" "$CFG.prev"' not in text, script
    manifest_out = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh")],
                                  capture_output=True, text=True, check=True).stdout
    assert "deploy/commit-config.sh" not in manifest_out
    readme = (DEPLOY / "README.md").read_text()
    assert "deploy/commit-config.sh" in readme


@pytest.mark.parametrize("script", ["add-account.sh", "set-tools.sh", "upgrade.sh"])
@pytest.mark.parametrize("mode", ["missing", "symlink", "non_root"])
def test_root_mode_scripts_reject_unverified_sibling_commit_config(box, script, mode):
    commit_uid = 501 if mode == "non_root" else 0
    if script == "upgrade.sh":
        shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
        (box / "manifest.sh").chmod(0o755)
        run = _prepare_installer(box, script, commit_uid=commit_uid, copy_commit=False)
        if mode == "symlink":
            (box / "commit-config.sh").symlink_to(DEPLOY / "commit-config.sh")
        elif mode == "non_root":
            shutil.copy2(DEPLOY / "commit-config.sh", box / "commit-config.sh")
            (box / "commit-config.sh").chmod(0o755)
        before = (box / "base/etc/config.json").read_text()
        res = run(ROOT, "0" * 64)
        assert res.returncode != 0
        assert "commit-config.sh" in res.stderr
        assert (box / "base/etc/config.json").read_text() == before
        return

    base, stubs = box / "base", box / "bin"
    for d in ("etc", "secrets", "python/bin"):
        (base / d).mkdir(parents=True, exist_ok=True)
    stubs.mkdir(parents=True, exist_ok=True)
    (base / "etc/config.json").write_text('{"socket_path": "/x", "allowed_uids": [501], "accounts": {}}')
    (base / "python/bin/python3").symlink_to(sys.executable)
    stat_body = (
        'case "$2" in '
        f'%u) case "$3" in *commit-config.sh) echo {commit_uid};; *) echo 0;; esac;; '
        '*) case "$3" in *secrets) echo "_mailgw 700";; *) echo "root 644";; esac;; '
        'esac'
    )
    for name, body in (("id", "echo 0"), ("stat", stat_body)):
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)
    text = (DEPLOY / script).read_text()
    text = text.replace("export PATH=", f"export PATH={stubs}:")
    text = text.replace('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"')
    target = box / script
    target.write_text(text)
    target.chmod(0o755)
    if mode == "symlink":
        (box / "commit-config.sh").symlink_to(DEPLOY / "commit-config.sh")
    elif mode == "non_root":
        shutil.copy2(DEPLOY / "commit-config.sh", box / "commit-config.sh")
        (box / "commit-config.sh").chmod(0o755)
    before = (base / "etc/config.json").read_text()
    args = ["gmail", "g1", "me@gmail.com"] if script == "add-account.sh" else ["set", "list_accounts"]
    res = subprocess.run(["/bin/bash", str(target), *args],
                         env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=30)
    assert res.returncode != 0
    assert "commit-config.sh" in res.stderr
    assert (base / "etc/config.json").read_text() == before


def _prepare_commit_helper(box: Path):
    """Prepara commit-config.sh con stub per id/sudo/chown/chmod e patch require_root_owned."""
    base, stubs = box / "base", box / "bin"
    for d in ("app", "etc", "secrets"):
        (base / d).mkdir(parents=True, exist_ok=True)
    os.chmod(base / "secrets", 0o700)
    shutil.copytree(ROOT / "src/mailgw", base / "app/mailgw")
    stubs.mkdir(parents=True, exist_ok=True)
    log = box / "order.log"
    real_chmod = shutil.which("chmod")
    assert real_chmod
    for name, body in (
        ("id", "echo 0"),
        ("sudo", 'shift 2; exec "$@"'),
        ("chown", f'echo chown >> "{log}"; exit 0'),
        ("chmod", f'echo chmod >> "{log}"; exec "{real_chmod}" "$@"'),
    ):
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)
    commit_text = (DEPLOY / "commit-config.sh").read_text()
    old_load = "from mailgw import config\ncfg = config.load"
    assert old_load in commit_text
    commit_text = commit_text.replace(
        old_load,
        "from mailgw import config\nconfig.require_root_owned = lambda p: None\ncfg = config.load",
    )
    helper = box / "commit-config.sh"
    helper.write_text(commit_text)
    helper.chmod(0o755)
    env = {"PATH": f"{stubs}:/usr/bin:/bin:/usr/sbin:/sbin"}
    return base, helper, log, env


def test_commit_config_cleans_temp_file_on_validation_failure(box):
    base, helper, _log, env = _prepare_commit_helper(box)
    cfg = base / "etc/config.json"
    original = json.dumps({"socket_path": "/x", "allowed_uids": [501], "accounts": {}})
    cfg.write_text(original)
    work = base / "etc/.config.bad123"
    work.write_text('{"not_valid_config": true}\n')
    res = subprocess.run(
        ["/bin/bash", str(helper), str(base), str(work), str(cfg), sys.executable],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode != 0
    assert not work.exists()
    assert cfg.read_text() == original
    assert not (base / "etc/config.json.prev").exists()


def test_commit_config_chmod_before_chown_and_verify_account(box):
    base, helper, log, env = _prepare_commit_helper(box)
    cfg = base / "etc/config.json"
    original = json.dumps({
        "socket_path": "/x", "allowed_uids": [501],
        "secrets_dir": str(base / "secrets"), "accounts": {},
    })
    cfg.write_text(original)
    for name in ("gmail1-id", "gmail1-secret", "gmail1-refresh"):
        p = base / "secrets" / name
        p.write_text("val")
        os.chmod(p, 0o400)
    staged = {
        "socket_path": "/x", "allowed_uids": [501],
        "secrets_dir": str(base / "secrets"),
        "accounts": {
            "gmail1": {
                "type": "gmail", "address": "me@gmail.com",
                "client_id_name": "gmail1-id",
                "client_secret_name": "gmail1-secret",
                "refresh_token_name": "gmail1-refresh",
            },
        },
    }
    work = base / "etc/.config.ok1234"
    work.write_text(json.dumps(staged))
    res = subprocess.run(
        ["/bin/bash", str(helper), "--verify-account", "gmail1",
         str(base), str(work), str(cfg), sys.executable],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert not work.exists()
    assert json.loads(cfg.read_text()) == staged
    assert (base / "etc/config.json.prev").read_text() == original
    assert oct(cfg.stat().st_mode & 0o777) == "0o644"
    assert log.read_text().splitlines() == ["chmod", "chown"]

    # Segreto mancante: fallisce la verifica account, rimuove il temporaneo e non tocca config.json.
    (base / "secrets/gmail1-secret").unlink()
    before = cfg.read_text()
    work2 = base / "etc/.config.badacc"
    work2.write_text(json.dumps(staged))
    res2 = subprocess.run(
        ["/bin/bash", str(helper), "--verify-account", "gmail1",
         str(base), str(work2), str(cfg), sys.executable],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert res2.returncode != 0
    assert not work2.exists()
    assert cfg.read_text() == before



@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
@pytest.mark.parametrize("flag", ["--execute", "--esegui"])
def test_install_and_upgrade_accept_english_and_italian_flags(box, script, flag):
    src = _copy_project(box / "src")
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    run = _prepare_installer(box, script)
    manifest = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh"), str(src)],
                              capture_output=True, check=True).stdout
    digest = hashlib.sha256(manifest).hexdigest()

    res = run(src, digest, flag=flag)
    assert res.returncode != 2, res.stdout + res.stderr
    assert "il codice non coincide con quello revisionato" not in res.stderr

    bad_flag = run(src, digest, flag="--invalid")
    assert bad_flag.returncode == 2
    assert "--execute" in bad_flag.stdout and "--esegui" in bad_flag.stdout


@pytest.mark.parametrize("flag", ["--execute", "--esegui"])
def test_uninstall_accepts_english_and_italian_flags(box, flag):
    stubs = box / "bin"
    stubs.mkdir(parents=True, exist_ok=True)
    for name, body in {
        "id": "echo 0",
        "stat": "echo 0",
        "launchctl": "exit 0",
        "security": "exit 0",
        "dscl": "exit 1",
        "dseditgroup": "exit 0",
    }.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)

    plist = box / "it.mailgw.plist"
    log = box / "mailgw.log"
    expected = box / "mailgw-test.expected"
    base = box / "mailgw"
    run_dir = box / "mailgw-run"
    legacy_app = box / "Legacy.app"
    for p in (plist, log, expected):
        p.write_text("x")
    (base / "Configura Mail Gateway.app").mkdir(parents=True)
    run_dir.mkdir()
    legacy_app.mkdir()

    text = (DEPLOY / "uninstall.sh").read_text()
    for old, new in (
        ("export PATH=", f"export PATH={stubs}:"),
        ("/Library/LaunchDaemons/it.mailgw.plist", str(plist)),
        ("/var/log/mailgw.log", str(log)),
        ("/var/root/mailgw-test.expected", str(expected)),
        ('"/Library/Application Support/mailgw/Configura Mail Gateway.app"', f'"{base}/Configura Mail Gateway.app"'),
        ('"/Library/Application Support/mailgw"', f'"{base}"'),
        ("/var/db/mailgw-run", str(run_dir)),
        ('LEGACY_APP="/Applications/Configura Mail Gateway.app"', f'LEGACY_APP="{legacy_app}"'),
    ):
        assert old in text, old
        text = text.replace(old, new)
    target = box / "uninstall.sh"
    target.write_text(text)
    target.chmod(0o755)

    res = subprocess.run(["/bin/bash", str(target), flag], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stdout + res.stderr
    for p in (plist, log, expected, base, run_dir, legacy_app):
        assert not p.exists()

    bad = subprocess.run(["/bin/bash", str(target), "--invalid"], capture_output=True, text=True, timeout=30)
    assert bad.returncode == 2
    assert "--execute" in bad.stdout and "--esegui" in bad.stdout


def test_one_user_app_hash_english_and_italian_aliases():
    en = subprocess.run(["/bin/bash", str(DEPLOY / "one-user.sh"), "app-hash", str(ROOT)],
                        capture_output=True, text=True, timeout=30)
    it = subprocess.run(["/bin/bash", str(DEPLOY / "one-user.sh"), "impronta-app", str(ROOT)],
                        capture_output=True, text=True, timeout=30)
    assert en.returncode == 0, en.stderr
    assert it.returncode == 0, it.stderr
    assert re.fullmatch(r"[0-9a-f]{64}", en.stdout.strip())
    assert en.stdout == it.stdout


@pytest.mark.parametrize("commands", [
    ("prepare", "upgrade", "restore", "remove-app"),
    ("prepara", "aggiorna", "ripristina", "rimuovi-app"),
])
def test_one_user_privileged_subcommands_english_and_italian_aliases(box, commands):
    cmd_prepare, cmd_upgrade, cmd_restore, cmd_remove = commands
    stubs = box / "bin"
    stubs.mkdir(parents=True, exist_ok=True)
    for name, body in {
        "id": "echo 0",
        "stat": "echo 0",
        "chown": "exit 0",
        "install": 'a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; exec /usr/bin/install "${a[@]}"',
        "sudo": 'shift 2; exec "$@"',
        "launchctl": 'case "$1" in print) echo "state = running";; *) exit 0;; esac',
        "sleep": "exit 0",
    }.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)

    base = box / "base"
    appdir = box / "appdir"
    backup = box / "backup"
    (base / "app").mkdir(parents=True)
    (base / "etc").mkdir(parents=True)
    (base / "state").mkdir(parents=True)
    (base / "app/marker").write_text("original")
    (base / "etc/config.json").write_text('{"version": 1}\n')
    (base / "etc/keys.json").write_text("{}\n")

    upgrade_args = box / "upgrade.args"
    (box / "upgrade.sh").write_text(
        f"#!/bin/bash\nprintf '%s\\n' \"$@\" > '{upgrade_args}'\n"
    )
    (box / "upgrade.sh").chmod(0o755)

    text = (DEPLOY / "one-user.sh").read_text()
    for old, new in (
        ("export PATH=", f"export PATH={stubs}:"),
        ('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"'),
        ('APPDIR="/Library/Application Support/mailgw-app"', f'APPDIR="{appdir}"'),
        ("BACKUP=/var/root/mailgw-backup", f"BACKUP={backup}"),
        ("/var/root/mailgw-setup", f"{box}/setup"),
        ("/var/root/mailgw-backup-new", f"{box}/backup-new"),
    ):
        assert old in text, old
        text = text.replace(old, new)
    target = box / "one-user.sh"
    target.write_text(text)
    target.chmod(0o755)

    app_hash = subprocess.run(
        ["/bin/bash", str(target), "app-hash", str(ROOT)],
        capture_output=True, text=True, check=True, timeout=30,
    ).stdout.strip()

    res_prepare = subprocess.run(
        ["/bin/bash", str(target), cmd_prepare, str(ROOT), app_hash, "ABCDE12345", "A" * 40],
        capture_output=True, text=True, timeout=30,
    )
    assert res_prepare.returncode == 0, res_prepare.stdout + res_prepare.stderr
    assert (appdir / "conf").is_file()
    assert (appdir / "Rinnova.command").is_file()
    assert (appdir / "installa.sh").is_file()

    res_upgrade = subprocess.run(
        ["/bin/bash", str(target), cmd_upgrade, str(ROOT), "f" * 64],
        capture_output=True, text=True, timeout=30,
    )
    assert res_upgrade.returncode == 0, res_upgrade.stdout + res_upgrade.stderr
    assert (backup / "app/marker").read_text() == "original"
    assert upgrade_args.read_text().splitlines() == ["--execute", str(ROOT), "f" * 64]

    (base / "app/marker").write_text("modified")
    (base / "etc/config.json").write_text('{"version": 2}\n')
    res_restore = subprocess.run(
        ["/bin/bash", str(target), cmd_restore],
        capture_output=True, text=True, timeout=30,
    )
    assert res_restore.returncode == 0, res_restore.stdout + res_restore.stderr
    assert (base / "app/marker").read_text() == "original"
    assert json.loads((base / "etc/config.json").read_text()) == {"version": 1}

    res_remove = subprocess.run(
        ["/bin/bash", str(target), cmd_remove],
        capture_output=True, text=True, timeout=30,
    )
    assert res_remove.returncode == 0, res_remove.stdout + res_remove.stderr
    assert not appdir.exists()
    assert not (base / "etc/keys.json").exists()

    bad = subprocess.run(
        ["/bin/bash", str(target), "unknown-cmd"],
        capture_output=True, text=True, timeout=30,
    )
    assert bad.returncode == 2
    assert "prepare" in bad.stdout and "prepara" in bad.stdout

