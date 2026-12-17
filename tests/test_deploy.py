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
from urllib.request import HTTPCookieProcessor, Request, build_opener
from urllib.parse import urlencode

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def test_scripts_pass_bash_syntax_check():
    for script in DEPLOY.glob("*.sh"):
        subprocess.run(["/bin/bash", "-n", str(script)], check=True)


def _prepare_installer(box: Path, script: str, *, manifest_uid: int = 0):
    """Prepara install.sh o upgrade.sh in una cartella temporanea con comandi di sistema simulati."""
    stubs = box / "bin"
    stubs.mkdir(parents=True, exist_ok=True)
    stat_body = (
        'case "$2" in '
        f'%u) case "$3" in *manifest.sh) echo {manifest_uid};; *) echo 0;; esac;; '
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
            ('APP="$BASE/Configura Mail Gateway.app"', f'APP="{box}/Configura.app"'),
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

    def run(src: Path, digest: str):
        if script == "install.sh":
            args = ["/bin/bash", str(target), "--esegui", str(src), digest,
                    str(box / "python.tar.gz"), "0" * 64, "501"]
        else:
            args = ["/bin/bash", str(target), "--esegui", str(src), digest]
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
    assert {"deploy/setup-ui.sh", "deploy/setup-app.applescript"} <= listed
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


@pytest.mark.skipif(os.geteuid() == 0, reason="il percorso di prova rifiuta root")
def test_launcher_passes_token_only_on_stdin(tmp_path):
    """La pagina parte davvero (config non di root: sostituito solo quel controllo), l'indirizzo
    arriva all'apri-browser su stdin e non compare in argomenti o file."""
    base = tmp_path / "base"
    for d in ("etc", "state", "secrets", "app/mailgw"):
        (base / d).mkdir(parents=True, mode=0o700)
    for d in (base / "state", base / "secrets"):
        os.chmod(d, 0o700)
    # pacchetto-ombra: il codice vero, senza il controllo "config di root"
    (base / "app/mailgw/__init__.py").write_text(
        f"__path__ = [{str(ROOT / 'src/mailgw')!r}]\n"
        "from mailgw import config\n"
        "config.require_root_owned = lambda path: None\n"
        # HTTPServer risolve il nome di 127.0.0.1: sui runner macOS supera i 15 s del launcher
        "import socket\nsocket.getfqdn = lambda name='': 'localhost'\n")
    (base / "etc/config.json").write_text(json.dumps({
        "socket_path": "/x/s", "allowed_uids": [501], "secrets_dir": str(base / "secrets"),
        "accounts_file": str(base / "state/accounts.json"), "accounts": {}}))
    opener = tmp_path / "open.sh"
    opener.write_text(f"#!/bin/sh\necho \"$#\" > {tmp_path}/argc\ncat > {tmp_path}/stdin\n")
    opener.chmod(0o755)
    env = {"MAILGW_TEST_ROOT": str(base), "MAILGW_TEST_PY": sys.executable,
           "MAILGW_TEST_OPEN": str(opener)}
    run = subprocess.run(["/bin/bash", str(DEPLOY / "setup-ui.sh")], env=env,
                         capture_output=True, text=True, timeout=30)
    log = base / "setup.log"
    assert run.returncode == 0, run.stderr + (log.read_text() if log.exists() else "")
    line = (tmp_path / "stdin").read_text()
    url = re.fullmatch(r'open location "(http://127\.0\.0\.1:\d+/\?token=([A-Za-z0-9_-]+))"\n', line)
    assert url and (tmp_path / "argc").read_text() == "0\n"
    token = url.group(2)
    assert token not in run.stdout + run.stderr
    assert not any(token in p.read_text(errors="ignore") for p in base.rglob("*") if p.is_file())
    # il server è ancora vivo dopo l'uscita del launcher: si apre la pagina e la si chiude
    web = build_opener(HTTPCookieProcessor())
    page = web.open(url.group(1), timeout=5)
    body = page.read().decode()
    assert page.headers["Referrer-Policy"] == "same-origin"
    assert "https://login.live.com http://localhost:" in page.headers["Content-Security-Policy"]
    csrf = re.search(r"name='csrf' value='([^']+)'", body).group(1)
    origin = url.group(1).split("/?")[0]
    reply = web.open(Request(origin + "/quit", data=urlencode({"csrf": csrf}).encode(),
                             headers={"Origin": origin}), timeout=5)
    assert "Chiuso" in reply.read().decode()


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
        ("from mailgw import config\nconfig.load", "from mailgw import config\nconfig.require_root_owned = lambda p: None\nconfig.load"),
    ):
        assert old in text, old
        text = text.replace(old, new)
    (box / "upgrade.sh").write_text(text)
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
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
    assert os.access(base / "app/setup-ui.sh", os.X_OK) and not (base / "app.prev").exists()
    assert (box / "Configura.app").is_dir() and "FINTO" not in result.stdout + result.stderr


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
def test_installers_place_setup_app_inside_root_owned_base(script):
    text = (DEPLOY / script).read_text()
    assert 'APP="$BASE/Configura Mail Gateway.app"' in text
    assert not re.search(r'^\s*APP="/Applications/', text, re.MULTILINE)
    assert not re.search(r'(?:osacompile|cp|mv|install)\b[^\n]*/Applications/[^\n]*\.app', text)
    assert 'osacompile -o "$STAGE/setup.app"' in text
    assert 'chown -R root:wheel "$STAGE/setup.app"' in text
    assert 'chmod -R go-w "$STAGE/setup.app"' in text
    assert 'mv "$STAGE/setup.app" "$APP"' in text


def test_app_scripts_pass_sh_syntax_check_and_use_uname_m():
    for name in ("renew.sh", "build-app.sh", "install-app.sh"):
        script = ROOT / "app" / name
        subprocess.run(["/bin/sh", "-n", str(script)], check=True)
    for name in ("renew.sh", "build-app.sh"):
        text = (ROOT / "app" / name).read_text()
        assert "uname -m" in text
        assert "arch=arm64" not in text
        assert "-target arm64-apple-macos14.0" not in text


@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_build_app_selects_architecture_dynamically(tmp_path, arch):
    stubs = tmp_path / "bin"
    stubs.mkdir()
    swiftc_args = tmp_path / "swiftc_args"
    (stubs / "uname").write_text(f"#!/bin/sh\necho {arch}\n")
    (stubs / "xcrun").write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{swiftc_args}'\nexit 42\n")
    for name in ("uname", "xcrun"):
        (stubs / name).chmod(0o755)

    work_app = tmp_path / "app"
    shutil.copytree(ROOT / "app", work_app)
    script = work_app / "build-app.sh"
    text = script.read_text()
    assert "export PATH=/usr/bin:/bin:/usr/sbin:/sbin" in text
    script.write_text(text.replace("export PATH=/usr/bin:/bin:/usr/sbin:/sbin", f"export PATH={stubs}:/usr/bin:/bin:/usr/sbin:/sbin"))
    script.chmod(0o755)

    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "TMPDIR": str(tmp_path),
        "BUNDLE_ID": "example.mailgw.app",
        "ACCESS_GROUP": "example.mailgw.approver",
        "TEAM_ID": "AAAAAAAAAA",
        "SIGN_ID": "-",
    }
    res = subprocess.run(["/bin/sh", str(script), str(tmp_path / "Out.app")], env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode == 42, res.stderr
    assert f"{arch}-apple-macos14.0" in swiftc_args.read_text().splitlines()


@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_renew_detects_arch_and_preserves_xcode_log_0600_on_failure(tmp_path, arch):
    home = tmp_path / "home"
    home.mkdir()
    base = tmp_path / "base"
    (base / "src/app/profile/Profilo.xcodeproj").mkdir(parents=True)
    (base / "conf").write_text("TEAM_ID=AAAAAAAAAA\nSIGN_ID=" + "A" * 40 + "\n")

    stubs = tmp_path / "bin"
    stubs.mkdir()
    xcode_args = tmp_path / "xcode_args"
    stub_defs = {
        "stat": "echo 0",
        "pgrep": "exit 1",
        "uname": f"echo {arch}",
        "xcodebuild": (
            f"printf '%s\\n' \"$@\" > '{xcode_args}'\n"
            "echo 'xcodebuild: error: Account scaduto'\n"
            "echo 'dettaglio riga 2'\n"
            "exit 65"
        ),
    }
    for name, body in stub_defs.items():
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)

    renew = base / "Rinnova.command"
    text = (ROOT / "app/renew.sh").read_text()
    text = text.replace('BASE="/Library/Application Support/mailgw-app"', f'BASE="{base}"')
    renew.write_text(text)
    renew.chmod(0o755)

    env = {"HOME": str(home), "PATH": f"{stubs}:/usr/bin:/bin:/usr/sbin:/sbin"}
    res = subprocess.run(["/bin/sh", str(renew), "--pulito"], env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode != 0
    assert f"platform=macOS,arch={arch}" in xcode_args.read_text().splitlines()
    saved_log = home / "Library/Logs/mailgw-renew.log"
    assert saved_log.is_file()
    assert os.stat(saved_log).st_mode & 0o777 == 0o600
    assert "Account scaduto" in saved_log.read_text()
    assert str(saved_log) in res.stderr


def _fake_v2_cross_platform(box: Path, *, healthy: bool, plist_differs: bool):
    """Simulazione cross-platform di upgrade.sh con osacompile e launchctl simulati."""
    base, stubs = box / "base", box / "bin"
    for d in ("app/mailgw", "etc", "secrets", "python/bin", "../bin", "../run"):
        (base / d).mkdir(parents=True, exist_ok=True)
    os.chmod(base / "secrets", 0o700)
    (base / "app/mailgw/vecchio").write_text("v2")
    (base / "python/bin/python3").symlink_to(sys.executable)
    cfg = {
        "socket_path": str(box / "run/s"),
        "socket_gid": 20,
        "allowed_uids": [501],
        "secrets_dir": str(base / "secrets"),
        "accounts": {},
    }
    (base / "etc/config.json").write_text(json.dumps(cfg))
    orig_plist = b"<plist>OLD</plist>\n" if plist_differs else (DEPLOY / "it.mailgw.plist").read_bytes()
    (box / "it.mailgw.plist").write_bytes(orig_plist)
    (box / "log").write_text("")
    launchctl_log = box / "launchctl.log"

    sock = (
        f"{sys.executable} -c 'import socket,os\np=\"{box}/run/s\"\n"
        "os.path.exists(p) or socket.socket(socket.AF_UNIX).bind(p)'"
    )
    start_cmd = (
        f"{sock}\ntouch '{base}/state/mailgw.pid'"
        if healthy
        else f"[ -e '{base}/app/mailgw/vecchio' ] || exit 1\n{sock}"
    )
    scripts = {
        "id": "echo 0",
        "stat": 'case "$2" in %u) echo 0;; *) case "$3" in *secrets) echo "_mailgw 700";; *) echo "root 644";; esac;; esac',
        "sudo": 'shift 2; exec "$@"',
        "chown": "exit 0",
        "install": 'a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; exec /usr/bin/install "${a[@]}"',
        "osacompile": 'mkdir -p "$2"',
        "launchctl": (
            f'printf "%s\\n" "$*" >> "{launchctl_log}"\n'
            'case "$1" in\n'
            '  print) echo "state = running";;\n'
            '  bootout) exit 0;;\n'
            f'  bootstrap|kickstart) {start_cmd};;\n'
            'esac'
        ),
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
        ("/usr/bin/osacompile", f"{stubs}/osacompile"),
        ("from mailgw import config\nconfig.load", "from mailgw import config\nconfig.require_root_owned = lambda p: None\nconfig.load"),
    ):
        assert old in text, old
        text = text.replace(old, new)
    (box / "upgrade.sh").write_text(text)
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    manifest = subprocess.run(["/bin/bash", str(DEPLOY / "manifest.sh")], capture_output=True, check=True).stdout
    digest = hashlib.sha256(manifest).hexdigest()

    def run():
        return subprocess.run(
            ["/bin/bash", str(box / "upgrade.sh"), "--esegui", str(ROOT), digest],
            capture_output=True,
            text=True,
            timeout=60,
        )

    return base, orig_plist, launchctl_log, run


@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_applies_modified_plist_with_bootout_and_bootstrap(box):
    base, orig_plist, launchctl_log, run = _fake_v2_cross_platform(box, healthy=True, plist_differs=True)
    res = run()
    assert res.returncode == 0, res.stderr
    assert (box / "it.mailgw.plist").read_bytes() == (DEPLOY / "it.mailgw.plist").read_bytes()
    assert (box / "it.mailgw.plist").read_bytes() != orig_plist
    calls = launchctl_log.read_text().splitlines()
    assert any(c.startswith("bootout system/it.mailgw") for c in calls), calls
    assert any(c.startswith(f"bootstrap system {box}/it.mailgw.plist") for c in calls), calls


@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_rolls_back_modified_plist_on_failed_restart(box):
    base, orig_plist, launchctl_log, run = _fake_v2_cross_platform(box, healthy=False, plist_differs=True)
    res = run()
    assert res.returncode != 0 and "ripristino" in res.stderr, res.stderr
    assert "RIPRISTINO FALLITO" not in res.stderr
    assert (box / "it.mailgw.plist").read_bytes() == orig_plist
    assert (base / "app/mailgw/vecchio").exists()
    calls = launchctl_log.read_text().splitlines()
    assert sum(1 for c in calls if c.startswith("bootstrap system ")) == 2, calls


@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_one_user_rotates_backup_and_restores_plist_and_setup_app(box):
    base = box / "base"
    backup = box / "backup"
    plist = box / "it.mailgw.plist"
    stubs = box / "bin"
    launchctl_log = box / "launchctl.log"

    for d in ("app", "etc", "state", "Configura Mail Gateway.app"):
        (base / d).mkdir(parents=True, exist_ok=True)
    stubs.mkdir(parents=True, exist_ok=True)
    (base / "app/version").write_text("v1")
    (base / "etc/config.json").write_text('{"v": 1}')
    (base / "Configura Mail Gateway.app/marker").write_text("app-v1")
    plist.write_text("plist-v1\n")

    # Fake upgrade.sh that bumps app, config, plist, and Configura Mail Gateway.app
    fake_upgrade = box / "upgrade.sh"
    fake_upgrade.write_text(
        "#!/bin/bash\n"
        f'v=$(cat "{base}/app/version")\n'
        'if [ "$v" = v1 ]; then\n'
        f'  echo v2 > "{base}/app/version"\n'
        f'  echo \'{{"v": 2}}\' > "{base}/etc/config.json"\n'
        f'  echo app-v2 > "{base}/Configura Mail Gateway.app/marker"\n'
        f'  echo plist-v2 > "{plist}"\n'
        'else\n'
        f'  echo v3 > "{base}/app/version"\n'
        f'  echo \'{{"v": 3}}\' > "{base}/etc/config.json"\n'
        f'  echo app-v3 > "{base}/Configura Mail Gateway.app/marker"\n'
        f'  echo plist-v3 > "{plist}"\n'
        'fi\n'
    )
    fake_upgrade.chmod(0o755)

    stub_defs = {
        "id": "echo 0",
        "stat": "echo 0",
        "sudo": 'shift 2; exec "$@"',
        "install": 'a=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) a+=("$1"); shift;; esac; done; exec /usr/bin/install "${a[@]}"',
        "launchctl": (
            f'printf "%s\\n" "$*" >> "{launchctl_log}"\n'
            'case "$1" in print) echo "state = running";; *) exit 0;; esac'
        ),
        "sleep": "exit 0",
    }
    for name, body in stub_defs.items():
        (stubs / name).write_text(f"#!/bin/bash\n{body}\n")
        (stubs / name).chmod(0o755)

    text = (DEPLOY / "one-user.sh").read_text()
    for old, new in (
        ("export PATH=", f"export PATH={stubs}:"),
        ('BASE="/Library/Application Support/mailgw"', f'BASE="{base}"'),
        ("PLIST=/Library/LaunchDaemons/it.mailgw.plist", f"PLIST={plist}"),
        ("BACKUP=/var/root/mailgw-backup", f"BACKUP={backup}"),
        ("/var/root/mailgw-backup-new", f"{box}/backup-new"),
    ):
        assert old in text, old
        text = text.replace(old, new)
    one_user = box / "one-user.sh"
    one_user.write_text(text)
    one_user.chmod(0o755)

    # First aggiorna: backs up v1, upgrades to v2
    r1 = subprocess.run(["/bin/bash", str(one_user), "aggiorna", str(ROOT), "0" * 64], capture_output=True, text=True, timeout=30)
    assert r1.returncode == 0, r1.stderr
    assert (backup / "app/version").read_text().strip() == "v1"
    assert (backup / "Configura Mail Gateway.app/marker").read_text().strip() == "app-v1"
    assert (backup / "it.mailgw.plist").read_text().strip() == "plist-v1"

    # Second aggiorna: rotates backup to v2, upgrades to v3
    r2 = subprocess.run(["/bin/bash", str(one_user), "aggiorna", str(ROOT), "0" * 64], capture_output=True, text=True, timeout=30)
    assert r2.returncode == 0, r2.stderr
    assert (backup / "app/version").read_text().strip() == "v2"
    assert (backup / "Configura Mail Gateway.app/marker").read_text().strip() == "app-v2"
    assert (backup / "it.mailgw.plist").read_text().strip() == "plist-v2"
    assert (base / "app/version").read_text().strip() == "v3"

    # Ripristina: restores v2 including Configura Mail Gateway.app and it.mailgw.plist
    r3 = subprocess.run(["/bin/bash", str(one_user), "ripristina"], capture_output=True, text=True, timeout=30)
    assert r3.returncode == 0, r3.stderr
    assert (base / "app/version").read_text().strip() == "v2"
    assert (base / "etc/config.json").read_text().strip() == '{"v": 2}'
    assert (base / "Configura Mail Gateway.app/marker").read_text().strip() == "app-v2"
    assert plist.read_text().strip() == "plist-v2"
    calls = launchctl_log.read_text().splitlines()
    assert any(c.startswith("bootout system/it.mailgw") for c in calls), calls
    assert any(c.startswith(f"bootstrap system {plist}") for c in calls), calls


@pytest.mark.skipif(os.geteuid() == 0, reason="il percorso di prova rifiuta root")
def test_setup_ui_failure_outputs_sanitized_summary_and_keeps_0600_log(tmp_path):
    base = tmp_path / "base"
    for d in ("etc", "state", "app/mailgw"):
        (base / d).mkdir(parents=True, mode=0o700)
    (base / "etc/config.json").write_text("{}")
    log_file = base / "setup.log"
    log_file.write_text("vecchia riga precedente\n")
    os.chmod(log_file, 0o600)

    # Simulated setup_ui that fails on startup and logs a URL and tokens to stderr
    (base / "app/mailgw/__init__.py").write_text("")
    (base / "app/mailgw/setup_ui.py").write_text(
        "import sys\n"
        "def main(argv):\n"
        "    print('ConfigError: porta occupata su http://127.0.0.1:8765/?token=SUPER_SECRET_TOKEN_1234567890', file=sys.stderr)\n"
        "    print('dettaglio token=ALTRO_SEGRETO_999999', file=sys.stderr)\n"
        "    return 1\n"
    )
    opener = tmp_path / "open.sh"
    opener.write_text("#!/bin/sh\nexit 0\n")
    opener.chmod(0o755)

    env = {
        "MAILGW_TEST_ROOT": str(base),
        "MAILGW_TEST_PY": sys.executable,
        "MAILGW_TEST_OPEN": str(opener),
    }
    res = subprocess.run(["/bin/bash", str(DEPLOY / "setup-ui.sh")], env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode != 0
    assert "la pagina non è partita" in res.stderr
    assert "ConfigError: porta occupata" in res.stderr
    assert "sudo tail -n 50" in res.stderr
    assert "SUPER_SECRET_TOKEN_1234567890" not in res.stderr
    assert "ALTRO_SEGRETO_999999" not in res.stderr
    assert "http://127.0.0.1:8765" not in res.stderr
    assert "vecchia riga precedente" not in res.stderr
    assert os.stat(log_file).st_mode & 0o777 == 0o600


