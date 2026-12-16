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
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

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
        "esac"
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
            (
                "PLIST=/Library/LaunchDaemons/it.mailgw.plist",
                f"PLIST={box}/it.mailgw.plist",
            ),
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
            (
                "PLIST=/Library/LaunchDaemons/it.mailgw.plist",
                f"PLIST={box}/it.mailgw.plist",
            ),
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
            args = [
                "/bin/bash",
                str(target),
                "--esegui",
                str(src),
                digest,
                str(box / "python.tar.gz"),
                "0" * 64,
                "501",
            ]
        else:
            args = ["/bin/bash", str(target), "--esegui", str(src), digest]
        return subprocess.run(
            args, capture_output=True, text=True, timeout=30, check=False
        )

    return run


def _copy_project(dst: Path) -> Path:
    shutil.copytree(ROOT / "src/mailgw", dst / "src/mailgw")
    shutil.copytree(DEPLOY, dst / "deploy")
    return dst


def test_manifest_digest_parity_and_no_duplicate_pipeline():
    default_out = subprocess.run(
        ["/bin/bash", str(DEPLOY / "manifest.sh")], capture_output=True, check=True
    ).stdout
    explicit_out = subprocess.run(
        ["/bin/bash", str(DEPLOY / "manifest.sh"), str(ROOT)],
        capture_output=True,
        check=True,
    ).stdout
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
    res = subprocess.run(
        ["/bin/bash", str(DEPLOY / "manifest.sh"), str(proj)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode != 0
    assert "nome di file non ammesso" in res.stderr


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_installers_invoke_sibling_manifest_and_verify_digest(box, script):
    src = _copy_project(box / "src")
    poison_marker = box / "poisoned"
    (src / "deploy/manifest.sh").write_text(
        f"#!/bin/bash\ntouch '{poison_marker}'\nexit 99\n"
    )
    (src / "deploy/manifest.sh").chmod(0o755)

    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    run = _prepare_installer(box, script)

    manifest = subprocess.run(
        ["/bin/bash", str(DEPLOY / "manifest.sh"), str(src)],
        capture_output=True,
        check=True,
    ).stdout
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
    (box / "manifest.sh").write_text(
        f"#!/bin/bash\nprintf '%s' \"$1\" > '{spy_arg}'\necho spy\n"
    )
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
        "import socket\nsocket.getfqdn = lambda name='': 'localhost'\n"
    )
    (base / "etc/config.json").write_text(
        json.dumps(
            {
                "socket_path": "/x/s",
                "allowed_uids": [501],
                "secrets_dir": str(base / "secrets"),
                "accounts_file": str(base / "state/accounts.json"),
                "accounts": {},
            }
        )
    )
    opener = tmp_path / "open.sh"
    opener.write_text(
        f'#!/bin/sh\necho "$#" > {tmp_path}/argc\ncat > {tmp_path}/stdin\n'
    )
    opener.chmod(0o755)
    env = {
        "MAILGW_TEST_ROOT": str(base),
        "MAILGW_TEST_PY": sys.executable,
        "MAILGW_TEST_OPEN": str(opener),
    }
    run = subprocess.run(
        ["/bin/bash", str(DEPLOY / "setup-ui.sh")],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    log = base / "setup.log"
    assert run.returncode == 0, run.stderr + (log.read_text() if log.exists() else "")
    line = (tmp_path / "stdin").read_text()
    url = re.fullmatch(
        r'open location "(http://127\.0\.0\.1:\d+/\?token=([A-Za-z0-9_-]+))"\n', line
    )
    assert url and (tmp_path / "argc").read_text() == "0\n"
    token = url.group(2)
    assert token not in run.stdout + run.stderr
    assert not any(
        token in p.read_text(errors="ignore") for p in base.rglob("*") if p.is_file()
    )
    # il server è ancora vivo dopo l'uscita del launcher: si apre la pagina e la si chiude
    web = build_opener(HTTPCookieProcessor())
    page = web.open(url.group(1), timeout=5)
    body = page.read().decode()
    assert page.headers["Referrer-Policy"] == "same-origin"
    assert (
        "https://login.live.com http://localhost:"
        in page.headers["Content-Security-Policy"]
    )
    csrf = re.search(r"name='csrf' value='([^']+)'", body).group(1)
    origin = url.group(1).split("/?")[0]
    reply = web.open(
        Request(
            origin + "/quit",
            data=urlencode({"csrf": csrf}).encode(),
            headers={"Origin": origin},
        ),
        timeout=5,
    )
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
    cfg = {
        "socket_path": str(box / "run/s"),
        "socket_gid": 20,
        "allowed_uids": [501],
        "secrets_dir": str(base / "secrets"),
        "accounts": {},
    }
    (base / "etc/config.json").write_text(json.dumps(cfg))
    (box / "it.mailgw.plist").write_bytes((DEPLOY / "it.mailgw.plist").read_bytes())
    sock = (
        f'{sys.executable} -c \'import socket,os\np="{box}/run/s"\n'
        "os.path.exists(p) or socket.socket(socket.AF_UNIX).bind(p)'"
    )
    # guasto simulato: parte solo il codice vecchio
    kick = (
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
        (
            "PLIST=/Library/LaunchDaemons/it.mailgw.plist",
            f"PLIST={box}/it.mailgw.plist",
        ),
        ('APP="$BASE/Configura Mail Gateway.app"', f'APP="{box}/Configura.app"'),
        ("/var/root/mailgw-stage", f"{box}/stage"),
        ("/var/log/mailgw.log", f"{box}/log"),
        (
            "from mailgw import config\nconfig.load",
            "from mailgw import config\nconfig.require_root_owned = lambda p: None\nconfig.load",
        ),
    ):
        assert old in text, old
        text = text.replace(old, new)
    (box / "upgrade.sh").write_text(text)
    shutil.copy2(DEPLOY / "manifest.sh", box / "manifest.sh")
    (box / "manifest.sh").chmod(0o755)
    manifest = subprocess.run(
        ["/bin/bash", str(DEPLOY / "manifest.sh")], capture_output=True, check=True
    ).stdout
    digest = hashlib.sha256(manifest).hexdigest()

    def run():
        return subprocess.run(
            ["/bin/bash", str(box / "upgrade.sh"), "--esegui", str(ROOT), digest],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    return base, cfg, run


@pytest.fixture
def box():
    with tempfile.TemporaryDirectory(
        prefix="mgw", dir="/tmp"
    ) as d:  # percorso corto per il socket
        yield Path(d)


@pytest.mark.macos
@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_dry_run_reuses_google_app_and_is_repeatable(box):
    base, _cfg, run = _fake_v2(box, healthy=True)
    for _ in range(2):
        result = run()
        assert result.returncode == 0, result.stderr
    secrets = base / "secrets"
    assert (secrets / "google-client-id").read_text() == "FINTO-id"
    assert (secrets / "google-client-secret").read_text() == "FINTO-secret"
    assert (secrets / "gmail1-id").exists()
    new = json.loads((base / "etc/config.json").read_text())
    assert (
        new["accounts_file"] == f"{base}/state/accounts.json"
        and "google" in new["providers"]
    )
    assert json.loads((base / "state/accounts.json").read_text()) == {"accounts": {}}
    assert (
        os.access(base / "app/setup-ui.sh", os.X_OK)
        and not (base / "app.prev").exists()
    )
    assert (
        box / "Configura.app"
    ).is_dir() and "FINTO" not in result.stdout + result.stderr


@pytest.mark.macos
@pytest.mark.skipif(os.geteuid() == 0, reason="simulazione senza privilegi")
def test_upgrade_dry_run_restores_previous_install_if_service_fails(box):
    base, cfg, run = _fake_v2(box, healthy=False)
    result = run()
    assert result.returncode != 0 and "ripristino" in result.stderr, result.stderr
    assert (
        base / "app/mailgw/vecchio"
    ).exists() and "RIPRISTINO FALLITO" not in result.stderr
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
    run = subprocess.run(
        ["/bin/bash", str(script)],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": "/nonexistent"},
        cwd="/",
        timeout=30,
        check=False,
    )
    assert run.returncode == 2 and run.stderr.startswith("uso: register-key.sh"), (
        run.stderr
    )
    for installer in ("install.sh", "upgrade.sh"):
        assert "/register-key.sh" in (DEPLOY / installer).read_text()


@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_installers_place_setup_app_inside_root_owned_base(script):
    text = (DEPLOY / script).read_text()
    assert 'APP="$BASE/Configura Mail Gateway.app"' in text
    assert not re.search(r'^\s*APP="/Applications/', text, re.MULTILINE)
    assert not re.search(
        r"(?:osacompile|cp|mv|install)\b[^\n]*/Applications/[^\n]*\.app", text
    )
    assert 'osacompile -o "$STAGE/setup.app"' in text
    assert 'chown -R root:wheel "$STAGE/setup.app"' in text
    assert 'chmod -R go-w "$STAGE/setup.app"' in text
    assert 'mv "$STAGE/setup.app" "$APP"' in text
