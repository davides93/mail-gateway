"""Registra le due chiavi pubbliche dell'app. Da eseguire come root, una volta sola.

Le chiavi arrivano come ARGOMENTI (base64 del DER), non come file: nessuno può sostituirle dopo
l'autorizzazione. Prima di scrivere, l'utente deve ricopiare l'impronta che vede nella finestra
dell'app: qui NON viene stampata, altrimenti basterebbe copiarla dal terminale.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys

from .verify import KeyError_, check_trusted, der_to_pem


def default_key_path(platform: str | None = None) -> str:
    plat = sys.platform if platform is None else platform
    if plat.startswith("linux"):
        return "/etc/mailgw/keys.json"
    return "/Library/Application Support/mailgw/etc/keys.json"


KEY_PATH = default_key_path()
TYPED = 16  # caratteri esadecimali (64 bit)


def fingerprint(approval: bytes, channel: bytes) -> str:
    return hashlib.sha256(approval + channel).hexdigest()


def ask_terminal() -> str:
    with open("/dev/tty", "r+") as tty:
        tty.write(
            f"Scrivi i primi {TYPED} caratteri dell'impronta mostrata nella finestra dell'app: "
        )
        tty.flush()
        return tty.readline()


def register(
    approval_b64: str,
    channel_b64: str,
    ask=ask_terminal,
    path: str = KEY_PATH,
    required_uid: int = 0,
) -> str:
    if os.geteuid() != required_uid:
        raise KeyError_("serve l'autorizzazione di amministratore")
    try:
        approval, channel = (
            base64.b64decode(v, validate=True) for v in (approval_b64, channel_b64)
        )
    except ValueError:
        raise KeyError_("argomento non valido") from None
    der_to_pem(approval), der_to_pem(channel)
    if approval == channel:
        raise KeyError_("le due chiavi devono essere diverse")
    folder = os.path.dirname(path)
    check_trusted(folder, required_uid)
    if os.path.lexists(path):
        raise KeyError_(
            "le chiavi sono già registrate (o c'è un symlink al loro posto)"
        )
    expected = fingerprint(approval, channel)
    if ask().strip().replace(" ", "").lower() != expected[:TYPED]:
        raise KeyError_("impronta diversa: non registro nulla")
    content = json.dumps({"approval": approval_b64, "channel": channel_b64}).encode()
    draft = os.path.join(folder, ".keys-" + secrets.token_hex(8))
    fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(content)
        os.link(draft, path)  # atomico e fallisce se esiste già: mai sovrascrivere
    except FileExistsError:
        raise KeyError_("le chiavi sono già registrate") from None
    finally:
        os.unlink(draft)
    return expected


def main(argv) -> int:
    if len(argv) != 3:
        print("uso: register-key.sh BASE64_APPROVAZIONE BASE64_CANALE", file=sys.stderr)
        return 2
    try:
        check_trusted(
            os.path.realpath(sys.executable), 0
        )  # l'interprete deve essere di root
        print("impronta registrata:", register(argv[1], argv[2]))
    except (KeyError_, OSError) as exc:
        print("rifiutato:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
