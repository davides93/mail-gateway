"""Registra la chiave pubblica dell'approvatore. Da eseguire come root, una volta sola.

La chiave arriva come ARGOMENTO (base64 del DER), non come file: un altro processo non può
sostituirla dopo che l'amministratore ha autorizzato il comando.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import sys

from verify import KeyError_, check_trusted, der_to_pem

KEY_PATH = "/Library/Application Support/mailgw-spike/etc/approver.pem"


def register(der_b64: str, path: str = KEY_PATH, required_uid: int = 0) -> str:
    if os.geteuid() != required_uid:
        raise KeyError_("serve l'autorizzazione di amministratore")
    try:
        der = base64.b64decode(der_b64, validate=True)
    except ValueError:
        raise KeyError_("argomento non valido") from None
    pem = der_to_pem(der)
    folder = os.path.dirname(path)
    check_trusted(folder, required_uid)
    draft = os.path.join(folder, ".approver-" + secrets.token_hex(8))
    fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(pem)
        os.link(draft, path)  # atomico e fallisce se una chiave esiste già: mai sovrascrivere
    except FileExistsError:
        raise KeyError_("una chiave è già registrata") from None
    finally:
        os.unlink(draft)
    return hashlib.sha256(der).hexdigest()


def main(argv) -> int:
    if len(argv) != 2:
        print("uso: register-key BASE64_DER", file=sys.stderr)
        return 2
    try:
        print("impronta registrata:", register(argv[1]))
    except (KeyError_, OSError) as exc:
        print("rifiutato:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
