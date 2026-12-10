"""Verifica di firme ECDSA P-256/SHA-256 con /usr/bin/openssl (nessuna crittografia nostra)."""
from __future__ import annotations

import base64
import os
import stat
import subprocess
import tempfile

OPENSSL = "/usr/bin/openssl"
# SubjectPublicKeyInfo di una chiave P-256 non compressa: prefisso fisso + 64 byte di punto.
P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P256_DER_LEN = len(P256_PREFIX) + 64


class KeyError_(Exception):
    """Chiave assente, malformata o in una posizione non fidata."""


def der_to_pem(der: bytes) -> bytes:
    if len(der) != P256_DER_LEN or not der.startswith(P256_PREFIX):
        raise KeyError_("non è una chiave pubblica P-256")
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n").encode()


def pem_to_der(pem: bytes) -> bytes:
    lines = pem.decode("ascii", "replace").strip().splitlines()
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise KeyError_("PEM non valido")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        raise KeyError_("PEM non valido") from None
    der_to_pem(der)
    return der


def check_trusted(path: str, owner_uid: int) -> None:
    """File e cartelle sopra di lui: niente symlink, proprietario fidato, non scrivibili da altri.

    Limite: guarda solo i permessi POSIX, non le ACL di macOS.
    """
    if os.path.realpath(path) != os.path.abspath(path):
        raise KeyError_("il percorso attraversa un symlink")
    info = os.lstat(path)
    if info.st_uid != owner_uid:
        raise KeyError_("proprietario inatteso")
    current = path
    while True:
        info = os.lstat(current)
        sticky_dir = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX and current != path
        if info.st_uid not in (0, owner_uid):
            raise KeyError_("cartella di un altro utente nel percorso")
        if info.st_mode & 0o022 and not sticky_dir:
            raise KeyError_("percorso scrivibile da gruppo o altri")
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def load_approver_key(path: str, owner_uid: int = 0) -> bytes:
    """PEM della chiave approvata. `owner_uid` diverso da 0 serve solo ai test."""
    try:
        check_trusted(path, owner_uid)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            pem = handle.read(1024)
    except OSError:
        raise KeyError_("chiave di approvazione non registrata") from None
    pem_to_der(pem)
    return pem


def verify(pem: bytes, message: bytes, signature: bytes) -> bool:
    """Vero solo se openssl conferma. Qualunque errore è un rifiuto."""
    if not 8 <= len(signature) <= 80:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="mailgw-verify-") as work:
            key, sig = os.path.join(work, "key.pem"), os.path.join(work, "sig.der")
            for name, data in ((key, pem), (sig, signature)):
                with open(name, "wb") as handle:
                    handle.write(data)
            done = subprocess.run(
                [OPENSSL, "dgst", "-sha256", "-verify", key, "-signature", sig],
                input=message, capture_output=True, timeout=5, env={}, cwd=work)
        return done.returncode == 0 and done.stdout.strip() == b"Verified OK"
    except (OSError, subprocess.SubprocessError):
        return False
