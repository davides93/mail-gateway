"""Verifica di firme ECDSA P-256/SHA-256 con /usr/bin/openssl (nessuna crittografia nostra)."""

from __future__ import annotations

import base64
import ctypes
import errno
import json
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
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + "\n".join(lines)
        + "\n-----END PUBLIC KEY-----\n"
    ).encode()


def pem_to_der(pem: bytes) -> bytes:
    lines = pem.decode("ascii", "replace").strip().splitlines()
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN PUBLIC KEY-----"
        or lines[-1] != "-----END PUBLIC KEY-----"
    ):
        raise KeyError_("PEM non valido")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        raise KeyError_("PEM non valido") from None
    der_to_pem(der)
    return der


_ACL_TYPE_EXTENDED = 0x00000100


def acl_allows(path: str) -> bool:
    """Vero se la ACL di macOS concede qualcosa a qualcuno (le sole voci `deny` vanno bene)."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_link_np.restype = libc.acl_to_text.restype = ctypes.c_void_p
    libc.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
    libc.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = libc.acl_get_link_np(os.fsencode(path), _ACL_TYPE_EXTENDED)
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            return False
        raise OSError(ctypes.get_errno(), "ACL non leggibile")
    try:
        text = libc.acl_to_text(acl, None)
        if not text:
            raise OSError("ACL non leggibile")
        try:
            lines = ctypes.string_at(text).decode("utf-8", "replace").splitlines()
        finally:
            libc.acl_free(text)
    finally:
        libc.acl_free(acl)
    # formato: tipo:uuid:nome:id:allow|deny[,flag]:permessi
    return any(
        not line.startswith("!#")
        and line.split(":")[4:5] != []
        and line.split(":")[4].split(",")[0] != "deny"
        for line in lines
        if line
    )


def check_trusted(path: str, owner_uid: int) -> None:
    """File e cartelle sopra di lui: niente symlink, proprietario fidato, non scrivibili da altri,
    né per permessi POSIX né per ACL."""
    if os.path.realpath(path) != os.path.abspath(path):
        raise KeyError_("il percorso attraversa un symlink")
    info = os.lstat(path)
    if info.st_uid != owner_uid:
        raise KeyError_("proprietario inatteso")
    current = path
    while True:
        info = os.lstat(current)
        sticky_dir = (
            stat.S_ISDIR(info.st_mode)
            and info.st_mode & stat.S_ISVTX
            and current != path
        )
        if info.st_uid not in (0, owner_uid):
            raise KeyError_("cartella di un altro utente nel percorso")
        if info.st_mode & 0o022 and not sticky_dir:
            raise KeyError_("percorso scrivibile da gruppo o altri")
        if acl_allows(current):
            raise KeyError_("una ACL concede permessi sul percorso")
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def load_keys(path: str, owner_uid: int = 0) -> tuple[bytes, bytes]:
    """(PEM approvazione, PEM canale). `owner_uid` diverso da 0 serve solo a test e demo."""
    try:
        check_trusted(path, owner_uid)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            data = json.loads(handle.read(2048))
        approval, channel = (
            base64.b64decode(data[k], validate=True) for k in ("approval", "channel")
        )
    except (OSError, ValueError, KeyError, TypeError):
        raise KeyError_("chiavi non registrate o file non valido") from None
    if approval == channel:
        raise KeyError_("le due chiavi devono essere diverse")
    return der_to_pem(approval), der_to_pem(channel)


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
                input=message,
                capture_output=True,
                timeout=5,
                env={},
                cwd=work,
                check=False,
            )
        return done.returncode == 0 and done.stdout.strip() == b"Verified OK"
    except (OSError, subprocess.SubprocessError):
        return False
