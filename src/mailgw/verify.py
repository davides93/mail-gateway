"""Verifica in-process di firme ECDSA P-256/SHA-256 via ctypes (Security.framework / libcrypto)."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import errno
import json
import os
import stat
import sys
import threading
from collections.abc import Callable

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
_acl_lock = threading.Lock()
_acl_libc: ctypes.CDLL | None = None


def _get_acl_libc() -> ctypes.CDLL:
    libc = _acl_libc
    if libc is None:
        with _acl_lock:
            libc = _acl_libc
            if libc is None:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.acl_get_link_np.restype = ctypes.c_void_p
                libc.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
                libc.acl_to_text.restype = ctypes.c_void_p
                libc.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                libc.acl_free.restype = ctypes.c_int
                libc.acl_free.argtypes = [ctypes.c_void_p]
                globals()["_acl_libc"] = libc
    return libc


def acl_allows(path: str) -> bool:
    """Vero se la ACL di macOS concede qualcosa a qualcuno (le sole voci `deny` vanno bene)."""
    if sys.platform != "darwin":
        return False
    libc = _get_acl_libc()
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


def _stat_fingerprint(
    path: str,
) -> tuple[tuple[int, int, int, int, int, int, int], ...]:
    """Impronta stat di `path` e di ogni cartella antenata fino a `/`."""
    current = os.path.abspath(path)
    entries = []
    while True:
        info = os.lstat(current)
        entries.append(
            (
                info.st_dev,
                info.st_ino,
                info.st_mtime_ns,
                info.st_ctime_ns,
                info.st_size,
                info.st_mode,
                info.st_uid,
            )
        )
        parent = os.path.dirname(current)
        if parent == current:
            return tuple(entries)
        current = parent


class KeyCache:
    """Cache thread-safe di `load_keys` validata tramite `lstat` sul file e sugli antenati."""

    def __init__(
        self, path: str | Callable[[], str | None], owner_uid: int = 0
    ) -> None:
        self._path = path
        self._owner_uid = owner_uid
        self._lock = threading.Lock()
        self._cached_path: str | None = None
        self._fingerprint: tuple | None = None
        self._keys: tuple[bytes, bytes] | None = None
        self._generation = 0

    def invalidate(self) -> None:
        with self._lock:
            self._generation += 1
            self._cached_path = None
            self._fingerprint = None
            self._keys = None

    def __call__(self) -> tuple[bytes, bytes]:
        resolved = self._path() if callable(self._path) else self._path
        if not isinstance(resolved, str) or not resolved:
            self.invalidate()
            raise KeyError_("chiavi non registrate o file non valido")
        try:
            fp = _stat_fingerprint(resolved)
        except OSError:
            self.invalidate()
            raise KeyError_("chiavi non registrate o file non valido") from None
        with self._lock:
            if (
                self._keys is not None
                and self._cached_path == resolved
                and self._fingerprint == fp
            ):
                return self._keys
            gen = self._generation
        try:
            keys = load_keys(resolved, self._owner_uid)
            after = _stat_fingerprint(resolved)
        except (KeyError_, OSError):
            self.invalidate()
            raise KeyError_("chiavi non registrate o file non valido") from None
        with self._lock:
            if self._generation == gen and after == fp:
                self._cached_path = resolved
                self._fingerprint = after
                self._keys = keys
        return keys


_crypto_lock = threading.Lock()
_crypto_backends: dict[str, tuple] = {}


def _get_darwin_backend() -> tuple:
    backend = _crypto_backends.get("darwin")
    if backend is None:
        with _crypto_lock:
            backend = _crypto_backends.get("darwin")
            if backend is None:
                cf = ctypes.CDLL(
                    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
                )
                sec = ctypes.CDLL(
                    "/System/Library/Frameworks/Security.framework/Security"
                )

                cf.CFDataCreate.restype = ctypes.c_void_p
                cf.CFDataCreate.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.c_ssize_t,
                ]
                cf.CFRelease.restype = None
                cf.CFRelease.argtypes = [ctypes.c_void_p]
                cf.CFDictionaryCreate.restype = ctypes.c_void_p
                cf.CFDictionaryCreate.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p),
                    ctypes.POINTER(ctypes.c_void_p),
                    ctypes.c_ssize_t,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                ]

                sec.SecKeyCreateWithData.restype = ctypes.c_void_p
                sec.SecKeyCreateWithData.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p),
                ]
                sec.SecKeyVerifySignature.restype = ctypes.c_uint8
                sec.SecKeyVerifySignature.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_void_p),
                ]

                k_type = ctypes.c_void_p.in_dll(sec, "kSecAttrKeyType").value
                k_ec = ctypes.c_void_p.in_dll(
                    sec, "kSecAttrKeyTypeECSECPrimeRandom"
                ).value
                k_class = ctypes.c_void_p.in_dll(sec, "kSecAttrKeyClass").value
                k_pub = ctypes.c_void_p.in_dll(sec, "kSecAttrKeyClassPublic").value
                alg = ctypes.c_void_p.in_dll(
                    sec, "kSecKeyAlgorithmECDSASignatureMessageX962SHA256"
                ).value

                key_cb = ctypes.addressof(
                    ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
                )
                val_cb = ctypes.addressof(
                    ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
                )
                keys_arr = (ctypes.c_void_p * 2)(k_type, k_class)
                vals_arr = (ctypes.c_void_p * 2)(k_ec, k_pub)
                attrs = cf.CFDictionaryCreate(
                    None, keys_arr, vals_arr, 2, key_cb, val_cb
                )
                if not attrs:
                    raise OSError("CFDictionaryCreate fallita")
                backend = (cf, sec, attrs, alg)
                _crypto_backends["darwin"] = backend
    return backend


def _verify_darwin(der: bytes, message: bytes, signature: bytes) -> bool:
    cf, sec, attrs, alg = _get_darwin_backend()
    # ANSI X9.63 uncompressed point: 0x04 || X (32B) || Y (32B)
    raw_point = der[len(P256_PREFIX) - 1 :]
    key_data = sec_key = msg_data = sig_data = None
    err = ctypes.c_void_p(None)
    try:
        key_data = cf.CFDataCreate(None, raw_point, len(raw_point))
        if not key_data:
            return False
        sec_key = sec.SecKeyCreateWithData(key_data, attrs, ctypes.byref(err))
        if not sec_key:
            return False
        msg_data = cf.CFDataCreate(None, message, len(message))
        sig_data = cf.CFDataCreate(None, signature, len(signature))
        if not msg_data or not sig_data:
            return False
        return bool(
            sec.SecKeyVerifySignature(
                sec_key, alg, msg_data, sig_data, ctypes.byref(err)
            )
        )
    finally:
        if err.value:
            cf.CFRelease(err)
        if sig_data:
            cf.CFRelease(sig_data)
        if msg_data:
            cf.CFRelease(msg_data)
        if sec_key:
            cf.CFRelease(sec_key)
        if key_data:
            cf.CFRelease(key_data)


def _get_libcrypto_backend() -> tuple:
    backend = _crypto_backends.get("libcrypto")
    if backend is None:
        with _crypto_lock:
            backend = _crypto_backends.get("libcrypto")
            if backend is None:
                candidates = [
                    ctypes.util.find_library("crypto"),
                    "libcrypto.so.3",
                    "libcrypto.so.1.1",
                    "libcrypto.so",
                ]
                lib = None
                for name in candidates:
                    if not name:
                        continue
                    try:
                        lib = ctypes.CDLL(name)
                        break
                    except OSError:
                        continue
                if lib is None:
                    raise OSError("libcrypto non trovata")

                lib.d2i_PUBKEY.restype = ctypes.c_void_p
                lib.d2i_PUBKEY.argtypes = [
                    ctypes.c_void_p,
                    ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
                    ctypes.c_long,
                ]
                lib.EVP_PKEY_free.restype = None
                lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
                lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
                lib.EVP_MD_CTX_new.argtypes = []
                lib.EVP_MD_CTX_free.restype = None
                lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_sha256.restype = ctypes.c_void_p
                lib.EVP_sha256.argtypes = []
                lib.EVP_DigestVerifyInit.restype = ctypes.c_int
                lib.EVP_DigestVerifyInit.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                ]
                lib.EVP_DigestVerify.restype = ctypes.c_int
                lib.EVP_DigestVerify.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                ]
                lib.ERR_clear_error.restype = None
                lib.ERR_clear_error.argtypes = []

                sha256 = lib.EVP_sha256()
                if not sha256:
                    raise OSError("EVP_sha256 non disponibile")
                backend = (lib, sha256)
                _crypto_backends["libcrypto"] = backend
    return backend


def _verify_libcrypto(der: bytes, message: bytes, signature: bytes) -> bool:
    lib, sha256 = _get_libcrypto_backend()
    buf = (ctypes.c_ubyte * len(der)).from_buffer_copy(der)
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    pkey = ctx = None
    try:
        pkey = lib.d2i_PUBKEY(None, ctypes.byref(ptr), len(der))
        if not pkey:
            lib.ERR_clear_error()
            return False
        ctx = lib.EVP_MD_CTX_new()
        if not ctx:
            lib.ERR_clear_error()
            return False
        if lib.EVP_DigestVerifyInit(ctx, None, sha256, None, pkey) != 1:
            lib.ERR_clear_error()
            return False
        ok = (
            lib.EVP_DigestVerify(ctx, signature, len(signature), message, len(message))
            == 1
        )
        if not ok:
            lib.ERR_clear_error()
        return ok
    finally:
        if ctx:
            lib.EVP_MD_CTX_free(ctx)
        if pkey:
            lib.EVP_PKEY_free(pkey)


def verify(pem: bytes, message: bytes, signature: bytes) -> bool:
    """Vero solo se la libreria crittografica di sistema conferma. Qualunque errore è un rifiuto."""
    if not (
        isinstance(pem, bytes)
        and isinstance(message, bytes)
        and isinstance(signature, bytes)
    ):
        return False
    if not 8 <= len(signature) <= 80:
        return False
    try:
        der = pem_to_der(pem)
        if sys.platform == "darwin":
            return _verify_darwin(der, message, signature)
        return _verify_libcrypto(der, message, signature)
    except (KeyError_, OSError, ValueError, ctypes.ArgumentError):
        return False
