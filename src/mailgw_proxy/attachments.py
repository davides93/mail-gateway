"""Unico punto del sistema che scrive un file: radice fissata all'avvio del proxy."""

import contextlib
import ctypes
import errno
import hashlib
import os
import stat
import sys
import time
import unicodedata

from mailgw.errors import GatewayError

SUBDIR = "mail-attachments"
MAX_NAME_BYTES = 120
BLOCKED_SUFFIX = ".bloccato"
# Estensioni che un doppio clic può eseguire, installare o usare per aprire indirizzi.
ACTIVE = frozenset(
    {
        "app",
        "appimage",
        "applescript",
        "command",
        "deb",
        "desktop",
        "dmg",
        "fileloc",
        "inetloc",
        "jar",
        "mobileconfig",
        "mpkg",
        "pkg",
        "prefpane",
        "rpm",
        "run",
        "scpt",
        "sh",
        "terminal",
        "tool",
        "url",
        "webloc",
        "workflow",
    }
)
QUARANTINE = b"com.apple.quarantine"
LINUX_QUARANTINE = "user.xdg.origin.url"
LINUX_QUARANTINE_VALUE = b"mailgw://attachment"
_XATTR_UNSUPPORTED_ERRNOS = frozenset((errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS))


def _quarantine(fd: int) -> None:
    if sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        value = f"0081;{int(time.time()):08x};mailgw;".encode()
        # int fsetxattr(fd, name, value, size, position, options) su macOS
        if (
            libc.fsetxattr(fd, QUARANTINE, value, ctypes.c_size_t(len(value)), 0, 0)
            != 0
        ):
            raise OSError(ctypes.get_errno(), "quarantena non impostata")
        return
    if sys.platform.startswith("linux"):
        try:
            os.setxattr(fd, LINUX_QUARANTINE, LINUX_QUARANTINE_VALUE)
        except OSError as exc:
            if exc.errno in _XATTR_UNSUPPORTED_ERRNOS:
                return
            raise
        return
    raise OSError(errno.ENOSYS, "quarantena non supportata su questa piattaforma")


def safe_name(name: str) -> str:
    name = unicodedata.normalize("NFC", name).replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(
        c if c.isalnum() or c in "._- " else "_"
        for c in name
        if unicodedata.category(c)[0] != "C"
    )
    name = name.lstrip(". ").rstrip(". ")
    stem, ext = os.path.splitext(name)
    ext = ext if len(ext.encode()) <= 20 else ""
    while len((stem + ext).encode()) > MAX_NAME_BYTES - 9 - len(
        BLOCKED_SUFFIX
    ):  # "xxxxxxxx-"
        stem = stem[:-1]
    name = stem + ext if stem else "allegato" + ext
    return name + BLOCKED_SUFFIX if ext[1:].lower() in ACTIVE else name


class _UnsafeDirError(OSError):
    """Cartella allegati con proprietario o permessi non sicuri."""


def _open_dir(path: str, dir_fd: int | None = None) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        os.close(fd)
        raise _UnsafeDirError("cartella non sicura")
    return fd


class AttachmentStore:
    def __init__(self, root: str | None, max_bytes: int):
        self._root = root
        self.max_bytes = max_bytes

    def _open_root_and_subdir(self, *, create: bool) -> int | None:
        # Nessun ripiego su cwd, home o /tmp.
        if not self._root:
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "cartella allegati non configurata: imposta --attachments-root",
            )
        if not os.path.isabs(self._root):
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "cartella allegati non valida: usa un percorso assoluto per --attachments-root",
            )
        try:
            root_fd = _open_dir(self._root)
            try:
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(SUBDIR, 0o700, dir_fd=root_fd)
                    return _open_dir(SUBDIR, root_fd)
                try:
                    subdir_fd = _open_dir(SUBDIR, root_fd)
                except FileNotFoundError:
                    return None
                os.close(subdir_fd)
                return None
            finally:
                os.close(root_fd)
        except _UnsafeDirError:
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "cartella allegati non sicura: deve appartenere al tuo utente con permessi 0700",
            ) from None
        except FileNotFoundError:
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "cartella allegati inesistente: crea la cartella prima di avviare il proxy",
            ) from None
        except PermissionError:
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "accesso negato alla cartella allegati: verifica proprietario e permessi 0700",
            ) from None
        except NotADirectoryError:
            raise GatewayError(
                "ATTACHMENTS_DISABLED",
                "cartella allegati non sicura: il percorso deve essere una cartella reale, non un collegamento",
            ) from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise GatewayError(
                    "ATTACHMENTS_DISABLED",
                    "cartella allegati non sicura: il percorso deve essere una cartella reale, non un collegamento",
                ) from None
            raise GatewayError("ATTACHMENTS_DISABLED") from None

    def validate_root(self) -> None:
        """Verifica radice ed eventuale sottocartella senza creare directory."""
        self._open_root_and_subdir(create=False)

    def _directory(self) -> int:
        fd = self._open_root_and_subdir(create=True)
        assert fd is not None
        return fd

    def save(self, name: str, data: bytes) -> str:
        """Restituisce il percorso relativo alla radice."""
        if len(data) > self.max_bytes:
            raise GatewayError("LIMIT_EXCEEDED")
        filename = f"{hashlib.sha256(data).hexdigest()[:8]}-{safe_name(name)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        dir_fd = self._directory()
        try:
            try:
                fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.EEXIST:
                    raise GatewayError(
                        "FILE_EXISTS",
                        "allegato già salvato nella cartella allegati: rimuovilo o rinominalo prima di salvare di nuovo",
                    ) from None  # mai sovrascrivere
                if exc.errno == errno.ELOOP:
                    raise GatewayError(
                        "FILE_EXISTS",
                        "destinazione allegato non sicura (collegamento simbolico): rimuovila prima di riprovare",
                    ) from None  # mai seguire
                raise GatewayError("INTERNAL") from None
            try:
                with os.fdopen(fd, "wb") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    _quarantine(
                        handle.fileno()
                    )  # prima dei byte: se fallisce, niente file
                    handle.write(data)
            except OSError:
                os.unlink(filename, dir_fd=dir_fd)  # solo il file appena creato
                raise GatewayError("INTERNAL") from None
            return f"{SUBDIR}/{filename}"
        finally:
            os.close(dir_fd)
