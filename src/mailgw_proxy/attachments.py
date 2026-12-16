"""Unico punto del sistema che scrive un file: radice fissata all'avvio del proxy."""

import contextlib
import ctypes
import errno
import hashlib
import os
import stat
import time
import unicodedata

from mailgw.errors import GatewayError

SUBDIR = "mail-attachments"
MAX_NAME_BYTES = 120
BLOCKED_SUFFIX = ".bloccato"
# Estensioni che un doppio clic può eseguire, installare o usare per aprire indirizzi.
ACTIVE = frozenset(
    """app applescript command dmg fileloc inetloc jar mobileconfig mpkg pkg
    prefpane scpt sh terminal tool url webloc workflow""".split()
)
QUARANTINE = b"com.apple.quarantine"


def _quarantine(fd: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    value = f"0081;{int(time.time()):08x};mailgw;".encode()
    # int fsetxattr(fd, name, value, size, position, options) su macOS
    if libc.fsetxattr(fd, QUARANTINE, value, ctypes.c_size_t(len(value)), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "quarantena non impostata")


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


def _open_dir(path: str, dir_fd: int | None = None) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        os.close(fd)
        raise OSError("cartella non sicura")
    return fd


class AttachmentStore:
    def __init__(self, root: str | None, max_bytes: int):
        self._root = root
        self.max_bytes = max_bytes

    def _directory(self) -> int:
        # Nessun ripiego su cwd, home o /tmp.
        if not self._root or not os.path.isabs(self._root):
            raise GatewayError("ATTACHMENTS_DISABLED")
        try:
            root_fd = _open_dir(self._root)
            try:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(SUBDIR, 0o700, dir_fd=root_fd)
                return _open_dir(SUBDIR, root_fd)
            finally:
                os.close(root_fd)
        except OSError:
            raise GatewayError("ATTACHMENTS_DISABLED") from None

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
                if exc.errno in (errno.EEXIST, errno.ELOOP):
                    raise GatewayError(
                        "FILE_EXISTS"
                    ) from None  # mai sovrascrivere né seguire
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
