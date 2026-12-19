"""UID del processo all'altro capo di un socket Unix (macOS LOCAL_PEERCRED, Linux SO_PEERCRED)."""

import socket
import struct
import sys

_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001
# struct xucred { u_int version; uid_t uid; short ngroups; gid_t groups[16]; }
_XUCRED = struct.Struct("@IIh16I")
# struct ucred { pid_t pid; uid_t uid; gid_t gid; }
_UCRED = struct.Struct("@iII")
_INVALID_UID = 0xFFFFFFFF


def peer_uid(sock: socket.socket) -> int:
    """Restituisce l'UID del peer. Fallisce chiuso (OSError) se non verificabile."""
    if sys.platform == "darwin":
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED.size)
        if len(raw) != _XUCRED.size:
            raise OSError("xucred di dimensione inattesa")
        version, uid, *_ = _XUCRED.unpack(raw)
        if version != 0:
            raise OSError("versione xucred inattesa")
        return uid
    if sys.platform.startswith("linux"):
        so_peercred = getattr(socket, "SO_PEERCRED", None)
        if so_peercred is None:
            raise OSError("SO_PEERCRED non disponibile")
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, _UCRED.size)
        if len(raw) != _UCRED.size:
            raise OSError("ucred di dimensione inattesa")
        _pid, uid, _gid = _UCRED.unpack(raw)
        if uid == _INVALID_UID:
            raise OSError("ucred non valido")
        return uid
    raise OSError("verifica del peer supportata solo su macOS e Linux")
