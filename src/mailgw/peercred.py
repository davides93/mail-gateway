"""UID del processo all'altro capo di un socket Unix (macOS, LOCAL_PEERCRED)."""

import socket
import struct
import sys

_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001
# struct xucred { u_int version; uid_t uid; short ngroups; gid_t groups[16]; }
_XUCRED = struct.Struct("@IIh16I")


def peer_uid(sock: socket.socket) -> int:
    """Restituisce l'UID del peer. Fallisce chiuso (OSError) se non verificabile."""
    if sys.platform != "darwin":
        raise OSError("verifica del peer supportata solo su macOS")
    raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, _XUCRED.size)
    if len(raw) != _XUCRED.size:
        raise OSError("xucred di dimensione inattesa")
    version, uid, *_ = _XUCRED.unpack(raw)
    if version != 0:
        raise OSError("versione xucred inattesa")
    return uid
