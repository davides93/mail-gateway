"""Frame: lunghezza 4 byte big-endian + JSON UTF-8 (CONTRACT.md §2)."""

import socket
import struct
import time

MAX_REQUEST_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 15 * 1024 * 1024
_LENGTH = struct.Struct(">I")


def send(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(_LENGTH.pack(len(payload)) + payload)


def _exactly(sock: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("frame troppo lento")
        sock.settimeout(remaining)
        chunk = sock.recv(min(65536, size - len(data)))
        if not chunk:
            raise ConnectionError("connessione chiusa")
        data += chunk
    return bytes(data)


def receive(sock: socket.socket, limit: int, timeout: float) -> bytes:
    """ValueError se il frame dichiara più del limite (non viene letto)."""
    deadline = time.monotonic() + timeout
    previous = sock.gettimeout()
    try:
        (size,) = _LENGTH.unpack(_exactly(sock, _LENGTH.size, deadline))
        if size > limit:
            raise ValueError("frame oltre il limite")
        return _exactly(sock, size, deadline)
    finally:
        sock.settimeout(previous)
