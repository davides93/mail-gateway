"""Socket Unix del gate: frame di CONTRACT.md (4 byte big-endian + JSON), UID del peer controllato."""
from __future__ import annotations

import base64
import json
import os
import socket
import stat
import threading

from mailgw import frames
from mailgw.peercred import peer_uid

from gate import GateError

MAX_CONNECTIONS = 32
READ_TIMEOUT = 5


def handle(gate, request: dict) -> dict:
    op = request.get("op")
    if op in ("approval_list", "approval_approve", "approval_deny"):
        try:
            signature = base64.b64decode(request.get("signature", ""), validate=True)
        except (TypeError, ValueError):
            raise GateError("INVALID_ARGUMENT") from None
        if op == "approval_list":
            return {"pending": gate.app_list(request.get("ts"), request.get("salt"), signature)}
        if op == "approval_deny":
            gate.app_deny(request.get("nonce"), request.get("ts"), request.get("salt"), signature)
        else:
            gate.approve(request.get("nonce"), signature)
        return {}
    if not isinstance(op, str):
        raise GateError("INVALID_ARGUMENT")
    return gate.dispatch(request.get("token"), op, request.get("params"))


def _serve_one(gate, conn, allowed_uids, slots) -> None:
    try:
        with conn:
            if peer_uid(conn) not in allowed_uids:
                return
            conn.settimeout(READ_TIMEOUT)
            request = json.loads(frames.receive(conn, frames.MAX_REQUEST_BYTES, READ_TIMEOUT))
            if not isinstance(request, dict) or request.get("v") != 1:
                return
            reply = {"v": 1, "id": request.get("id")}
            try:
                reply.update(ok=True, result=handle(gate, request))
            except Exception as exc:  # solo il codice, mai testo del provider o percorsi
                reply.update(ok=False, error={"code": str(getattr(exc, "code", "INTERNAL")),
                                              "retryable": bool(getattr(exc, "retryable", False))})
            conn.settimeout(30)
            frames.send(conn, json.dumps(reply).encode())
    except (OSError, ValueError, RecursionError):
        pass  # connessione abbandonata o frame non valido: nessuna risposta
    finally:
        slots.release()


def listen(path: str) -> socket.socket:
    try:
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    except FileNotFoundError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(path)  # fallisce se al suo posto c'è un file o un symlink
    os.chmod(path, 0o666)  # chi può arrivarci lo decide la cartella; poi si controlla l'UID
    sock.listen(16)
    return sock


def serve(gate, sock: socket.socket, allowed_uids: frozenset) -> None:
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(target=_serve_one, args=(gate, conn, allowed_uids, slots), daemon=True).start()
