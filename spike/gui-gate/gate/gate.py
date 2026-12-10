"""Prototipo del gate approvativo, davanti a `MailService.dispatch`.

Letture: libere. Tutto il resto (create_draft, fetch_attachment, operazioni sconosciute): serve una
firma dell'approvatore. Stato solo in memoria: al riavvio ogni richiesta e approvazione decade.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time

PREFIX = "mailgw-approval-v1"
FREE_OPS = frozenset({"list_accounts", "search_messages", "read_message", "list_attachments",
                      "get_capabilities"})
WAIT_SECONDS = 50
TTL_SECONDS = 300
MAX_PENDING = 5


class GateError(Exception):
    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code, self.retryable = code, retryable


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def signed_message(op: str, details: bytes, nonce: str, expires: int) -> bytes:
    """Righe fisse: `op` viene dalla nostra richiesta, il resto è esadecimale o intero."""
    if "\n" in op:
        raise GateError("INVALID_ARGUMENT")
    return f"{PREFIX}\n{op}\n{hashlib.sha256(details).hexdigest()}\n{nonce}\n{expires}\n".encode()


class Gate:
    def __init__(self, execute, verify_signature, *, describe=None, wait=WAIT_SECONDS,
                 ttl=TTL_SECONDS, max_pending=MAX_PENDING, clock=time.time, monotonic=time.monotonic):
        """execute(op, params) -> dict; verify_signature(message, signature) -> bool;
        describe(op, params) -> dict: contesto leggibile (casella, nome file), coperto dalla firma."""
        self._execute, self._verify, self._describe = execute, verify_signature, describe
        self._wait, self._ttl, self._max = wait, ttl, max_pending
        self._clock, self._monotonic = clock, monotonic
        self._records: dict = {}  # identità della richiesta -> record
        self._changed = threading.Condition()

    def dispatch(self, uid: int, op: str, params: dict) -> dict:
        if op in FREE_OPS:
            return self._execute(op, params)
        frozen = canonical(params)  # copia: ciò che si approva è ciò che si esegue
        identity = (uid, op, frozen)
        with self._changed:
            self._purge()
            record = self._records.get(identity) or self._open(identity, op, json.loads(frozen))
            until = self._monotonic() + self._wait
            while record["state"] == "pending" and self._records.get(identity) is record:
                left = until - self._monotonic()
                if left <= 0:
                    break
                self._changed.wait(min(left, 0.2))
                self._purge()
            if self._records.get(identity) is not record:  # scaduta o consumata da un gemello
                raise GateError("APPROVAL_PENDING", True)
            if record["state"] == "denied":
                raise GateError("APPROVAL_DENIED")
            if record["state"] != "approved":
                raise GateError("APPROVAL_PENDING", True)
            del self._records[identity]  # una sola volta, anche se l'esecuzione poi fallisce
        return self._execute(op, json.loads(frozen))

    def pending(self) -> list:
        with self._changed:
            self._purge()
            return [{"nonce": r["nonce"], "op": r["op"], "expires": r["expires"],
                     "details": r["details"].decode("utf-8")}
                    for r in self._records.values() if r["state"] == "pending"]

    def approve(self, nonce: str, signature: bytes) -> None:
        with self._changed:
            record = self._find(nonce)
            message = signed_message(record["op"], record["details"], record["nonce"], record["expires"])
            if not self._verify(message, signature):
                raise GateError("BAD_SIGNATURE")
            self._purge()  # openssl richiede tempo: ricontrolla la scadenza
            if self._find(nonce) is not record:
                raise GateError("UNKNOWN_REQUEST")
            record["state"] = "approved"
            self._changed.notify_all()

    def deny(self, nonce: str) -> None:
        with self._changed:
            self._find(nonce)["state"] = "denied"
            self._changed.notify_all()

    def _open(self, identity, op, params) -> dict:
        if sum(r["state"] == "pending" for r in self._records.values()) >= self._max:
            raise GateError("RATE_LIMITED", True)
        context = self._describe(op, params) if self._describe else {}
        record = {"op": op, "state": "pending", "nonce": secrets.token_hex(16),
                  "expires": int(self._clock()) + self._ttl,
                  "deadline": self._monotonic() + self._ttl,
                  "details": canonical({"context": context, "params": params})}
        self._records[identity] = record
        return record

    def _find(self, nonce) -> dict:
        self._purge()
        for record in self._records.values():
            if record["nonce"] == nonce:
                if record["state"] != "pending":
                    raise GateError("ALREADY_DECIDED")
                return record
        raise GateError("UNKNOWN_REQUEST")

    def _purge(self) -> None:
        # Due orologi: spostare l'ora di sistema indietro non allunga la validità.
        for identity, record in list(self._records.items()):
            if self._clock() >= record["expires"] or self._monotonic() >= record["deadline"]:
                del self._records[identity]
