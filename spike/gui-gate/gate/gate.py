"""Prototipo del gate approvativo, davanti a `MailService.dispatch`.

Ogni richiesta porta il token del bot richiedente. Letture: libere (ma con limite per richiedente).
create_draft e fetch_attachment: validate PRIMA di chiedere, poi serve una firma dell'approvatore.
Elenco e rifiuto: solo l'app, che prova di avere la chiave di canale. Stato solo in memoria.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time

PREFIX = "mailgw-approval-v2"
APP_PREFIX = "mailgw-app-v1"
FREE_OPS = frozenset({"list_accounts", "search_messages", "read_message", "list_attachments",
                      "get_capabilities"})
ASK_OPS = frozenset({"create_draft", "fetch_attachment"})
WAIT_SECONDS = 50
TTL_SECONDS = 300
APP_SKEW_SECONDS = 30
MAX_PARAMS_BYTES = 64 * 1024
MAX_PENDING = 2          # approvazioni aperte per richiedente
MAX_WAITERS = 2          # chiamate in attesa (thread) per richiedente
OPEN_LIMIT = (10, 600)   # nuove richieste di approvazione per richiedente
CALL_LIMIT = (30, 60)    # chiamate totali per richiedente (il servizio ne ammette 60 in tutto)
REQUESTER = re.compile(r"[a-z0-9_-]{1,32}")
_HEX32 = re.compile(r"[0-9a-f]{32}")


class GateError(Exception):
    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code, self.retryable = code, retryable


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def signed_message(requester: str, op: str, details: bytes, nonce: str, expires: int) -> bytes:
    """Righe fisse: `requester` e `op` sono da insiemi chiusi, il resto esadecimale o intero."""
    if not REQUESTER.fullmatch(requester) or op not in ASK_OPS:
        raise GateError("INVALID_ARGUMENT")
    digest = hashlib.sha256(details).hexdigest()
    return f"{PREFIX}\n{requester}\n{op}\n{digest}\n{nonce}\n{expires}\n".encode()


def app_message(action: str, nonce: str, ts: int, salt: str) -> bytes:
    return f"{APP_PREFIX}\n{action}\n{nonce}\n{ts}\n{salt}\n".encode()


def _same_attachment(details: bytes, result) -> None:
    """Il contenuto consegnato deve essere quello approvato; nel dubbio non si consegna nulla."""
    approved = json.loads(details)["context"].get("sha256")
    if not isinstance(approved, str) or not isinstance(result, dict) or result.get("sha256") != approved:
        raise GateError("CONTENT_CHANGED")


class _Window:
    def __init__(self, limit, seconds, monotonic):
        self._limit, self._seconds, self._monotonic = limit, seconds, monotonic
        self._times: dict = {}

    def take(self, key) -> None:
        now = self._monotonic()
        recent = [t for t in self._times.get(key, ()) if now - t < self._seconds]
        if len(recent) >= self._limit:
            self._times[key] = recent
            raise GateError("RATE_LIMITED", True)
        self._times[key] = recent + [now]


class Gate:
    def __init__(self, execute, verify_signature, *, tokens, precheck, verify_channel=None,
                 wait=WAIT_SECONDS, ttl=TTL_SECONDS, max_pending=MAX_PENDING,
                 max_waiters=MAX_WAITERS, open_limit=OPEN_LIMIT, call_limit=CALL_LIMIT,
                 clock=time.time, monotonic=time.monotonic):
        """execute(op, params) -> dict
        verify_signature / verify_channel(message, signature) -> bool
        tokens: {sha256(token): richiedente}
        precheck(op, params) -> dict: valida come il servizio e restituisce il contesto leggibile."""
        if any(not REQUESTER.fullmatch(name) for name in tokens.values()):
            raise ValueError("nome richiedente non valido")
        self._execute, self._verify, self._precheck = execute, verify_signature, precheck
        self._verify_channel = verify_channel or (lambda m, s: False)
        self._tokens = dict(tokens)
        self._wait, self._ttl, self._max, self._max_waiters = wait, ttl, max_pending, max_waiters
        self._clock, self._monotonic = clock, monotonic
        self._opens = _Window(*open_limit, monotonic)
        self._calls = _Window(*call_limit, monotonic)
        self._records: dict = {}  # identità della richiesta -> record
        self._waiters: dict = {}
        self._salts: dict = {}    # sale dei messaggi dell'app già usati -> scadenza
        self._changed = threading.Condition()

    # ---- lato bot ---------------------------------------------------------------------------

    def dispatch(self, token, op: str, params: dict) -> dict:
        requester = self._tokens.get(token_hash(token)) if isinstance(token, str) else None
        if requester is None:
            raise GateError("UNAUTHORIZED")
        with self._changed:
            self._calls.take(requester)
        if op not in FREE_OPS and op not in ASK_OPS:
            raise GateError("INVALID_ARGUMENT")
        try:
            frozen = canonical(params)  # copia: ciò che si approva è ciò che si esegue
        except (TypeError, ValueError, RecursionError):  # include surrogati isolati
            raise GateError("INVALID_ARGUMENT") from None
        if len(frozen) > MAX_PARAMS_BYTES:
            raise GateError("LIMIT_EXCEEDED")
        if op in FREE_OPS:
            return self._execute(op, json.loads(frozen))
        identity = (requester, op, frozen)
        record = self._record_for(identity)
        self._await(identity, record)
        result = self._execute(op, json.loads(frozen))
        if op == "fetch_attachment":
            _same_attachment(record["details"], result)
        return result

    def _record_for(self, identity) -> dict:
        requester, op, frozen = identity
        with self._changed:
            self._purge()
            record = self._records.get(identity)
            if record:
                return record
            self._check_room(requester)
            self._opens.take(requester)
        try:  # fuori dal lock: può parlare col provider
            context = self._precheck(op, json.loads(frozen))
        except GateError:
            raise
        except Exception as exc:  # qualunque errore: non si chiede nulla all'utente
            raise GateError(str(getattr(exc, "code", "INTERNAL"))) from None
        details = canonical({"context": context, "params": json.loads(frozen)})
        with self._changed:
            self._purge()
            record = self._records.get(identity)
            if record:
                return record
            self._check_room(requester)
            record = {"requester": requester, "op": op, "state": "pending",
                      "nonce": secrets.token_hex(16), "expires": int(self._clock()) + self._ttl,
                      "deadline": self._monotonic() + self._ttl, "details": details}
            self._records[identity] = record
            return record

    def _check_room(self, requester) -> None:
        if sum(r["requester"] == requester and r["state"] != "denied"
               for r in self._records.values()) >= self._max:
            raise GateError("RATE_LIMITED", True)

    def _await(self, identity, record) -> None:
        """Torna solo se approvata, consumando l'approvazione."""
        requester = identity[0]
        with self._changed:
            waiting = self._waiters.get(requester, 0) < self._max_waiters
            if waiting:
                self._waiters[requester] = self._waiters.get(requester, 0) + 1
            try:
                until = self._monotonic() + (self._wait if waiting else 0)
                while record["state"] == "pending" and self._records.get(identity) is record:
                    left = until - self._monotonic()
                    if left <= 0:
                        break
                    self._changed.wait(min(left, 0.2))
                    self._purge()
            finally:
                if waiting:
                    self._waiters[requester] -= 1
            self._purge()
            if self._records.get(identity) is not record:  # scaduta o consumata da un gemello
                raise GateError("APPROVAL_PENDING", True)
            if record["state"] == "denied":
                raise GateError("APPROVAL_DENIED")
            if record["state"] != "approved":
                raise GateError("APPROVAL_PENDING", True)
            del self._records[identity]  # una sola volta, anche se l'esecuzione poi fallisce

    # ---- lato app ---------------------------------------------------------------------------

    def app_list(self, ts, salt, signature: bytes) -> list:
        self._app_auth("list", "-", ts, salt, signature)
        return self.pending()

    def app_deny(self, nonce, ts, salt, signature: bytes) -> None:
        if not isinstance(nonce, str) or not _HEX32.fullmatch(nonce):
            raise GateError("INVALID_ARGUMENT")
        self._app_auth("deny", nonce, ts, salt, signature)
        with self._changed:
            self._find(nonce)["state"] = "denied"
            self._changed.notify_all()

    def approve(self, nonce, signature: bytes) -> None:
        with self._changed:
            record = self._find(nonce)
            message = signed_message(record["requester"], record["op"], record["details"],
                                     record["nonce"], record["expires"])
        valid = self._verify(message, signature)  # fuori dal lock: una firma falsa non ferma nessuno
        with self._changed:
            if not valid:
                raise GateError("BAD_SIGNATURE")
            if self._find(nonce) is not record:  # scaduta o decisa nel frattempo
                raise GateError("UNKNOWN_REQUEST")
            record["state"] = "approved"
            self._changed.notify_all()

    def pending(self) -> list:
        """Interna: sul socket si raggiunge solo tramite app_list."""
        with self._changed:
            self._purge()
            return [{"nonce": r["nonce"], "op": r["op"], "requester": r["requester"],
                     "expires": r["expires"], "details": r["details"].decode("utf-8")}
                    for r in self._records.values() if r["state"] == "pending"]

    def _app_auth(self, action, nonce, ts, salt, signature) -> None:
        if (type(ts) is not int or not isinstance(salt, str) or not _HEX32.fullmatch(salt)
                or abs(self._clock() - ts) > APP_SKEW_SECONDS):
            raise GateError("UNAUTHORIZED")
        if not self._verify_channel(app_message(action, nonce, ts, salt), signature):
            raise GateError("UNAUTHORIZED")
        with self._changed:
            now = self._clock()
            self._salts = {s: until for s, until in self._salts.items() if until > now}
            if salt in self._salts:
                raise GateError("UNAUTHORIZED")
            self._salts[salt] = ts + 2 * APP_SKEW_SECONDS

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
