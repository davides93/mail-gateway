"""PEC via IMAP. Lettura: solo EXAMINE e BODY.PEEK. Scrittura: solo APPEND in Bozze.

Il vincolo è imposto in `_command`, il punto da cui imaplib invia ogni comando.
"""
import collections
import contextlib
import datetime
import imaplib
import re
import ssl
import threading
import time
from typing import Callable

from .. import mime
from ..errors import ConfigError, GatewayError
from ..sanitize import one_line
from .base import (MAX_MESSAGE_BYTES, Criteria, Draft, Fetched, Summary, build_rfc822, iso)

ALLOWED_ENDPOINTS = frozenset({("mail.postecert.it", 993), ("mail.postecertifica.it", 993)})
ALLOWED_DRAFTS = frozenset({"Drafts", "Bozze", "INBOX.Drafts", "INBOX.Bozze"})
ALLOWED_SENT = frozenset({"Sent", "Inviata", "Posta inviata", "INBOX.Sent", "INBOX.Inviata"})

FETCH_META = "(RFC822.SIZE INTERNALDATE)"
FETCH_HEADERS = "(BODY.PEEK[HEADER])"
FETCH_FULL = "(BODY.PEEK[])"
SNIPPET_MAX_BYTES = 256 * 1024
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_DATE = r"\d{2}-[A-Z][a-z]{2}-\d{4}"
_SEARCH = re.compile(
    rf"ALL|SINCE {_DATE}(?: BEFORE {_DATE})?|BEFORE {_DATE}|CHARSET UTF-8 (?:TEXT|FROM|SUBJECT)")
_UID_SET = re.compile(r"[0-9]+(?:,[0-9]+){0,49}")
_UID_RE = re.compile(rb"\bUID (\d+)\b")


def _plain(arg) -> str:
    """Argomento senza le virgolette che alcune versioni di imaplib aggiungono."""
    text = arg.decode("ascii", "replace") if isinstance(arg, bytes) else str(arg)
    if len(text) > 1 and text[0] == text[-1] == '"':
        text = text[1:-1]
    return text


class _CommandGuard:
    drafts_folder = ""
    folders: frozenset = frozenset()

    def _command(self, name, *args):
        plain = [_plain(a) for a in args if a is not None]
        allowed = name in ("CAPABILITY", "LOGIN", "LOGOUT")
        if name == "EXAMINE":
            allowed = len(plain) == 1 and plain[0] in self.folders
        elif name == "APPEND":
            allowed = bool(plain) and plain[0] == self.drafts_folder
        elif name == "UID" and plain:
            if plain[0] == "SEARCH":
                allowed = bool(_SEARCH.fullmatch(" ".join(plain[1:])))
            elif plain[0] == "FETCH":
                allowed = (len(plain) == 3 and bool(_UID_SET.fullmatch(plain[1]))
                           and plain[2] in (FETCH_META, FETCH_HEADERS, FETCH_FULL))
        if not allowed:
            raise GatewayError("INTERNAL", "comando IMAP non consentito")
        return super()._command(name, *args)


class GuardedIMAP4(_CommandGuard, imaplib.IMAP4):
    """Senza TLS: usata solo dai test contro il server finto."""


class GuardedIMAP4SSL(_CommandGuard, imaplib.IMAP4_SSL):
    pass


_SSL_CONTEXT_LOCK = threading.Lock()
_SSL_CONTEXT: ssl.SSLContext | None = None


def _default_ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def tls_connect(host: str, port: int) -> imaplib.IMAP4:
    return GuardedIMAP4SSL(host, port, ssl_context=_default_ssl_context(), timeout=30)


def _quoted(folder: str) -> str:
    return f'"{folder}"' if " " in folder else folder


def _imap_date(day: datetime.date) -> str:
    return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year:04d}"


class ImapPecProvider:
    kind = "pec"
    supports_reply = True

    def __init__(self, address: str, host: str, port: int, drafts_folder: str,
                 password: Callable[[], str], sent_folder: str = "Sent",
                 allowed_endpoints=ALLOWED_ENDPOINTS,
                 connect: Callable[[str, int], imaplib.IMAP4] = tls_connect,
                 max_idle: int = 4, idle_ttl: float = 60.0,
                 clock: Callable[[], float] = time.monotonic):
        if (host, port) not in allowed_endpoints:
            raise ConfigError("host IMAP non in allowlist")
        if drafts_folder not in ALLOWED_DRAFTS or sent_folder not in ALLOWED_SENT:
            raise ConfigError("cartella bozze o inviata non consentita")
        self.address = address
        self._endpoint = (host, port)
        self._folders = {"inbox": "INBOX", "sent": sent_folder, "drafts": drafts_folder}
        self._password = password
        self._connect = connect
        self._max_idle = max_idle
        self._idle_ttl = idle_ttl
        self._clock = clock
        self._idle: collections.deque[tuple[imaplib.IMAP4, float]] = collections.deque()
        self._pool_lock = threading.Lock()
        self._closed = False

    @staticmethod
    def _logout(conn: imaplib.IMAP4) -> None:
        with contextlib.suppress(Exception):
            conn.logout()  # mai CLOSE: eseguirebbe EXPUNGE

    def _open(self) -> imaplib.IMAP4:
        try:
            conn = self._connect(*self._endpoint)
        except (OSError, imaplib.IMAP4.error):
            raise GatewayError("PROVIDER_UNAVAILABLE") from None
        try:
            if not isinstance(conn, _CommandGuard):
                raise GatewayError("INTERNAL")
            conn.drafts_folder = self._folders["drafts"]
            conn.folders = frozenset(self._folders.values())
            password = self._password()
            try:
                conn.login(self.address, password)
            except (OSError, imaplib.IMAP4.abort):
                raise GatewayError("PROVIDER_UNAVAILABLE") from None
            except imaplib.IMAP4.error:
                raise GatewayError("AUTH_REQUIRED") from None
            return conn
        except BaseException:
            self._logout(conn)
            raise

    def _checkout(self) -> imaplib.IMAP4:
        while True:
            expired: list[imaplib.IMAP4] = []
            conn = None
            now = self._clock()
            with self._pool_lock:
                while self._idle and now - self._idle[0][1] >= self._idle_ttl:
                    expired.append(self._idle.popleft()[0])
                if self._idle:
                    candidate, last_used = self._idle.pop()
                    if now - last_used >= self._idle_ttl:
                        expired.append(candidate)
                    else:
                        conn = candidate
            for old in expired:
                self._logout(old)
            if conn is None:
                return self._open()
            try:
                status, _ = conn.capability()
                if status == "OK":
                    return conn
            except (OSError, imaplib.IMAP4.error):
                pass
            self._logout(conn)

    def _release(self, conn: imaplib.IMAP4) -> None:
        discard: list[imaplib.IMAP4] = []
        now = self._clock()
        with self._pool_lock:
            if self._closed or self._max_idle <= 0:
                discard.append(conn)
            else:
                while self._idle and now - self._idle[0][1] >= self._idle_ttl:
                    discard.append(self._idle.popleft()[0])
                if len(self._idle) >= self._max_idle:
                    discard.append(self._idle.popleft()[0])
                self._idle.append((conn, now))
        for old in discard:
            self._logout(old)

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
        for conn, _ in idle:
            self._logout(conn)

    @contextlib.contextmanager
    def _session(self):
        conn = self._checkout()
        healthy = False
        try:
            try:
                yield conn
            except (OSError, imaplib.IMAP4.error):
                raise GatewayError("PROVIDER_UNAVAILABLE") from None
            healthy = True
        finally:
            if healthy:
                self._release(conn)
            else:
                self._logout(conn)

    def _examine(self, conn, folder: str) -> str:
        status, _ = conn.select(_quoted(self._folders[folder]), readonly=True)  # EXAMINE
        if status != "OK":
            raise GatewayError("PROVIDER_UNAVAILABLE")
        _, validity = conn.response("UIDVALIDITY")
        return validity[0].decode("ascii") if validity and validity[0] else "0"

    @staticmethod
    def _fetch(conn, uid: str, item: str):
        status, data = conn.uid("FETCH", uid, item)
        if status != "OK" or not data or data[0] is None:
            raise GatewayError("NOT_FOUND")
        return data

    def _literal(self, conn, uid: str, item: str) -> bytes:
        for part in self._fetch(conn, uid, item):
            if isinstance(part, tuple):
                return part[1]
        raise GatewayError("NOT_FOUND")

    @staticmethod
    def _parse_meta(line: bytes) -> tuple[int | None, str | None]:
        size = re.search(rb"RFC822\.SIZE (\d+)", line)
        date = re.search(rb'INTERNALDATE "([^"]{1,40})"', line)
        received = None
        if date:
            with contextlib.suppress(ValueError):
                received = iso(datetime.datetime.strptime(
                    date[1].decode("ascii").strip(), "%d-%b-%Y %H:%M:%S %z"))
        return (int(size[1]) if size else None), received

    def _meta(self, conn, uid: str) -> tuple[int | None, str | None]:
        line = b" ".join(p[0] if isinstance(p, tuple) else p for p in self._fetch(conn, uid, FETCH_META))
        return self._parse_meta(line)

    def _metas(self, conn, uids: list[str]) -> dict[str, tuple[int | None, str | None]]:
        result: dict[str, tuple[int | None, str | None]] = {}
        data = self._fetch(conn, ",".join(uids), FETCH_META)
        i = 0
        while i < len(data):
            part = data[i]
            if isinstance(part, tuple):
                line = part[0]
                if i + 1 < len(data) and isinstance(data[i + 1], bytes):
                    line = line + b" " + data[i + 1]
                    i += 1
            elif isinstance(part, bytes):
                line = part
            else:
                i += 1
                continue
            match = _UID_RE.search(line)
            if match:
                result[match[1].decode("ascii")] = self._parse_meta(line)
            i += 1
        if any(uid not in result for uid in uids):
            raise GatewayError("NOT_FOUND")
        return result

    def _literals(self, conn, uids: list[str], item: str) -> dict[str, bytes]:
        result: dict[str, bytes] = {}
        data = self._fetch(conn, ",".join(uids), item)
        i = 0
        while i < len(data):
            part = data[i]
            if isinstance(part, tuple):
                header, payload = part
                match = _UID_RE.search(header)
                if match is None and i + 1 < len(data) and isinstance(data[i + 1], bytes):
                    match = _UID_RE.search(data[i + 1])
                    i += 1
                if match:
                    result[match[1].decode("ascii")] = payload
            i += 1
        if any(uid not in result for uid in uids):
            raise GatewayError("NOT_FOUND")
        return result

    def _uids(self, conn, criteria: Criteria) -> list[int]:
        def run(*args, literal=None):
            if literal is not None:
                conn.literal = literal.encode("utf-8")  # letterale: nessuna iniezione
            status, data = conn.uid("SEARCH", *args)
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
            return {int(u) for u in (data[0] or b"").split()}

        dates = []
        if criteria.after:
            dates += ["SINCE", _imap_date(criteria.after)]
        if criteria.before:
            dates += ["BEFORE", _imap_date(criteria.before)]
        found = run(*(dates or ["ALL"]))
        # imaplib ammette un letterale per comando: una ricerca per filtro, poi intersezione.
        for key, value in (("TEXT", criteria.text), ("FROM", criteria.sender),
                           ("SUBJECT", criteria.subject)):
            if value:
                found &= run("CHARSET", "UTF-8", key, literal=value)
        return sorted(found, reverse=True)

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        with self._session() as conn:
            validity = self._examine(conn, criteria.folder)
            uids = self._uids(conn, criteria)
            if cursor:
                previous, _, last = cursor.partition(":")
                if previous != validity:
                    raise GatewayError("CURSOR_EXPIRED")
                uids = [u for u in uids if u < int(last)]
            page = uids[:limit]
            if not page:
                return [], None
            page_uids = [str(u) for u in page]
            metas = self._metas(conn, page_uids)
            small_uids = [u for u in page_uids
                          if metas[u][0] is not None and metas[u][0] <= SNIPPET_MAX_BYTES]
            large_uids = [u for u in page_uids
                          if metas[u][0] is None or metas[u][0] > SNIPPET_MAX_BYTES]
            raws: dict[str, bytes] = {}
            if small_uids:
                raws.update(self._literals(conn, small_uids, FETCH_FULL))
            if large_uids:
                raws.update(self._literals(conn, large_uids, FETCH_HEADERS))
            results = []
            for uid in page_uids:
                size, received = metas[uid]
                small = size is not None and size <= SNIPPET_MAX_BYTES
                # In elenco mittente e oggetto sono sempre quelli della busta ricevuta.
                parsed = mime.parse(raws[uid])
                results.append(Summary(
                    f"{criteria.folder}:{validity}:{uid}", received, size,
                    bool(parsed.attachments) if small else None, parsed.subject, parsed.sender,
                    parsed.to, one_line(parsed.body, 300) if small else ""))
            more = f"{validity}:{page[-1]}" if len(uids) > limit else None
            return results, more

    def fetch(self, native_id: str) -> Fetched:
        folder, validity, uid = native_id.split(":")
        with self._session() as conn:
            if self._examine(conn, folder) != validity:
                raise GatewayError("NOT_FOUND")
            size, received = self._meta(conn, uid)
            if size is not None and size > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
            raw = self._literal(conn, uid, FETCH_FULL)
            if len(raw) > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
            return Fetched(raw, received)

    def create_draft(self, draft: Draft) -> None:
        message = build_rfc822(self.address, draft)
        with self._session() as conn:
            try:
                status, _ = conn.append(_quoted(self._folders["drafts"]), "(\\Draft)", None, message)
            except (OSError, imaplib.IMAP4.abort):
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None  # mai ritentare
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
