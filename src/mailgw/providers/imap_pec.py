"""PEC via IMAP. Lettura: solo EXAMINE e BODY.PEEK. Scrittura: solo APPEND in Bozze.

Il vincolo è imposto in `_command`, il punto da cui imaplib invia ogni comando.
"""
import collections
import contextlib
import datetime
import imaplib
import queue
import re
import select
import socket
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
                allowed = (len(plain) == 3 and plain[1].isdigit()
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
                 clock: Callable[[], float] = time.monotonic,
                 probe_after: float = 5.0, logout_timeout: float = 2.0):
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
        self._probe_after = probe_after
        self._logout_timeout = logout_timeout
        self._idle: collections.deque[tuple[imaplib.IMAP4, float]] = collections.deque()
        self._pool_lock = threading.Lock()
        self._closed = False
        self._teardown_queue: queue.Queue[imaplib.IMAP4 | None] = queue.Queue(
            maxsize=max(max_idle * 4, 16))
        self._teardown_lock = threading.Lock()
        self._teardown_thread: threading.Thread | None = None
        self._teardown_closed = False

    @staticmethod
    def _shutdown(conn: imaplib.IMAP4) -> None:
        with contextlib.suppress(Exception):
            conn.shutdown()

    def _logout(self, conn: imaplib.IMAP4) -> None:
        try:
            sock = getattr(conn, "sock", None)
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.settimeout(self._logout_timeout)
            with contextlib.suppress(Exception):
                conn.logout()  # mai CLOSE: eseguirebbe EXPUNGE
        finally:
            self._shutdown(conn)

    def _teardown_worker(self) -> None:
        while True:
            conn = self._teardown_queue.get()
            try:
                if conn is None:
                    return
                if self._teardown_closed:
                    self._shutdown(conn)
                else:
                    self._logout(conn)
            finally:
                self._teardown_queue.task_done()

    def _enqueue_logout(self, conn: imaplib.IMAP4) -> None:
        drop_locally = False
        with self._teardown_lock:
            if self._teardown_closed:
                drop_locally = True
            else:
                try:
                    self._teardown_queue.put_nowait(conn)
                except queue.Full:
                    drop_locally = True
                else:
                    if self._teardown_thread is None or not self._teardown_thread.is_alive():
                        worker = threading.Thread(
                            target=self._teardown_worker,
                            name="imap-pec-teardown",
                            daemon=True,
                        )
                        self._teardown_thread = worker
                        worker.start()
        if drop_locally:
            self._shutdown(conn)

    @staticmethod
    def _socket_healthy(conn: imaplib.IMAP4) -> bool:
        sock = getattr(conn, "sock", None)
        if sock is None:
            return False
        try:
            if sock.fileno() < 0:
                return False
            pending = getattr(sock, "pending", None)
            if pending is not None and pending() > 0:
                return False
            getsockopt = getattr(sock, "getsockopt", None)
            if getsockopt is not None and getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                return False
            readable, _, errored = select.select([sock], [], [sock], 0)
            return not (readable or errored)
        except (OSError, ValueError):
            return False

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
            self._enqueue_logout(conn)
            raise

    def _checkout_conn(self) -> tuple[imaplib.IMAP4, bool]:
        while True:
            expired: list[imaplib.IMAP4] = []
            conn = None
            last_used = 0.0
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
                self._enqueue_logout(old)
            if conn is None:
                return self._open(), False
            if not self._socket_healthy(conn):
                self._enqueue_logout(conn)
                continue
            if now - last_used < self._probe_after:
                return conn, True
            try:
                status, _ = conn.capability()
                if status == "OK":
                    return conn, False
            except (OSError, imaplib.IMAP4.error):
                pass
            self._enqueue_logout(conn)

    def _checkout(self) -> imaplib.IMAP4:
        return self._checkout_conn()[0]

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
            self._enqueue_logout(old)

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
        to_shutdown: list[imaplib.IMAP4] = []
        with self._teardown_lock:
            self._teardown_closed = True
            worker = self._teardown_thread
            self._teardown_thread = None
            if worker is not None and worker.is_alive():
                while True:
                    try:
                        self._teardown_queue.put_nowait(None)
                        break
                    except queue.Full:
                        try:
                            item = self._teardown_queue.get_nowait()
                        except queue.Empty:
                            continue
                        self._teardown_queue.task_done()
                        if item is not None:
                            to_shutdown.append(item)
        for conn in to_shutdown:
            self._shutdown(conn)
        for conn, _ in idle:
            self._logout(conn)
        if worker is not None and worker.is_alive():
            worker.join(timeout=self._logout_timeout + 1.0)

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
                self._enqueue_logout(conn)

    @contextlib.contextmanager
    def _read_session(self, folder: str):
        conn, unprobed = self._checkout_conn()
        healthy = False
        try:
            try:
                try:
                    validity = self._examine(conn, folder)
                except (OSError, imaplib.IMAP4.error):
                    if not unprobed:
                        raise
                    old = conn
                    conn = None
                    self._enqueue_logout(old)
                    conn = self._open()
                    validity = self._examine(conn, folder)
                yield conn, validity
            except (OSError, imaplib.IMAP4.error):
                raise GatewayError("PROVIDER_UNAVAILABLE") from None
            healthy = True
        finally:
            if conn is not None:
                if healthy:
                    self._release(conn)
                else:
                    self._enqueue_logout(conn)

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

    def _meta(self, conn, uid: str) -> tuple[int | None, str | None]:
        line = b" ".join(p[0] if isinstance(p, tuple) else p for p in self._fetch(conn, uid, FETCH_META))
        size = re.search(rb"RFC822\.SIZE (\d+)", line)
        date = re.search(rb'INTERNALDATE "([^"]{1,40})"', line)
        received = None
        if date:
            with contextlib.suppress(ValueError):
                received = iso(datetime.datetime.strptime(
                    date[1].decode("ascii").strip(), "%d-%b-%Y %H:%M:%S %z"))
        return (int(size[1]) if size else None), received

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
        with self._read_session(criteria.folder) as (conn, validity):
            uids = self._uids(conn, criteria)
            if cursor:
                previous, _, last = cursor.partition(":")
                if previous != validity:
                    raise GatewayError("CURSOR_EXPIRED")
                uids = [u for u in uids if u < int(last)]
            page = uids[:limit]
            results = []
            for uid in map(str, page):
                size, received = self._meta(conn, uid)
                small = size is not None and size <= SNIPPET_MAX_BYTES
                # In elenco mittente e oggetto sono sempre quelli della busta ricevuta.
                parsed = mime.parse(self._literal(conn, uid, FETCH_FULL if small else FETCH_HEADERS))
                results.append(Summary(
                    f"{criteria.folder}:{validity}:{uid}", received, size,
                    bool(parsed.attachments) if small else None, parsed.subject, parsed.sender,
                    parsed.to, one_line(parsed.body, 300) if small else ""))
            more = f"{validity}:{page[-1]}" if len(uids) > limit else None
            return results, more

    def fetch(self, native_id: str) -> Fetched:
        folder, validity, uid = native_id.split(":")
        with self._read_session(folder) as (conn, current_validity):
            if current_validity != validity:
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
