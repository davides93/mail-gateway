"""PEC via IMAP. Lettura: solo EXAMINE e BODY.PEEK. Scrittura: solo APPEND in Bozze.

Il vincolo è imposto in `_command`, il punto da cui imaplib invia ogni comando.
"""
import collections
import contextlib
import datetime
import heapq
import imaplib
import ipaddress
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable

from .. import mime
from ..errors import ConfigError, GatewayError
from ..sanitize import one_line
from .base import (MAX_MESSAGE_BYTES, Criteria, Draft, Fetched, Summary, build_rfc822, iso)

# Registro curato: host TLS:993 -> (cartella bozze predefinita, cartella inviata predefinita)
CURATED_IMAP_PROVIDERS: dict[str, tuple[str, str]] = {
    "imap.fastmail.com": ("Drafts", "Sent"),
    "imap.mail.me.com": ("Drafts", "Sent Messages"),
    "imap.mail.yahoo.com": ("Draft", "Sent"),
    "imap.zoho.com": ("Drafts", "Sent"),
    "imappro.zoho.com": ("Drafts", "Sent"),
    "mail.postecert.it": ("Bozze", "Inviata"),
    "mail.postecertifica.it": ("Bozze", "Inviata"),
    "imaps.pec.aruba.it": ("INBOX.Drafts", "INBOX.Sent"),
    "mbox.cert.legalmail.it": ("INBOX.Drafts", "INBOX.Sent"),
    "imaps.pec.register.it": ("INBOX.Drafts", "INBOX.Sent"),
}
ALLOWED_ENDPOINTS = frozenset((host, 993) for host in CURATED_IMAP_PROVIDERS)
ALLOWED_DRAFTS = frozenset({"Draft", "Drafts", "Bozze", "INBOX.Drafts", "INBOX.Bozze"})
ALLOWED_SENT = frozenset({
    "Sent", "Sent Messages", "Sent Mail", "Sent Items",
    "Inviata", "Posta inviata", "INBOX.Sent", "INBOX.Inviata", "INBOX.Posta inviata",
})


def default_folders_for_host(host: str) -> tuple[str, str]:
    """Restituisce (drafts_folder, sent_folder) predefiniti per l'host curato o standard."""
    return CURATED_IMAP_PROVIDERS.get(host, ("Drafts", "Sent"))

FETCH_META = "(RFC822.SIZE INTERNALDATE FLAGS)"
FETCH_BODYSTRUCTURE = "(BODYSTRUCTURE)"
FETCH_HEADERS = "(BODY.PEEK[HEADER])"
FETCH_FULL = "(BODY.PEEK[])"
SNIPPET_MAX_BYTES = 256 * 1024
MAX_BODYSTRUCTURE_SCAN = 200
_MAX_BS_DEPTH = 32
_MAX_BS_PARTS = 200
_LITERAL_LEN = re.compile(rb"\{\d+\}\s*$")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_DATE = r"\d{2}-[A-Z][a-z]{2}-\d{4}"
_UID_RANGE = r"UID 1:[1-9]\d*"
_DATES = rf"(?:SINCE {_DATE}(?: BEFORE {_DATE})?|BEFORE {_DATE})"
_SEARCH = re.compile(
    rf"ALL"
    rf"|{_UID_RANGE}(?: {_DATES})?(?: UNSEEN)?"
    rf"|{_DATES}(?: UNSEEN)?"
    rf"|UNSEEN"
    rf"|CHARSET UTF-8 (?:{_UID_RANGE} )?(?:{_DATES} )?(?:UNSEEN )?(?:TEXT|FROM|SUBJECT)"
)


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
                           and plain[2] in (FETCH_META, FETCH_BODYSTRUCTURE, FETCH_HEADERS, FETCH_FULL))
        if not allowed:
            raise GatewayError("INTERNAL", "comando IMAP non consentito")
        return super()._command(name, *args)


class GuardedIMAP4(_CommandGuard, imaplib.IMAP4):
    """Senza TLS: usata solo dai test contro il server finto."""


class GuardedIMAP4SSL(_CommandGuard, imaplib.IMAP4_SSL):
    def _create_socket(self, timeout):
        sock = _connect_public(self.host, self.port, timeout)
        try:
            return self.ssl_context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


_SSL_CONTEXT_LOCK = threading.Lock()
_SSL_CONTEXT: ssl.SSLContext | None = None


def _default_ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def _is_public_ip(ip_str: str) -> bool:
    """Ammette solo indirizzi IP pubblici instradabili (blocca loopback, privati, link-local, multicast, riservati)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_global and not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _resolve_public_ips(host: str, port: int) -> list[tuple]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise GatewayError("PROVIDER_UNAVAILABLE") from None
    if not infos:
        raise GatewayError("PROVIDER_UNAVAILABLE")
    for info in infos:
        if not _is_public_ip(info[4][0]):
            raise GatewayError("PROVIDER_UNAVAILABLE")
    return infos


def _connect_public(host: str, port: int, timeout: float | None) -> socket.socket:
    infos = _resolve_public_ips(host, port)
    last_err: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()
    if last_err is not None:
        raise last_err
    raise GatewayError("PROVIDER_UNAVAILABLE")


def tls_connect(host: str, port: int) -> imaplib.IMAP4:
    if port != 993:
        raise ConfigError("è richiesta la porta TLS 993")
    _resolve_public_ips(host, port)
    return GuardedIMAP4SSL(host, port, ssl_context=_default_ssl_context(), timeout=30)


def _quoted(folder: str) -> str:
    return f'"{folder}"' if " " in folder else folder


def _imap_date(day: datetime.date) -> str:
    return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year:04d}"


def _tokenize_imap_bytes(chunk: bytes):
    text = chunk.decode("latin-1")
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch in "()":
            yield ch
            i += 1
        elif ch == '"':
            i += 1
            buf = []
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                elif c == '"':
                    i += 1
                    break
                else:
                    buf.append(c)
                    i += 1
            yield ("STR", "".join(buf))
        else:
            start = i
            while i < n and text[i] not in ' \t\r\n()"':
                i += 1
            atom = text[start:i]
            yield ("NIL", None) if atom.upper() == "NIL" else ("ATOM", atom)


def _parse_imap_sexp(data) -> list | None:
    tokens = []
    for part in data:
        if isinstance(part, tuple):
            head = _LITERAL_LEN.sub(b"", part[0])
            tokens.extend(_tokenize_imap_bytes(head))
            tokens.append(("STR", part[1].decode("latin-1")))
        elif isinstance(part, bytes):
            tokens.extend(_tokenize_imap_bytes(part))
    root: list = []
    stack = [root]
    for tok in tokens:
        if tok == "(":
            if len(stack) > _MAX_BS_DEPTH:
                return None
            child: list = []
            stack[-1].append(child)
            stack.append(child)
        elif tok == ")":
            if len(stack) <= 1:
                return None
            stack.pop()
        else:
            stack[-1].append(tok)
    return root if len(stack) == 1 else None


def _find_bodystructure(nodes) -> list | None:
    for i, item in enumerate(nodes):
        if (isinstance(item, tuple) and item[0] == "ATOM"
                and item[1].upper() == "BODYSTRUCTURE"
                and i + 1 < len(nodes) and isinstance(nodes[i + 1], list)):
            return nodes[i + 1]
        if isinstance(item, list):
            found = _find_bodystructure(item)
            if found is not None:
                return found
    return None


def _token_str(tok) -> str | None:
    return tok[1] if isinstance(tok, tuple) and tok[0] in ("STR", "ATOM") else None


def _has_param(params, key: str) -> bool:
    if not isinstance(params, list):
        return False
    for i in range(0, len(params) - 1, 2):
        name = _token_str(params[i])
        val = _token_str(params[i + 1])
        if name and val and (name.lower() == key or name.lower().startswith(key + "*")):
            return True
    return False


def _bodystructure_has_attachments(data) -> bool | None:
    parsed = _parse_imap_sexp(data)
    if parsed is None:
        return None
    bs = _find_bodystructure(parsed)
    if bs is None:
        return None
    stack = [bs]
    seen = 0
    while stack:
        node = stack.pop()
        if not isinstance(node, list) or not node:
            continue
        if isinstance(node[0], list):
            children = []
            for item in node:
                if isinstance(item, list):
                    children.append(item)
                else:
                    break
            stack.extend(reversed(children))
            continue
        seen += 1
        if seen > _MAX_BS_PARTS:
            break
        maintype = (_token_str(node[0]) or "").lower()
        subtype = (_token_str(node[1]) or "").lower() if len(node) > 1 else ""
        kind = f"{maintype}/{subtype}" if maintype and subtype else ""
        if kind not in ("text/plain", "text/html"):
            return True
        if len(node) > 2 and _has_param(node[2], "name"):
            return True
        if len(node) > 9 and isinstance(node[9], list) and node[9]:
            disp = (_token_str(node[9][0]) or "").lower()
            if disp == "attachment":
                return True
            if len(node[9]) > 1 and _has_param(node[9][1], "filename"):
                return True
    return False


class ImapPecProvider:
    kind = "pec"
    supports_reply = True

    def __init__(self, address: str, host: str, port: int, drafts_folder: str,
                 password: Callable[[], str], sent_folder: str | None = None,
                 allowed_endpoints=ALLOWED_ENDPOINTS,
                 connect: Callable[[str, int], imaplib.IMAP4] = tls_connect,
                 max_idle: int = 4, idle_ttl: float = 60.0,
                 clock: Callable[[], float] = time.monotonic,
                 max_bodystructure_scan: int = MAX_BODYSTRUCTURE_SCAN):
        if (host, port) not in allowed_endpoints:
            raise ConfigError("host IMAP non in allowlist")
        if sent_folder is None:
            sent_folder = default_folders_for_host(host)[1]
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
        self._max_bodystructure_scan = max_bodystructure_scan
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

    def _meta(self, conn, uid: str) -> tuple[int | None, str | None, bool | None]:
        line = b" ".join(p[0] if isinstance(p, tuple) else p for p in self._fetch(conn, uid, FETCH_META))
        size = re.search(rb"RFC822\.SIZE (\d+)", line)
        date = re.search(rb'INTERNALDATE "([^"]{1,40})"', line)
        flags = re.search(rb"FLAGS\s*\(([^)]*)\)", line, re.IGNORECASE)
        received = None
        if date:
            with contextlib.suppress(ValueError):
                received = iso(datetime.datetime.strptime(
                    date[1].decode("ascii").strip(), "%d-%b-%Y %H:%M:%S %z"))
        is_unread = None
        if flags:
            tokens = {t.lower() for t in flags[1].split()}
            is_unread = b"\\seen" not in tokens
        return (int(size[1]) if size else None), received, is_unread

    def _has_attachments(self, conn, uid: str) -> bool | None:
        return _bodystructure_has_attachments(self._fetch(conn, uid, FETCH_BODYSTRUCTURE))

    def _uids(self, conn, criteria: Criteria, limit: int | None = None,
              max_uid: int | None = None) -> list[int]:
        if max_uid is not None and max_uid < 1:
            return []

        def run(*args, literal=None):
            if literal is not None:
                conn.literal = literal.encode("utf-8")  # letterale: nessuna iniezione
            try:
                status, data = conn.uid("SEARCH", *args)
            finally:
                conn.literal = None
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
            uids = {int(u) for u in (data[0] or b"").split()}
            if max_uid is not None:
                uids = {u for u in uids if u <= max_uid}
            return uids

        base: list[str] = []
        if max_uid is not None:
            base += ["UID", f"1:{max_uid}"]
        if criteria.after:
            base += ["SINCE", _imap_date(criteria.after)]
        if criteria.before:
            base += ["BEFORE", _imap_date(criteria.before)]
        if criteria.unread_only:
            base.append("UNSEEN")

        # imaplib ammette un letterale per comando: ordina per selettività e interseca.
        filters = [
            (key, value)
            for key, value in (("FROM", criteria.sender),
                               ("SUBJECT", criteria.subject),
                               ("TEXT", criteria.text))
            if value
        ]
        if filters:
            first_key, first_value = filters[0]
            found = run("CHARSET", "UTF-8", *base, first_key, literal=first_value)
            for key, value in filters[1:]:
                if not found:
                    return []
                found &= run("CHARSET", "UTF-8", *base, key, literal=value)
        elif base:
            found = run(*base)
        else:
            found = run("ALL")

        if not found:
            return []
        if limit is None:
            return sorted(found, reverse=True)
        return heapq.nlargest(limit + 1, found)

    def _build_summary(self, conn, folder: str, validity: str, uid: str,
                       known_has_attachments: bool | None = None) -> Summary:
        size, received, is_unread = self._meta(conn, uid)
        small = size is not None and size <= SNIPPET_MAX_BYTES
        # In elenco mittente e oggetto sono sempre quelli della busta ricevuta.
        parsed = mime.parse(self._literal(conn, uid, FETCH_FULL if small else FETCH_HEADERS))
        if known_has_attachments is not None:
            has_att: bool | None = known_has_attachments
        elif small:
            has_att = bool(parsed.attachments)
        else:
            has_att = self._has_attachments(conn, uid)
        return Summary(
            f"{folder}:{validity}:{uid}", received, size, has_att,
            parsed.subject, parsed.sender, parsed.to,
            one_line(parsed.body, 300) if small else "",
            is_unread=is_unread)

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        with self._session() as conn:
            validity = self._examine(conn, criteria.folder)
            max_uid = None
            if cursor:
                previous, _, last = cursor.partition(":")
                if previous != validity:
                    raise GatewayError("CURSOR_EXPIRED")
                max_uid = int(last) - 1
                if max_uid < 1:
                    return [], None
            if not criteria.has_attachments:
                uids = self._uids(conn, criteria, limit=limit, max_uid=max_uid)
                page = uids[:limit]
                results = [self._build_summary(conn, criteria.folder, validity, str(uid))
                           for uid in page]
                more = f"{validity}:{page[-1]}" if len(uids) > limit else None
                return results, more

            uids = self._uids(conn, criteria, limit=self._max_bodystructure_scan, max_uid=max_uid)
            results = []
            scanned = 0
            last_scanned = None
            more = None
            for uid in uids:
                if len(results) >= limit or scanned >= self._max_bodystructure_scan:
                    if last_scanned is not None:
                        more = f"{validity}:{last_scanned}"
                    break
                scanned += 1
                last_scanned = uid
                if self._has_attachments(conn, str(uid)) is True:
                    results.append(self._build_summary(
                        conn, criteria.folder, validity, str(uid), known_has_attachments=True))
            return results, more

    def fetch(self, native_id: str) -> Fetched:
        folder, validity, uid = native_id.split(":")
        with self._session() as conn:
            if self._examine(conn, folder) != validity:
                raise GatewayError("NOT_FOUND")
            size, received, _ = self._meta(conn, uid)
            if size is not None and size > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
            raw = self._literal(conn, uid, FETCH_FULL)
            if len(raw) > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
            return Fetched(raw, received)

    def fetch_many(self, native_ids: list[str], deadline: float | None = None,
                   clock: Callable[[], float] | None = None) -> dict[str, Fetched | GatewayError]:
        now = clock or self._clock
        by_folder: dict[str, list[tuple[str, str, str]]] = {}
        for native_id in native_ids:
            folder, validity, uid = native_id.split(":")
            by_folder.setdefault(folder, []).append((native_id, validity, uid))

        results: dict[str, Fetched | GatewayError] = {}
        for folder, items in by_folder.items():
            if deadline is not None and now() >= deadline:
                for native_id, _, _ in items:
                    results[native_id] = GatewayError("PROVIDER_UNAVAILABLE")
                continue
            try:
                with self._session() as conn:
                    current_validity = self._examine(conn, folder)
                    for native_id, validity, uid in items:
                        if deadline is not None and now() >= deadline:
                            results[native_id] = GatewayError("PROVIDER_UNAVAILABLE")
                            continue
                        if current_validity != validity:
                            results[native_id] = GatewayError("NOT_FOUND")
                            continue
                        try:
                            size, received, _ = self._meta(conn, uid)
                            if size is not None and size > MAX_MESSAGE_BYTES:
                                results[native_id] = GatewayError("LIMIT_EXCEEDED")
                                continue
                            raw = self._literal(conn, uid, FETCH_FULL)
                            if len(raw) > MAX_MESSAGE_BYTES:
                                results[native_id] = GatewayError("LIMIT_EXCEEDED")
                                continue
                            results[native_id] = Fetched(raw, received)
                        except GatewayError as exc:
                            if exc.code in ("NOT_FOUND", "LIMIT_EXCEEDED"):
                                results[native_id] = exc
                            else:
                                raise
            except GatewayError as exc:
                if exc.code == "AUTH_REQUIRED":
                    raise
                for native_id, _, _ in items:
                    results.setdefault(native_id, GatewayError("PROVIDER_UNAVAILABLE"))
        return results

    def create_draft(self, draft: Draft) -> None:
        message = build_rfc822(self.address, draft)
        with self._session() as conn:
            try:
                status, _ = conn.append(_quoted(self._folders["drafts"]), "(\\Draft)", None, message)
            except (OSError, imaplib.IMAP4.abort):
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None  # mai ritentare
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
