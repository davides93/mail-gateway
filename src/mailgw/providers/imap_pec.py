"""PEC via IMAP. Lettura: solo EXAMINE e BODY.PEEK. Scrittura: solo APPEND in Bozze.

Il vincolo è imposto in `_command`, il punto da cui imaplib invia ogni comando.
"""
import collections
import contextlib
import datetime
import imaplib
import json
import re
import ssl
import threading
import time
from typing import Callable

from .. import mime
from ..errors import ConfigError, GatewayError
from ..sanitize import one_line
from .base import (MAX_FOLDERS, MAX_MESSAGE_BYTES, Criteria, Draft, Fetched, Folder, Summary,
                   build_rfc822, iso)

ALLOWED_ENDPOINTS = frozenset({("mail.postecert.it", 993), ("mail.postecertifica.it", 993)})
ALLOWED_DRAFTS = frozenset({"Drafts", "Bozze", "INBOX.Drafts", "INBOX.Bozze"})
ALLOWED_SENT = frozenset({"Sent", "Inviata", "Posta inviata", "INBOX.Sent", "INBOX.Inviata"})
MAX_ALL_MAILBOXES = 50
_EXCLUDED_FLAGS = frozenset({"\\noselect", "\\trash", "\\junk"})
_EXCLUDED_MAILBOX_NAMES = frozenset({
    "trash", "spam", "junk", "deleted items", "deleted messages",
    "cestino", "posta eliminata", "posta indesiderata",
})
_LIST_LINE = re.compile(rb'^\(([^)]*)\)\s+(?:"([^"]*)"|NIL)\s+(.+)$', re.IGNORECASE)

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
        if name == "LIST":
            allowed = plain == ["", "*"]
        elif name == "EXAMINE":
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
    return f'"{folder}"' if any(c in folder for c in ' ()') else folder


def _parse_list_entry(item) -> tuple[frozenset[str], str | None, str] | None:
    if isinstance(item, tuple):
        if len(item) != 2 or not isinstance(item[0], bytes) or not isinstance(item[1], bytes):
            return None
        header, literal = item
        match = _LIST_LINE.match(header)
        if not match:
            return None
        flags_raw, delim_raw, _ = match.groups()
        name = literal.decode("utf-8", "replace")
    elif isinstance(item, bytes):
        match = _LIST_LINE.match(item.strip())
        if not match:
            return None
        flags_raw, delim_raw, name_raw = match.groups()
        name_bytes = name_raw.strip()
        if len(name_bytes) >= 2 and name_bytes[:1] == b'"' and name_bytes[-1:] == b'"':
            name_bytes = name_bytes[1:-1].replace(b'\\"', b'"').replace(b"\\\\", b"\\")
        name = name_bytes.decode("utf-8", "replace")
    else:
        return None
    if not name or any(ord(c) < 32 or ord(c) == 127 or c in '"\\' for c in name):
        return None
    flags = frozenset(f.lower() for f in flags_raw.decode("ascii", "replace").split())
    delim = delim_raw.decode("utf-8", "replace") if delim_raw is not None else None
    return flags, delim, name


def _is_excluded_mailbox(name: str, flags: frozenset[str], delim: str | None,
                         configured: frozenset[str]) -> bool:
    if flags & _EXCLUDED_FLAGS:
        return True
    if name in configured:
        return False
    lowered = name.strip().lower()
    if lowered in _EXCLUDED_MAILBOX_NAMES:
        return True
    if delim and delim in name:
        leaf = name.rsplit(delim, 1)[-1].strip().lower()
        if leaf in _EXCLUDED_MAILBOX_NAMES:
            return True
    return False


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
        self._verified_folders: set[str] = set(self._folders.values())
        self._password = password
        self._connect = connect
        self._max_idle = max_idle
        self._idle_ttl = idle_ttl
        self._clock = clock
        self._idle: collections.deque[tuple[imaplib.IMAP4, float]] = collections.deque()
        self._pool_lock = threading.Lock()
        self._closed = False

    def _current_verified(self) -> frozenset[str]:
        with self._pool_lock:
            return frozenset(self._verified_folders)

    def _remember_verified(self, conn: imaplib.IMAP4, names) -> None:
        with self._pool_lock:
            self._verified_folders.update(names)
            verified = frozenset(self._verified_folders)
        conn.folders = verified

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
            conn.folders = self._current_verified()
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
                    conn.folders = self._current_verified()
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

    def _list_mailboxes(self, conn) -> tuple[list[Folder], bool]:
        status, data = conn.list('""', "*")
        if status != "OK":
            raise GatewayError("PROVIDER_UNAVAILABLE")
        configured = frozenset(self._folders.values())
        parsed_entries: list[tuple[str, frozenset[str], str | None]] = []
        seen: set[str] = set()
        for item in data or []:
            if item is None:
                continue
            parsed = _parse_list_entry(item)
            if parsed is None:
                continue
            flags, delim, name = parsed
            if name in seen or _is_excluded_mailbox(name, flags, delim, configured):
                continue
            seen.add(name)
            parsed_entries.append((name, flags, delim))
        truncated = len(parsed_entries) > MAX_FOLDERS
        kept = parsed_entries[:MAX_FOLDERS]
        kept_names = {name for name, _, _ in kept}
        self._remember_verified(conn, kept_names)
        folders: list[Folder] = []
        for name, flags, delim in kept:
            if name == self._folders["inbox"] or name.upper() == "INBOX":
                role = "inbox"
            elif name == self._folders["sent"] or "\\sent" in flags:
                role = "sent"
            elif name == self._folders["drafts"] or "\\drafts" in flags:
                role = "drafts"
            elif "\\archive" in flags or name.strip().lower() in ("archive", "archivio"):
                role = "archive"
            else:
                role = "custom"
            parent_native_id = None
            if delim and delim in name:
                parent = name.rsplit(delim, 1)[0]
                if parent in kept_names:
                    parent_native_id = parent
            folders.append(Folder(name, one_line(name), role, parent_native_id))
        return folders, truncated

    def list_folders(self) -> tuple[list[Folder], bool]:
        with self._session() as conn:
            return self._list_mailboxes(conn)

    def _examine_mailbox(self, conn, mailbox: str) -> str:
        verified = self._current_verified()
        if mailbox not in verified:
            raise GatewayError("NOT_FOUND")
        conn.folders = verified
        status, _ = conn.select(_quoted(mailbox), readonly=True)  # EXAMINE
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

    def _summary(self, conn, mailbox: str, validity: str, uid: int) -> Summary:
        uid_str = str(uid)
        size, received = self._meta(conn, uid_str)
        small = size is not None and size <= SNIPPET_MAX_BYTES
        # In elenco mittente e oggetto sono sempre quelli della busta ricevuta.
        parsed = mime.parse(self._literal(conn, uid_str, FETCH_FULL if small else FETCH_HEADERS))
        return Summary(
            f"{mailbox}:{validity}:{uid_str}", received, size,
            bool(parsed.attachments) if small else None, parsed.subject, parsed.sender,
            parsed.to, one_line(parsed.body, 300) if small else "")

    def _ordered_mailboxes(self, conn) -> list[str]:
        folders, _ = self._list_mailboxes(conn)
        names = [f.native_id for f in folders]
        if not names:
            names = list(self._folders.values())
        preferred = [self._folders["inbox"], self._folders["sent"], self._folders["drafts"]]
        ordered = [m for m in preferred if m in names]
        ordered += sorted(m for m in names if m not in ordered)
        return ordered[:MAX_ALL_MAILBOXES]

    def _search_all(self, conn, criteria: Criteria, limit: int, cursor: str | None):
        mailboxes = self._ordered_mailboxes(conn)
        start_idx = 0
        resume_validity: str | None = None
        resume_uid: int | None = None
        if cursor:
            try:
                state = json.loads(cursor)
                target = state["m"]
                resume_validity = state["v"]
                resume_uid = state["u"]
            except (ValueError, KeyError, TypeError):
                raise GatewayError("CURSOR_EXPIRED") from None
            if target not in mailboxes:
                raise GatewayError("CURSOR_EXPIRED")
            start_idx = mailboxes.index(target)

        results: list[Summary] = []
        for idx in range(start_idx, len(mailboxes)):
            mailbox = mailboxes[idx]
            validity = self._examine_mailbox(conn, mailbox)
            if idx == start_idx and resume_validity is not None and validity != resume_validity:
                raise GatewayError("CURSOR_EXPIRED")
            uids = self._uids(conn, criteria)
            if idx == start_idx and resume_uid is not None:
                uids = [u for u in uids if u < resume_uid]
            if not uids:
                continue
            remaining = limit - len(results)
            if remaining == 0:
                return results, json.dumps({"m": mailbox, "v": validity, "u": None})
            taken = uids[:remaining]
            for uid in taken:
                results.append(self._summary(conn, mailbox, validity, uid))
            if len(uids) > len(taken):
                return results, json.dumps({"m": mailbox, "v": validity, "u": taken[-1]})
        return results, None

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        with self._session() as conn:
            if criteria.folder == "all" and criteria.folder_native_id is None:
                return self._search_all(conn, criteria, limit, cursor)
            mailbox = (criteria.folder_native_id
                       if criteria.folder_native_id is not None
                       else self._folders[criteria.folder])
            validity = self._examine_mailbox(conn, mailbox)
            uids = self._uids(conn, criteria)
            if cursor:
                previous, _, last = cursor.partition(":")
                if previous != validity:
                    raise GatewayError("CURSOR_EXPIRED")
                uids = [u for u in uids if u < int(last)]
            page = uids[:limit]
            results = [self._summary(conn, mailbox, validity, uid) for uid in page]
            more = f"{validity}:{page[-1]}" if len(uids) > limit else None
            return results, more

    def fetch(self, native_id: str) -> Fetched:
        mailbox, validity, uid = native_id.rsplit(":", 2)
        with self._session() as conn:
            if self._examine_mailbox(conn, mailbox) != validity:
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
