"""PEC via IMAP. Lettura: solo EXAMINE e BODY.PEEK. Scrittura: solo APPEND in Bozze.

Il vincolo è imposto in `_command`, il punto da cui imaplib invia ogni comando.
"""

import collections
import concurrent.futures
import contextlib
import dataclasses
import datetime
import email
import email.policy
import heapq
import imaplib
import ipaddress
import json
import queue
import re
import select
import socket
import ssl
import threading
import time
from collections.abc import Callable

from .. import mime
from ..errors import ConfigError, GatewayError
from ..sanitize import one_line
from .base import (
    MAX_FOLDERS,
    MAX_MESSAGE_BYTES,
    MAX_THREAD_SCAN,
    Criteria,
    Draft,
    Fetched,
    Folder,
    SearchResult,
    Summary,
    Thread,
    as_utc,
    build_rfc822,
    in_range,
    is_subday,
    iso,
    thread_window,
)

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
ALLOWED_SENT = frozenset(
    {
        "Sent",
        "Sent Messages",
        "Sent Mail",
        "Sent Items",
        "Inviata",
        "Posta inviata",
        "INBOX.Sent",
        "INBOX.Inviata",
        "INBOX.Posta inviata",
    }
)
MAX_ALL_MAILBOXES = 50
DEFAULT_FOLDER_CACHE_TTL = 60.0
DEFAULT_MAX_ALL_WORKERS = 4
SEARCH_ALL_DEADLINE_SECONDS = 45.0
_EXCLUDED_FLAGS = frozenset({"\\noselect", "\\trash", "\\junk"})
_EXCLUDED_MAILBOX_NAMES = frozenset(
    {
        "trash",
        "spam",
        "junk",
        "deleted items",
        "deleted messages",
        "cestino",
        "posta eliminata",
        "posta indesiderata",
    }
)
_LIST_LINE = re.compile(rb'^\(([^)]*)\)\s+(?:"([^"]*)"|NIL)\s+(.+)$', re.IGNORECASE)


def default_folders_for_host(host: str) -> tuple[str, str]:
    """Restituisce (drafts_folder, sent_folder) predefiniti per l'host curato o standard."""
    return CURATED_IMAP_PROVIDERS.get(host, ("Drafts", "Sent"))


FETCH_META = "(RFC822.SIZE INTERNALDATE FLAGS)"
FETCH_BODYSTRUCTURE = "(BODYSTRUCTURE)"
FETCH_HEADERS = "(BODY.PEEK[HEADER])"
FETCH_FULL = "(BODY.PEEK[])"
META_BATCH_SIZE = 50
STATUS_ITEMS = "(MESSAGES UNSEEN)"
DEFAULT_STATUS_DEADLINE = 15.0
SNIPPET_MAX_BYTES = 256 * 1024
MAX_BODYSTRUCTURE_SCAN = 200
FETCH_BATCH_SIZE = 50
_MAX_BS_DEPTH = 32
_MAX_BS_PARTS = 200
_UID_TOKEN = re.compile(r"[1-9]\d*", re.ASCII)
_UID_RE = re.compile(rb"\bUID\s+([1-9]\d*)\b", re.IGNORECASE)
_LITERAL_LEN = re.compile(rb"\{\d+\}\s*$")
_RFC822_SIZE = re.compile(rb"RFC822\.SIZE\s+(\d+)", re.IGNORECASE)
_INTERNALDATE = re.compile(rb'INTERNALDATE\s+"([^"]{1,40})"', re.IGNORECASE)
_FLAGS = re.compile(rb"FLAGS\s*\(([^)]*)\)", re.IGNORECASE)
_FETCH_RECORD_START = re.compile(rb"^\d+\s*\(")
_QUOTED = re.compile(rb'"(?:\\.|[^"\\])*"')
_STATUS_LINE = re.compile(rb'^(?:"((?:[^"\\]|\\.)*)"|([^\s(]+))\s+\(([^)]*)\)\s*$')
_STATUS_MESSAGES = re.compile(rb"\bMESSAGES\s+(\d+)\b", re.IGNORECASE)
_STATUS_UNSEEN = re.compile(rb"\bUNSEEN\s+(\d+)\b", re.IGNORECASE)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_DATE = r"\d{2}-[A-Z][a-z]{2}-\d{4}"
_UID_RANGE = r"UID (?:1:[1-9]\d*|[1-9]\d*:\*)"
_DATES = rf"(?:SINCE {_DATE}(?: BEFORE {_DATE})?|BEFORE {_DATE})"
_SEARCH = re.compile(
    rf"ALL"
    rf"|{_UID_RANGE}(?: {_DATES})?(?: UNSEEN)?(?: FLAGGED)?"
    rf"|{_DATES}(?: UNSEEN)?(?: FLAGGED)?"
    rf"|UNSEEN(?: FLAGGED)?"
    rf"|FLAGGED"
    rf"|CHARSET UTF-8 (?:{_UID_RANGE} )?(?:{_DATES} )?(?:UNSEEN )?(?:FLAGGED )?(?:TEXT|FROM|TO|SUBJECT)"
    r"|CHARSET UTF-8 HEADER (?:MESSAGE-ID|IN-REPLY-TO|REFERENCES)"
)


def _plain(arg) -> str:
    """Argomento senza le virgolette che alcune versioni di imaplib aggiungono."""
    text = arg.decode("ascii", "replace") if isinstance(arg, bytes) else str(arg)
    if len(text) > 1 and text[0] == text[-1] == '"':
        text = text[1:-1]
    return text


def _is_valid_uid_set(uid_set: str) -> bool:
    parts = uid_set.split(",")
    return 1 <= len(parts) <= FETCH_BATCH_SIZE and all(
        _UID_TOKEN.fullmatch(p) for p in parts
    )


def _fetch_records(data) -> list[list]:
    """Raggruppa le parti di imaplib per risposta FETCH: un letterale ne spezza una in più parti."""
    records: list[list] = []
    for part in data:
        if part is None:
            continue
        head = part[0] if isinstance(part, tuple) else part
        if not records or _FETCH_RECORD_START.match(head):
            records.append([part])
        else:
            records[-1].append(part)
    return records


def _parse_meta(line: bytes) -> tuple[int | None, str | None, bool | None, bool | None]:
    size = _RFC822_SIZE.search(line)
    date = _INTERNALDATE.search(line)
    flags = _FLAGS.search(line)
    received = None
    if date:
        with contextlib.suppress(ValueError):
            received = iso(
                datetime.datetime.strptime(
                    date[1].decode("ascii").strip(), "%d-%b-%Y %H:%M:%S %z"
                )
            )
    is_unread = None
    is_flagged = None
    if flags:
        tokens = {t.lower() for t in flags[1].split()}
        is_unread = b"\\seen" not in tokens
        is_flagged = b"\\flagged" in tokens
    return (int(size[1]) if size else None), received, is_unread, is_flagged


class _CommandGuard:
    drafts_folder = ""
    folders: frozenset = frozenset()

    def _command(self, name, *args):
        plain = [_plain(a) for a in args if a is not None]
        allowed = name in ("CAPABILITY", "LOGIN", "LOGOUT")
        if name == "LIST":
            allowed = plain == ["", "*"] or plain == [
                "",
                "*",
                "RETURN",
                f"(STATUS {STATUS_ITEMS})",
            ]
        elif name == "STATUS":
            allowed = (
                len(plain) == 2
                and plain[0] in self.folders
                and plain[1] == STATUS_ITEMS
            )
        elif name == "EXAMINE":
            allowed = len(plain) == 1 and plain[0] in self.folders
        elif name == "APPEND":
            allowed = bool(plain) and plain[0] == self.drafts_folder
        elif name == "UID" and plain:
            if plain[0] == "SEARCH":
                allowed = bool(_SEARCH.fullmatch(" ".join(plain[1:])))
            elif plain[0] == "FETCH" and len(plain) == 3:
                allowed = plain[2] in (
                    FETCH_META,
                    FETCH_BODYSTRUCTURE,
                    FETCH_HEADERS,
                    FETCH_FULL,
                ) and _is_valid_uid_set(plain[1])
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
    global _SSL_CONTEXT  # noqa: PLW0603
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
        if not _is_public_ip(str(info[4][0])):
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
    return f'"{folder}"' if any(c in folder for c in " ()") else folder


def _parse_list_entry(item) -> tuple[frozenset[str], str | None, str] | None:
    if isinstance(item, tuple):
        if (
            len(item) != 2
            or not isinstance(item[0], bytes)
            or not isinstance(item[1], bytes)
        ):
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


def _parse_status_counts(raw: bytes) -> tuple[int | None, int | None]:
    m_unseen = _STATUS_UNSEEN.search(raw)
    m_messages = _STATUS_MESSAGES.search(raw)
    unread = int(m_unseen.group(1)) if m_unseen else None
    total = int(m_messages.group(1)) if m_messages else None
    return unread, total


def _parse_status_responses(data) -> dict[str, tuple[int | None, int | None]]:
    counts: dict[str, tuple[int | None, int | None]] = {}
    if not data:
        return counts
    i = 0
    n = len(data)
    while i < n:
        item = data[i]
        if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], bytes):
            name = item[1].decode("utf-8", "replace")
            if i + 1 < n and isinstance(data[i + 1], bytes):
                counts[name] = _parse_status_counts(data[i + 1])
                i += 2
                continue
            i += 1
        elif isinstance(item, bytes):
            match = _STATUS_LINE.match(item.strip())
            if match:
                quoted_name, atom_name, body = match.groups()
                if quoted_name is not None:
                    name_bytes = quoted_name.replace(b'\\"', b'"').replace(
                        b"\\\\", b"\\"
                    )
                else:
                    name_bytes = atom_name
                name = name_bytes.decode("utf-8", "replace")
                counts[name] = _parse_status_counts(body)
            i += 1
        else:
            i += 1
    return counts


def _is_excluded_mailbox(
    name: str, flags: frozenset[str], delim: str | None, configured: frozenset[str]
) -> bool:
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


def _copy_key(headers: bytes) -> tuple | None:
    """Due messaggi sono copie solo se coincidono Message-ID valido, mittente, data e oggetto."""
    message_id = mime.message_id_header(headers)
    if not message_id:
        return None
    parsed = email.message_from_bytes(headers, policy=email.policy.compat32)
    return (
        message_id,
        *(str(parsed.get(name, "")).strip() for name in ("From", "Date", "Subject")),
    )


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
        if (
            isinstance(item, tuple)
            and item[0] == "ATOM"
            and item[1].upper() == "BODYSTRUCTURE"
            and i + 1 < len(nodes)
            and isinstance(nodes[i + 1], list)
        ):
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


def _bs_node_has_attachments(bs: list) -> bool:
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


def _bodystructure_has_attachments(data) -> bool | None:
    parsed = _parse_imap_sexp(data)
    if parsed is None:
        return None
    bs = _find_bodystructure(parsed)
    if bs is None:
        return None
    return _bs_node_has_attachments(bs)


def _split_fetch_responses(data) -> list[list]:
    groups: list[list] = []
    current: list = []
    for part in data:
        if part is None:
            continue
        if isinstance(part, tuple):
            current.append(part)
        elif isinstance(part, bytes):
            current.append(part)
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def _find_fetch_uid(nodes) -> int | None:
    for item in nodes:
        if isinstance(item, list):
            for i in range(len(item) - 1):
                key = item[i]
                if (
                    isinstance(key, tuple)
                    and key[0] == "ATOM"
                    and key[1].upper() == "UID"
                ):
                    val = _token_str(item[i + 1])
                    if val and _UID_TOKEN.fullmatch(val):
                        return int(val)
    return None


def _bodystructure_has_attachments_batch(data) -> dict[int, bool | None]:
    results: dict[int, bool | None] = {}
    for group in _split_fetch_responses(data):
        parsed = _parse_imap_sexp(group)
        if parsed is None:
            for part in group:
                chunk = part[0] if isinstance(part, tuple) else part
                if isinstance(chunk, bytes):
                    match = _UID_RE.search(chunk)
                    if match:
                        results[int(match[1])] = None
                        break
            continue
        uid = _find_fetch_uid(parsed)
        if uid is None:
            continue
        bs = _find_bodystructure(parsed)
        if bs is None:
            results.setdefault(uid, None)
        else:
            results[uid] = _bs_node_has_attachments(bs)
    return results


class _SearchTimedOut(GatewayError):
    """Internal sentinel indicating a batch wait hit the search deadline."""


class _MailboxUnavailable(GatewayError):
    """EXAMINE rifiutato: se l'elenco veniva dalla cache, la cartella può non esistere più."""


class _LoginGate:
    """Per una sola ricerca: il primo LOGIN va da solo e, dopo un rifiuto, non se ne tentano altri."""

    def __init__(self):
        self.lock = threading.Lock()
        self.accepted = False  # c'è almeno una connessione autenticata
        self.proven = (
            False  # un LOGIN di questa ricerca è riuscito: i successivi vanno insieme
        )
        self.refused = False

    def refusal(self) -> GatewayError:
        # Se c'è già una connessione autenticata (limite del server sulle connessioni in più,
        # o password cambiata dopo) la ricerca continua con quella.
        return GatewayError(
            "PROVIDER_UNAVAILABLE" if self.accepted else "AUTH_REQUIRED"
        )


@dataclasses.dataclass(frozen=True)
class _MailboxScan:
    mailbox: str
    validity: str
    exists: int | None
    uids: list[int]


class ImapPecProvider:
    kind = "pec"

    def __init__(
        self,
        address: str,
        host: str,
        port: int,
        drafts_folder: str,
        password: Callable[[], str],
        sent_folder: str | None = None,
        allowed_endpoints=ALLOWED_ENDPOINTS,
        connect: Callable[[str, int], imaplib.IMAP4] = tls_connect,
        max_idle: int = 4,
        idle_ttl: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        probe_after: float = 5.0,
        logout_timeout: float = 2.0,
        max_bodystructure_scan: int = MAX_BODYSTRUCTURE_SCAN,
        folder_cache_ttl: float = DEFAULT_FOLDER_CACHE_TTL,
        max_all_workers: int = DEFAULT_MAX_ALL_WORKERS,
        search_deadline: float = SEARCH_ALL_DEADLINE_SECONDS,
        status_deadline: float = DEFAULT_STATUS_DEADLINE,
    ):
        if (host, port) not in allowed_endpoints:
            raise ConfigError("host IMAP non in allowlist")
        if sent_folder is None:
            sent_folder = default_folders_for_host(host)[1]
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
        self._probe_after = probe_after
        self._logout_timeout = logout_timeout
        self._max_bodystructure_scan = max_bodystructure_scan
        self._folder_cache_ttl = folder_cache_ttl
        self._max_all_workers = max_all_workers
        self._search_deadline = search_deadline
        self._folder_cache: tuple[tuple[Folder, ...], bool, float] | None = None
        self._status_deadline = status_deadline
        self._idle: collections.deque[tuple[imaplib.IMAP4, float]] = collections.deque()
        self._pool_lock = threading.Lock()
        self._closed = False
        self._teardown_queue: queue.Queue[imaplib.IMAP4 | None] = queue.Queue(
            maxsize=max(max_idle * 4, 16)
        )
        self._teardown_lock = threading.Lock()
        self._teardown_thread: threading.Thread | None = None
        self._teardown_closed = False

    def _current_verified(self) -> frozenset[str]:
        with self._pool_lock:
            return frozenset(self._verified_folders)

    def _remember_verified(self, conn, names) -> None:
        with self._pool_lock:
            self._verified_folders.update(names)
            verified = frozenset(self._verified_folders)
        conn.folders = verified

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
                    if (
                        self._teardown_thread is None
                        or not self._teardown_thread.is_alive()
                    ):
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
            if (
                getsockopt is not None
                and getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0
            ):
                return False
            readable, _, errored = select.select([sock], [], [sock], 0)
            return not (readable or errored)
        except (OSError, ValueError):
            return False

    def _open(self, gate: _LoginGate | None = None) -> imaplib.IMAP4:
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
            if gate is not None and not gate.proven:
                with gate.lock:
                    if not gate.proven:
                        self._login(conn, password, gate)
                        return conn
            self._login(conn, password, gate)
            return conn
        except BaseException:
            self._enqueue_logout(conn)
            raise

    def _login(self, conn, password: str, gate: _LoginGate | None) -> None:
        if gate is not None and gate.refused:
            raise gate.refusal()
        try:
            conn.login(self.address, password)
        except (OSError, imaplib.IMAP4.abort):
            raise GatewayError("PROVIDER_UNAVAILABLE") from None
        except imaplib.IMAP4.error:
            if gate is None:
                raise GatewayError("AUTH_REQUIRED") from None
            gate.refused = True
            raise gate.refusal() from None
        if gate is not None:
            gate.accepted = gate.proven = True

    def _checkout_conn(
        self, gate: _LoginGate | None = None
    ) -> tuple[imaplib.IMAP4, bool]:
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
                return self._open(gate), False
            if not self._socket_healthy(conn):
                self._enqueue_logout(conn)
                continue
            if now - last_used < self._probe_after:
                conn.folders = self._current_verified()  # type: ignore[attr-defined]
                return conn, True
            try:
                status, _ = conn.capability()
                if status == "OK":
                    conn.folders = self._current_verified()  # type: ignore[attr-defined]
                    return conn, False
            except (OSError, imaplib.IMAP4.error):
                pass
            self._enqueue_logout(conn)

    def _checkout(self, gate: _LoginGate | None = None) -> imaplib.IMAP4:
        return self._checkout_conn(gate)[0]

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
            self._folder_cache = None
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
    def _session(self, gate: _LoginGate | None = None):
        conn = self._checkout(gate)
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
    def _read_session(self, mailbox: str):
        conn, unprobed = self._checkout_conn()
        healthy = False
        try:
            try:
                try:
                    validity, _ = self._examine_mailbox(conn, mailbox)
                except (OSError, imaplib.IMAP4.error):
                    if not unprobed:
                        raise
                    old = conn
                    conn = None  # type: ignore[assignment]  # not ours any more if _open fails
                    self._enqueue_logout(old)
                    conn = self._open()
                    validity, _ = self._examine_mailbox(conn, mailbox)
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

    def _cached_mailboxes(self) -> tuple[list[Folder], bool] | None:
        if self._folder_cache_ttl <= 0:
            return None
        now = self._clock()
        with self._pool_lock:
            if self._folder_cache is None:
                return None
            folders, truncated, cached_at = self._folder_cache
            if now - cached_at >= self._folder_cache_ttl:
                return None
            return list(folders), truncated

    def _list_mailboxes(
        self, conn, include_counts: bool = True
    ) -> tuple[list[Folder], bool, bool]:
        counts: dict[str, tuple[int | None, int | None]] = {}
        used_list_status = False
        healthy = True
        data = None
        if include_counts and "LIST-STATUS" in getattr(conn, "capabilities", ()):
            status, _ = conn._simple_command(
                "LIST", '""', "*", "RETURN", f"(STATUS {STATUS_ITEMS})"
            )
            if status == "OK":
                _, data = conn.response("LIST")
                _, status_data = conn.response("STATUS")
                counts = _parse_status_responses(status_data)
                used_list_status = True
        if not used_list_status:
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
        if include_counts and not used_list_status:
            deadline = self._clock() + self._status_deadline
            for name, _, _ in kept:
                if self._clock() >= deadline:
                    break
                try:
                    st, sdata = conn.status(_quoted(name), STATUS_ITEMS)
                except (OSError, imaplib.IMAP4.error):
                    healthy = False
                    break
                if st != "OK" or not sdata:
                    continue
                parsed_status = _parse_status_responses(sdata)
                if name in parsed_status:
                    counts[name] = parsed_status[name]
                elif len(parsed_status) == 1:
                    counts[name] = next(iter(parsed_status.values()))
        folders: list[Folder] = []
        for name, flags, delim in kept:
            if name == self._folders["inbox"] or name.upper() == "INBOX":
                role = "inbox"
            elif name == self._folders["sent"] or "\\sent" in flags:
                role = "sent"
            elif name == self._folders["drafts"] or "\\drafts" in flags:
                role = "drafts"
            elif "\\archive" in flags or name.strip().lower() in (
                "archive",
                "archivio",
            ):
                role = "archive"
            else:
                role = "custom"
            parent_native_id = None
            if delim and delim in name:
                parent = name.rsplit(delim, 1)[0]
                if parent in kept_names:
                    parent_native_id = parent
            unread_count, total_count = counts.get(name, (None, None))
            folders.append(
                Folder(
                    name,
                    one_line(name),
                    role,
                    parent_native_id,
                    unread_count=unread_count,
                    total_count=total_count,
                )
            )
        cached_at = self._clock()
        with self._pool_lock:
            self._folder_cache = (tuple(folders), truncated, cached_at)
        return folders, truncated, healthy

    def list_folders(self) -> tuple[list[Folder], bool]:
        conn = self._checkout()
        healthy = False
        try:
            try:
                folders, truncated, healthy = self._list_mailboxes(
                    conn, include_counts=True
                )
            except (OSError, imaplib.IMAP4.error):
                raise GatewayError("PROVIDER_UNAVAILABLE") from None
            return folders, truncated
        finally:
            if healthy:
                self._release(conn)
            else:
                self._enqueue_logout(conn)

    def _examine_mailbox(self, conn, mailbox: str) -> tuple[str, int | None]:
        verified = self._current_verified()
        if mailbox not in verified:
            raise GatewayError("NOT_FOUND")
        conn.folders = verified
        status, data = conn.select(_quoted(mailbox), readonly=True)  # EXAMINE
        if status != "OK":
            raise _MailboxUnavailable("PROVIDER_UNAVAILABLE")
        exists: int | None = None
        if data:
            for raw in reversed(data):
                if raw is None:
                    continue
                with contextlib.suppress(ValueError, TypeError):
                    exists = int(raw)
                    break
        _, validity = conn.response("UIDVALIDITY")
        validity_str = validity[0].decode("ascii") if validity and validity[0] else "0"
        return validity_str, exists

    def probe(self) -> None:
        """Verifica credenziali e accesso in sola lettura a INBOX senza cercare o scaricare messaggi."""
        with self._session() as conn:
            self._examine_mailbox(conn, self._folders["inbox"])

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

    def _meta(
        self, conn, uid: str
    ) -> tuple[int | None, str | None, bool | None, bool | None]:
        line = b" ".join(
            p[0] if isinstance(p, tuple) else p
            for p in self._fetch(conn, uid, FETCH_META)
        )
        return _parse_meta(line)

    def _batch_records(self, conn, uids: list[int], item: str):
        """(uid, testo, parti) di ogni risposta FETCH, in lotti di al più META_BATCH_SIZE UID."""
        for i in range(0, len(uids), META_BATCH_SIZE):
            uid_set = ",".join(str(u) for u in uids[i : i + META_BATCH_SIZE])
            status, data = conn.uid("FETCH", uid_set, item)
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
            for record in _fetch_records(data or []):
                text = b" ".join(p[0] if isinstance(p, tuple) else p for p in record)
                # "UID n" può comparire in un nome di allegato: si cerca fuori dalle virgolette
                # (i letterali sono già esclusi dal testo).
                uid_match = _UID_RE.search(_QUOTED.sub(b'""', text))
                if uid_match:
                    yield int(uid_match[1]), text, record

    def _meta_batch(
        self,
        conn,
        uids: list[int],
    ) -> dict[int, tuple[int | None, str | None, bool | None, bool | None]]:
        """Recupera i metadati per un elenco di UID in lotti di al più META_BATCH_SIZE."""
        out: dict[int, tuple[int | None, str | None, bool | None, bool | None]] = {}
        for uid, text, _ in self._batch_records(conn, uids, FETCH_META):
            # Il server può aggiungere quando vuole righe di soli FLAGS (RFC 3501 §7.4.2):
            # ogni riga aggiorna soltanto i campi che porta.
            old, new = out.get(uid, (None, None, None, None)), _parse_meta(text)
            out[uid] = (
                new[0] if new[0] is not None else old[0],
                new[1] if new[1] is not None else old[1],
                new[2] if new[2] is not None else old[2],
                new[3] if new[3] is not None else old[3],
            )
        return out

    def _literal_batch(self, conn, uids: list[int], item: str) -> dict[int, bytes]:
        out: dict[int, bytes] = {}
        for uid, _, record in self._batch_records(conn, uids, item):
            for part in record:
                if isinstance(part, tuple) and b"BODY[" in part[0].upper():
                    out[uid] = part[1]
        return out

    def _filter_uids_by_date(
        self,
        conn,
        uids: list[int],
        criteria: Criteria,
        target: int,
        deadline: float | None = None,
    ) -> tuple[
        list[tuple[int, tuple[int | None, str | None, bool | None, bool | None]]], bool
    ]:
        """Filtra gli UID per intervallo UTC in lotti di metadati, fermandosi a target + 1."""
        matched: list[
            tuple[int, tuple[int | None, str | None, bool | None, bool | None]]
        ] = []
        for i in range(0, len(uids), META_BATCH_SIZE):
            if deadline is not None:
                self._check_deadline(deadline)
            chunk = uids[i : i + META_BATCH_SIZE]
            batch = self._meta_batch(conn, chunk)
            for uid in chunk:
                meta = batch.get(uid)
                if meta is None or not in_range(
                    meta[1], criteria.after, criteria.before
                ):
                    continue
                if len(matched) < target:
                    matched.append((uid, meta))
                else:
                    return matched, True
        return matched, False

    def _has_attachments_batch(self, conn, uids: list[int]) -> dict[int, bool | None]:
        if not uids:
            return {}
        out: dict[int, bool | None] = {}
        for i in range(0, len(uids), FETCH_BATCH_SIZE):
            batch = uids[i : i + FETCH_BATCH_SIZE]
            uid_set = ",".join(str(uid) for uid in batch)
            status, data = conn.uid("FETCH", uid_set, FETCH_BODYSTRUCTURE)
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
            if data:
                out.update(_bodystructure_has_attachments_batch(data))
        return out

    def _uids_with_count(
        self,
        conn,
        criteria: Criteria,
        limit: int | None = None,
        max_uid: int | None = None,
        min_uid: int | None = None,
    ) -> tuple[list[int], int]:
        if max_uid is not None and max_uid < 1:
            return [], 0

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
            if min_uid is not None:
                uids = {u for u in uids if u >= min_uid}
            return uids

        base: list[str] = []
        if max_uid is not None:
            base += ["UID", f"1:{max_uid}"]
        elif min_uid is not None:
            base += ["UID", f"{max(min_uid, 1)}:*"]
        subday = is_subday(criteria.after) or is_subday(criteria.before)
        if criteria.after:
            after_day = as_utc(criteria.after).date()
            if subday:
                after_day -= datetime.timedelta(days=1)
            base += ["SINCE", _imap_date(after_day)]
        if criteria.before:
            before_day = as_utc(criteria.before).date()
            if subday:
                before_day += datetime.timedelta(days=2)
            base += ["BEFORE", _imap_date(before_day)]
        if criteria.unread_only:
            base.append("UNSEEN")
        if criteria.flagged_only:
            base.append("FLAGGED")

        # imaplib ammette un letterale per comando: ordina per selettività e interseca.
        filters = [
            (key, value)
            for key, value in (
                ("FROM", criteria.sender),
                ("TO", criteria.recipient),
                ("SUBJECT", criteria.subject),
                ("TEXT", criteria.text),
            )
            if value
        ]
        if filters:
            first_key, first_value = filters[0]
            found = run("CHARSET", "UTF-8", *base, first_key, literal=first_value)
            for key, value in filters[1:]:
                if not found:
                    return [], 0
                found &= run("CHARSET", "UTF-8", *base, key, literal=value)
        elif base:
            found = run(*base)
        else:
            found = run("ALL")

        if not found:
            return [], 0
        total = len(found)
        if limit is None:
            return sorted(found, reverse=criteria.order != "asc"), total
        if criteria.order == "asc":
            return heapq.nsmallest(limit + 1, found), total
        return heapq.nlargest(limit + 1, found), total

    def _uids(
        self,
        conn,
        criteria: Criteria,
        limit: int | None = None,
        max_uid: int | None = None,
        min_uid: int | None = None,
    ) -> list[int]:
        return self._uids_with_count(
            conn, criteria, limit=limit, max_uid=max_uid, min_uid=min_uid
        )[0]

    def _build_summaries(
        self,
        conn,
        folder: str,
        validity: str,
        uids: list[int],
        metas: dict[int, tuple[int | None, str | None, bool | None, bool | None]]
        | None = None,
        known_has_attachments: bool | None = None,
    ) -> list[Summary]:
        """Riepiloghi nell'ordine di `uids`; un UID sparito dopo la SEARCH viene saltato."""
        if not uids:
            return []
        if metas is None:
            metas = self._meta_batch(conn, uids)
        small: list[int] = []
        large: list[int] = []
        for uid in uids:
            if uid in metas:
                size = metas[uid][0]
                (
                    small if size is not None and size <= SNIPPET_MAX_BYTES else large
                ).append(uid)
        raws = self._literal_batch(conn, small, FETCH_FULL)
        raws.update(self._literal_batch(conn, large, FETCH_HEADERS))
        large_attachments: dict[int, bool | None] = {}
        if known_has_attachments is None:
            large_attachments = self._has_attachments_batch(conn, large)
        summaries: list[Summary] = []
        for uid in uids:
            if uid not in raws:
                continue
            size, received, is_unread, is_flagged = metas[uid]
            is_small = size is not None and size <= SNIPPET_MAX_BYTES
            # In elenco mittente e oggetto sono sempre quelli della busta ricevuta.
            parsed = mime.parse(raws[uid])
            if known_has_attachments is not None:
                has_att: bool | None = known_has_attachments
            elif is_small:
                has_att = bool(parsed.attachments)
            else:
                has_att = large_attachments.get(uid)
            summaries.append(
                Summary(
                    f"{folder}:{validity}:{uid}",
                    received,
                    size,
                    has_att,
                    parsed.subject,
                    parsed.sender,
                    parsed.to,
                    one_line(parsed.body, 300) if is_small else "",
                    thread_id=mime.thread_root(parsed),
                    is_unread=is_unread,
                    is_flagged=is_flagged,
                )
            )
        return summaries

    def _scan_attachments(
        self,
        conn,
        mailbox: str,
        validity: str,
        criteria: Criteria,
        max_uid: int | None,
        limit: int,
        scan_budget: int,
        results: list[Summary],
        *,
        min_uid: int | None = None,
    ) -> tuple[int, int | None, bool]:
        has_date_bounds = criteria.after is not None or criteria.before is not None
        uids = self._uids(
            conn,
            criteria,
            limit=None if has_date_bounds else scan_budget,
            max_uid=max_uid,
            min_uid=min_uid,
        )
        return self._scan_attachment_uids(
            conn, mailbox, validity, criteria, uids, limit, scan_budget, results
        )

    def _scan_attachment_uids(
        self,
        conn,
        mailbox: str,
        validity: str,
        criteria: Criteria,
        uids: list[int],
        limit: int,
        scan_budget: int,
        results: list[Summary],
        *,
        deadline: float | None = None,
    ) -> tuple[int, int | None, bool]:
        has_date_bounds = criteria.after is not None or criteria.before is not None
        scanned = 0
        last_scanned: int | None = None
        pos = 0
        while pos < len(uids):
            if len(results) >= limit or scanned >= scan_budget:
                return scanned, last_scanned, True
            if deadline is not None:
                self._check_deadline(deadline)
            chunk = uids[pos : pos + min(FETCH_BATCH_SIZE, scan_budget - scanned)]
            pos += len(chunk)

            metas: dict[int, tuple] = {}
            targets = chunk
            if has_date_bounds:
                batch = self._meta_batch(conn, chunk)
                for uid in chunk:
                    meta = batch.get(uid)
                    if meta is not None and in_range(
                        meta[1], criteria.after, criteria.before
                    ):
                        metas[uid] = meta
                targets = list(metas)

            attached = self._has_attachments_batch(conn, targets)

            matched: list[int] = []
            full = False
            for uid in chunk:
                if len(results) + len(matched) >= limit:
                    full = True
                    break
                scanned += 1
                last_scanned = uid
                if attached.get(uid) is True:
                    matched.append(uid)
            results += self._build_summaries(
                conn,
                mailbox,
                validity,
                matched,
                metas={uid: metas[uid] for uid in matched} if has_date_bounds else None,
                known_has_attachments=True,
            )
            if deadline is not None:
                self._check_deadline(deadline)
            if full:
                return scanned, last_scanned, True
        return scanned, last_scanned, False

    def _ordered_mailboxes_from(
        self, folders: list[Folder], list_truncated: bool
    ) -> tuple[list[str], bool]:
        names = [f.native_id for f in folders]
        if not names:
            names = list(self._folders.values())
        preferred = [
            self._folders["inbox"],
            self._folders["sent"],
            self._folders["drafts"],
        ]
        ordered = [m for m in preferred if m in names]
        ordered += sorted(m for m in names if m not in ordered)
        return ordered[:MAX_ALL_MAILBOXES], (
            list_truncated or len(ordered) > MAX_ALL_MAILBOXES
        )

    def _ordered_mailboxes(
        self, conn=None, *, force_refresh: bool = False, gate: _LoginGate | None = None
    ) -> tuple[list[str], bool, bool]:
        """Cartelle da scandire, se l'elenco viene dalla cache e se è stato troncato."""
        if not force_refresh:
            cached = self._cached_mailboxes()
            if cached is not None:
                ordered, truncated = self._ordered_mailboxes_from(*cached)
                return ordered, True, truncated
        if conn is not None:
            folders, list_truncated, _ = self._list_mailboxes(
                conn, include_counts=False
            )
        else:
            with self._session(gate) as c:
                folders, list_truncated, _ = self._list_mailboxes(
                    c, include_counts=False
                )
        ordered, truncated = self._ordered_mailboxes_from(folders, list_truncated)
        return ordered, False, truncated

    def _check_deadline(self, deadline: float) -> None:
        if self._clock() >= deadline:
            raise GatewayError("PROVIDER_UNAVAILABLE")

    def _scan_mailbox(
        self,
        mailbox: str,
        criteria: Criteria,
        uid_limit: int | None,
        max_uid: int | None,
        min_uid: int | None,
        deadline: float,
        gate: _LoginGate,
    ) -> _MailboxScan:
        self._check_deadline(deadline)
        with self._session(gate) as conn:
            validity, exists = self._examine_mailbox(conn, mailbox)
            if exists == 0:
                return _MailboxScan(mailbox, validity, 0, [])
            self._check_deadline(deadline)
            uids = self._uids(
                conn, criteria, limit=uid_limit, max_uid=max_uid, min_uid=min_uid
            )
            return _MailboxScan(mailbox, validity, exists, uids)

    def _scan_batch(
        self,
        specs: list[tuple[str, int | None, int | None, int | None]],
        criteria: Criteria,
        active_workers: int,
        deadline: float,
        pool: concurrent.futures.ThreadPoolExecutor | None,
        gate: _LoginGate,
        cached_list: bool,
    ) -> tuple[list[_MailboxScan], int]:
        pending = list(range(len(specs)))
        outcomes: list[_MailboxScan | None] = [None] * len(specs)

        while pending:
            self._check_deadline(deadline)
            if active_workers <= 1 or len(pending) == 1 or pool is None:
                for pos in pending:
                    self._check_deadline(deadline)
                    mailbox, uid_limit, max_uid, min_uid = specs[pos]
                    outcomes[pos] = self._scan_mailbox(
                        mailbox, criteria, uid_limit, max_uid, min_uid, deadline, gate
                    )
                break

            chunk = pending[:active_workers]
            future_to_pos = {
                pool.submit(
                    self._scan_mailbox,
                    specs[pos][0],
                    criteria,
                    specs[pos][1],
                    specs[pos][2],
                    specs[pos][3],
                    deadline,
                    gate,
                ): pos
                for pos in chunk
            }
            remaining_time = max(0.0, deadline - self._clock())
            done, not_done = concurrent.futures.wait(
                future_to_pos, timeout=remaining_time
            )
            if not_done or self._clock() >= deadline:
                for fut in not_done:
                    fut.cancel()
                raise _SearchTimedOut("PROVIDER_UNAVAILABLE")

            failed: list[tuple[int, GatewayError]] = []
            succeeded = 0
            for fut in done:
                pos = future_to_pos[fut]
                try:
                    outcomes[pos] = fut.result()
                    succeeded += 1
                except GatewayError as exc:
                    # Credenziali rifiutate non si ritentano. Con un elenco in cache, una cartella
                    # rifiutata va prima ricontrollata con un LIST fresco.
                    stale = cached_list and isinstance(exc, _MailboxUnavailable)
                    if exc.code == "PROVIDER_UNAVAILABLE" and not stale:
                        failed.append((pos, exc))
                    else:
                        raise
            if not failed:
                pending = pending[len(chunk) :]
                continue
            self._check_deadline(deadline)
            if active_workers <= 1:
                raise failed[0][1]
            if succeeded > 0:
                active_workers = max(1, min(active_workers - 1, succeeded))
            else:
                active_workers = max(1, active_workers // 2)
            failed_positions = sorted(pos for pos, _ in failed)
            pending = failed_positions + pending[len(chunk) :]

        return [item for item in outcomes if item is not None], active_workers

    def _search_all(
        self, criteria: Criteria, limit: int, cursor: str | None
    ) -> SearchResult:
        deadline = self._clock() + self._search_deadline
        gate = _LoginGate()
        with self._pool_lock:
            cached_at_start = self._folder_cache
            gate.accepted = bool(
                self._idle
            )  # connessioni già autenticate, ancora utilizzabili
        try:
            return self._search_all_once(criteria, limit, cursor, deadline, gate)
        except _MailboxUnavailable:
            if cached_at_start is None:
                raise
            # Cartella cancellata o rinominata da un altro client: un solo giro con l'elenco nuovo.
            with self._pool_lock:
                self._folder_cache = None
            return self._search_all_once(criteria, limit, cursor, deadline, gate)

    def _search_all_once(
        self,
        criteria: Criteria,
        limit: int,
        cursor: str | None,
        deadline: float,
        gate: _LoginGate,
    ) -> SearchResult:
        start_idx = 0
        target: str | None = None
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
            if (
                not isinstance(target, str)
                or not isinstance(resume_validity, str)
                or (
                    resume_uid is not None
                    and (
                        not isinstance(resume_uid, int) or isinstance(resume_uid, bool)
                    )
                )
            ):
                raise GatewayError("CURSOR_EXPIRED")

        self._check_deadline(deadline)
        mailboxes, from_cache, mailboxes_truncated = self._ordered_mailboxes(gate=gate)
        if target is not None:
            if target not in mailboxes and from_cache:
                self._check_deadline(deadline)
                mailboxes, from_cache, mailboxes_truncated = self._ordered_mailboxes(
                    force_refresh=True, gate=gate
                )
            if target not in mailboxes:
                raise GatewayError("CURSOR_EXPIRED")
            start_idx = mailboxes.index(target)

        results: list[Summary] = []
        scanned = 0
        has_date_bounds = criteria.after is not None or criteria.before is not None
        pool_cap = self._max_idle if self._max_idle > 0 else 1
        active_workers = max(1, min(self._max_all_workers, pool_cap))
        total_remaining = len(mailboxes) - start_idx
        pool = (
            concurrent.futures.ThreadPoolExecutor(
                max_workers=active_workers, thread_name_prefix="imap-pec-search"
            )
            if active_workers > 1 and total_remaining > 1
            else None
        )
        timed_out = False
        try:
            idx = start_idx
            while idx < len(mailboxes):
                self._check_deadline(deadline)
                batch_size = active_workers
                batch_end = min(len(mailboxes), idx + batch_size)
                specs: list[tuple[str, int | None, int | None, int | None]] = []
                if not criteria.has_attachments:
                    batch_uid_limit = (
                        None if has_date_bounds else max(1, limit - len(results))
                    )
                else:
                    batch_uid_limit = (
                        None
                        if has_date_bounds
                        else max(1, self._max_bodystructure_scan - scanned)
                    )
                for b_idx in range(idx, batch_end):
                    max_uid = None
                    min_uid = None
                    if b_idx == start_idx and resume_uid is not None:
                        if criteria.order == "asc":
                            min_uid = resume_uid + 1
                        else:
                            max_uid = resume_uid - 1
                    specs.append((mailboxes[b_idx], batch_uid_limit, max_uid, min_uid))

                batch_scans, active_workers = self._scan_batch(
                    specs, criteria, active_workers, deadline, pool, gate, from_cache
                )

                for offset, scan in enumerate(batch_scans):
                    cur_idx = idx + offset
                    mailbox = scan.mailbox
                    validity = scan.validity
                    if (
                        cur_idx == start_idx
                        and resume_validity is not None
                        and validity != resume_validity
                    ):
                        raise GatewayError("CURSOR_EXPIRED")
                    uids = scan.uids
                    if not uids:
                        continue

                    max_uid = specs[offset][2]
                    min_uid = specs[offset][3]
                    if not criteria.has_attachments:
                        remaining = limit - len(results)
                        if remaining == 0 and not has_date_bounds:
                            return SearchResult(
                                results,
                                json.dumps({"m": mailbox, "v": validity, "u": None}),
                            )
                        self._check_deadline(deadline)
                        with self._session(gate) as conn:
                            cur_validity, cur_exists = self._examine_mailbox(
                                conn, mailbox
                            )
                            if cur_validity != validity:
                                if (
                                    cur_idx == start_idx
                                    and resume_validity is not None
                                    and cur_validity != resume_validity
                                ):
                                    raise GatewayError("CURSOR_EXPIRED")
                                validity = cur_validity
                                if cur_exists == 0:
                                    continue
                                uids = self._uids(
                                    conn,
                                    criteria,
                                    limit=None
                                    if has_date_bounds
                                    else max(1, remaining),
                                    max_uid=max_uid,
                                    min_uid=min_uid,
                                )
                                if not uids:
                                    continue
                            if remaining == 0:
                                _, has_more = self._filter_uids_by_date(
                                    conn, uids, criteria, 0, deadline
                                )
                                if has_more:
                                    return SearchResult(
                                        results,
                                        json.dumps(
                                            {"m": mailbox, "v": validity, "u": None}
                                        ),
                                    )
                                continue
                            if not has_date_bounds:
                                taken = uids[:remaining]
                                self._check_deadline(deadline)
                                results += self._build_summaries(
                                    conn, mailbox, validity, taken
                                )
                                self._check_deadline(deadline)
                                if len(uids) > len(taken):
                                    return SearchResult(
                                        results,
                                        json.dumps(
                                            {
                                                "m": mailbox,
                                                "v": validity,
                                                "u": taken[-1],
                                            }
                                        ),
                                    )
                                continue
                            metas, has_more = self._filter_uids_by_date(
                                conn, uids, criteria, remaining, deadline
                            )
                            self._check_deadline(deadline)
                            results += self._build_summaries(
                                conn,
                                mailbox,
                                validity,
                                [uid for uid, _ in metas],
                                metas=dict(metas),
                            )
                            self._check_deadline(deadline)
                            if has_more and metas:
                                return SearchResult(
                                    results,
                                    json.dumps(
                                        {"m": mailbox, "v": validity, "u": metas[-1][0]}
                                    ),
                                )
                    else:
                        scan_budget = self._max_bodystructure_scan - scanned
                        if scan_budget <= 0 or len(results) >= limit:
                            return SearchResult(
                                results,
                                json.dumps({"m": mailbox, "v": validity, "u": None}),
                            )
                        self._check_deadline(deadline)
                        with self._session(gate) as conn:
                            cur_validity, cur_exists = self._examine_mailbox(
                                conn, mailbox
                            )
                            if cur_validity != validity:
                                if (
                                    cur_idx == start_idx
                                    and resume_validity is not None
                                    and cur_validity != resume_validity
                                ):
                                    raise GatewayError("CURSOR_EXPIRED")
                                validity = cur_validity
                                if cur_exists == 0:
                                    continue
                                uids = self._uids(
                                    conn,
                                    criteria,
                                    limit=None if has_date_bounds else scan_budget,
                                    max_uid=max_uid,
                                    min_uid=min_uid,
                                )
                                if not uids:
                                    continue
                            step_scanned, last_scanned, stopped_early = (
                                self._scan_attachment_uids(
                                    conn,
                                    mailbox,
                                    validity,
                                    criteria,
                                    uids,
                                    limit,
                                    scan_budget,
                                    results,
                                    deadline=deadline,
                                )
                            )
                            scanned += step_scanned
                            if stopped_early:
                                return SearchResult(
                                    results,
                                    json.dumps(
                                        {"m": mailbox, "v": validity, "u": last_scanned}
                                    ),
                                )
                idx = batch_end
            # Totale certo solo se questa è la prima pagina e ogni cartella è stata controllata.
            total_count = (
                len(results) if cursor is None and not mailboxes_truncated else None
            )
            return SearchResult(results, None, total_count=total_count)
        except _SearchTimedOut:
            timed_out = True
            raise GatewayError("PROVIDER_UNAVAILABLE") from None
        except GatewayError:
            if self._clock() >= deadline:
                timed_out = True
            raise
        finally:
            if pool is not None:
                pool.shutdown(wait=not timed_out, cancel_futures=timed_out)

    def search(
        self, criteria: Criteria, limit: int, cursor: str | None
    ) -> SearchResult:
        if criteria.folder == "all" and criteria.folder_native_id is None:
            return self._search_all(criteria, limit, cursor)
        mailbox = (
            criteria.folder_native_id
            if criteria.folder_native_id is not None
            else self._folders[criteria.folder]
        )
        with self._read_session(mailbox) as (conn, validity):
            max_uid = None
            min_uid = None
            if cursor:
                previous, _, last = cursor.partition(":")
                if previous != validity:
                    raise GatewayError("CURSOR_EXPIRED")
                last_uid = int(last)
                if criteria.order == "asc":
                    min_uid = last_uid + 1
                else:
                    max_uid = last_uid - 1
                    if max_uid < 1:
                        return SearchResult(
                            [], None, total_count=None, total_estimate=None
                        )
            has_date_bounds = criteria.after is not None or criteria.before is not None
            results: list[Summary] = []
            if not criteria.has_attachments:
                if not has_date_bounds:
                    uids, total_found = self._uids_with_count(
                        conn, criteria, limit=limit, max_uid=max_uid, min_uid=min_uid
                    )
                    page = uids[:limit]
                    results = self._build_summaries(conn, mailbox, validity, page)
                    more = f"{validity}:{page[-1]}" if len(uids) > limit else None
                    total_count = total_found if cursor is None else None
                    return SearchResult(
                        results, more, total_count=total_count, total_estimate=None
                    )
                uids = self._uids(
                    conn, criteria, limit=None, max_uid=max_uid, min_uid=min_uid
                )
                metas, has_more = self._filter_uids_by_date(conn, uids, criteria, limit)
                results = self._build_summaries(
                    conn,
                    mailbox,
                    validity,
                    [uid for uid, _ in metas],
                    metas=dict(metas),
                )
                more = f"{validity}:{metas[-1][0]}" if has_more and metas else None
                total_count = len(results) if cursor is None and not has_more else None
                return SearchResult(
                    results, more, total_count=total_count, total_estimate=None
                )

            results = []
            _, last_scanned, stopped_early = self._scan_attachments(
                conn,
                mailbox,
                validity,
                criteria,
                max_uid,
                limit,
                self._max_bodystructure_scan,
                results,
                min_uid=min_uid,
            )
            more = (
                f"{validity}:{last_scanned}"
                if stopped_early and last_scanned is not None
                else None
            )
            total_count = len(results) if cursor is None and not stopped_early else None
            return SearchResult(
                results, more, total_count=total_count, total_estimate=None
            )

    def _fetch_uid(self, conn, uid: str, native_id: str | None = None) -> Fetched:
        size, received, _, _ = self._meta(conn, uid)
        if size is not None and size > MAX_MESSAGE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        raw = self._literal(conn, uid, FETCH_FULL)
        if len(raw) > MAX_MESSAGE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        return Fetched(
            raw, received, mime.thread_root_headers(raw), native_id=native_id
        )

    def fetch(self, native_id: str) -> Fetched:
        mailbox, validity, uid = native_id.rsplit(":", 2)
        with self._read_session(mailbox) as (conn, current_validity):
            if current_validity != validity:
                raise GatewayError("NOT_FOUND")
            return self._fetch_uid(conn, uid, native_id)

    def _trash_mailboxes(self, conn) -> list[str]:
        """Cestino e posta indesiderata: le cartelle che l'elenco normale esclude."""
        status, data = conn.list('""', "*")
        if status != "OK":
            raise GatewayError("PROVIDER_UNAVAILABLE")
        configured = frozenset(self._folders.values())
        names: list[str] = []
        for item in data or []:
            parsed = _parse_list_entry(item) if item is not None else None
            if parsed is None:
                continue
            flags, delim, name = parsed
            if (
                "\\noselect" not in flags
                and name not in names
                and name not in configured
                and _is_excluded_mailbox(name, flags, delim, configured)
            ):
                names.append(name)
        names = names[:MAX_FOLDERS]
        self._remember_verified(
            conn, names
        )  # i loro message_id restituiti vanno poi letti
        return names

    def fetch_thread(
        self,
        native_thread_id: str,
        limit: int,
        start_id: str | None = None,
        include_trash_and_spam: bool = False,
    ) -> Thread:
        if not mime._MESSAGE_ID.fullmatch(native_thread_id):
            raise GatewayError("NOT_FOUND")
        candidates: list[
            tuple
        ] = []  # (data, rango cartella, uid, cartella, validity, dimensione, chiave)
        capped = False
        with self._session() as conn:
            mailboxes = [self._folders["inbox"], self._folders["sent"]]
            if include_trash_and_spam:
                mailboxes += self._trash_mailboxes(conn)
            for rank, mailbox in enumerate(mailboxes):
                validity, _ = self._examine_mailbox(conn, mailbox)
                found: set[int] = set()
                for header in ("MESSAGE-ID", "IN-REPLY-TO", "REFERENCES"):
                    conn.literal = native_thread_id.encode("utf-8")
                    status, data = conn.uid(
                        "SEARCH", "CHARSET", "UTF-8", "HEADER", header
                    )
                    if status != "OK":
                        raise GatewayError("PROVIDER_UNAVAILABLE")
                    found.update(int(u) for u in (data[0] or b"").split())
                uids = sorted(found)
                if len(uids) > MAX_THREAD_SCAN:
                    uids, capped = uids[-MAX_THREAD_SCAN:], True
                for uid in uids:
                    size, received, _, _ = self._meta(conn, str(uid))
                    key = _copy_key(self._literal(conn, str(uid), FETCH_HEADERS))
                    candidates.append(
                        (received or "", rank, uid, mailbox, validity, size, key)
                    )
            candidates.sort(key=lambda item: item[:3])

            # Le copie si uniscono PRIMA di contare e di tagliare: non nascondono altri messaggi.
            unique: list[tuple] = []
            seen: set[tuple] = set()
            for item in candidates:
                if item[6] is not None:
                    if item[6] in seen:
                        continue
                    seen.add(item[6])
                unique.append(item)
            ids = [
                f"{mailbox}:{validity}:{uid}"
                for _, _, uid, mailbox, validity, _, _ in unique
            ]
            page, next_id = thread_window(unique, ids, start_id, limit)

            results: list[Fetched] = []
            current_mailbox: str | None = None
            for received, _, uid, mailbox, validity, size, _ in page:
                if size is not None and size > MAX_MESSAGE_BYTES:
                    raise GatewayError("LIMIT_EXCEEDED")
                if mailbox != current_mailbox:
                    if self._examine_mailbox(conn, mailbox)[0] != validity:
                        raise GatewayError("NOT_FOUND")
                    current_mailbox = mailbox
                raw = self._literal(conn, str(uid), FETCH_FULL)
                if len(raw) > MAX_MESSAGE_BYTES:
                    raise GatewayError("LIMIT_EXCEEDED")
                results.append(
                    Fetched(
                        raw,
                        received or None,
                        native_thread_id,
                        native_id=f"{mailbox}:{validity}:{uid}",
                    )
                )
        limits = [
            "only_inbox_sent_trash_and_spam"
            if include_trash_and_spam
            else "only_inbox_and_sent",
            "replies_without_references_may_be_missing",
        ]
        if capped:
            limits.append("scan_limit_reached")
        return Thread(
            results,
            len(unique),
            next_id,
            duplicates=len(candidates) - len(unique),
            limits=tuple(limits),
        )

    def fetch_many(
        self,
        native_ids: list[str],
        deadline: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> dict[str, Fetched | GatewayError]:
        now = clock or self._clock
        by_folder: dict[str, list[tuple[str, str, str]]] = {}
        for native_id in native_ids:
            folder, validity, uid = native_id.rsplit(":", 2)
            by_folder.setdefault(folder, []).append((native_id, validity, uid))

        results: dict[str, Fetched | GatewayError] = {}
        for folder, items in by_folder.items():
            if deadline is not None and now() >= deadline:
                for native_id, _, _ in items:
                    results[native_id] = GatewayError("PROVIDER_UNAVAILABLE")
                continue
            try:
                with self._read_session(folder) as (conn, current_validity):
                    for native_id, validity, uid in items:
                        if deadline is not None and now() >= deadline:
                            results[native_id] = GatewayError("PROVIDER_UNAVAILABLE")
                            continue
                        if current_validity != validity:
                            results[native_id] = GatewayError("NOT_FOUND")
                            continue
                        try:
                            results[native_id] = self._fetch_uid(conn, uid, native_id)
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
                status, _ = conn.append(
                    _quoted(self._folders["drafts"]), "(\\Draft)", None, message
                )
            except (OSError, imaplib.IMAP4.abort):
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None  # mai ritentare
            if status != "OK":
                raise GatewayError("PROVIDER_UNAVAILABLE")
