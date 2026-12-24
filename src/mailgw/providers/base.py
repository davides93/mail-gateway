import collections
from collections.abc import Callable, Iterable
import datetime
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
import secrets
import threading
from typing import Protocol

from ..errors import GatewayError
from ..sanitize import clean_text, one_line

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_FOLDERS = 200
MAX_QUOTED_DRAFT_CHARS = 50_000
MAX_ASC_SCAN = 1000
MAX_ASC_CURSORS = 64
ASC_LIMIT_EXCEEDED_MESSAGE = (
    "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date"
)
FOLDERS = ("inbox", "sent", "drafts", "all")
ORDERS = ("desc", "asc")


@dataclass
class Folder:
    native_id: str
    display_name: str
    role: str
    parent_native_id: str | None = None


@dataclass
class Criteria:
    folder: str = "inbox"
    folder_native_id: str | None = None
    text: str = ""
    sender: str = ""
    recipient: str = ""
    subject: str = ""
    after: datetime.datetime | None = None
    before: datetime.datetime | None = None
    order: str = "desc"
    unread_only: bool = False
    flagged_only: bool = False
    has_attachments: bool = False


@dataclass
class Summary:
    native_id: str
    received_at: str | None
    size_bytes: int | None
    has_attachments: bool | None
    subject: str = ""
    sender: str = ""
    to: list[str] = field(default_factory=list)
    snippet: str = ""
    is_unread: bool | None = None
    is_flagged: bool | None = None


@dataclass
class Fetched:
    raw: bytes
    received_at: str | None = None
    thread_id: str | None = None


@dataclass
class Draft:
    to: list[str]
    cc: list[str]
    subject: str
    body: str
    in_reply_to: str = ""
    references: list[str] = field(default_factory=list)
    thread_id: str | None = None
    reply_to_native_id: str | None = None
    quote_original: bool = False
    reply_all: bool = False


class Provider(Protocol):
    """Superficie completa di un provider. Non esiste send/delete/move/flag."""

    kind: str
    address: str

    def list_folders(self) -> tuple[list[Folder], bool]: ...
    def search(self, criteria: Criteria, limit: int, cursor: str | None
               ) -> tuple[list[Summary], str | None]: ...
    def fetch(self, native_id: str) -> Fetched: ...
    def create_draft(self, draft: Draft) -> None: ...


def as_utc(moment: datetime.datetime | datetime.date) -> datetime.datetime:
    if isinstance(moment, datetime.datetime):
        return moment.astimezone(datetime.timezone.utc)
    return datetime.datetime(moment.year, moment.month, moment.day, tzinfo=datetime.timezone.utc)


def iso(moment: datetime.datetime | datetime.date) -> str:
    return as_utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_utc(moment: datetime.datetime | datetime.date) -> str:
    utc = as_utc(moment)
    if utc.microsecond:
        return utc.isoformat().replace("+00:00", "Z")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_subday(moment: datetime.datetime | datetime.date | None) -> bool:
    if not isinstance(moment, datetime.datetime):
        return False
    utc = moment.astimezone(datetime.timezone.utc)
    return (utc.hour, utc.minute, utc.second, utc.microsecond) != (0, 0, 0, 0)


def parse_utc(value: str | None) -> datetime.datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.timezone.utc)


def in_range(received_at: str | None,
             after: datetime.datetime | datetime.date | None,
             before: datetime.datetime | datetime.date | None) -> bool:
    if after is None and before is None:
        return True
    moment = parse_utc(received_at)
    if moment is None:
        return False
    if after is not None and moment < as_utc(after):
        return False
    if before is not None and moment >= as_utc(before):
        return False
    return True


class AscCursorCache[T]:
    """Thread-safe LRU cache for ascending search scan results."""

    def __init__(self, max_entries: int = MAX_ASC_CURSORS) -> None:
        self._max_entries = max_entries
        self._entries: collections.OrderedDict[str, list[T]] = collections.OrderedDict()
        self._lock = threading.Lock()

    def store(self, items: list[T]) -> str:
        scan_id = secrets.token_hex(12)
        with self._lock:
            self._entries[scan_id] = items
            self._entries.move_to_end(scan_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        return scan_id

    def load(self, cursor: str) -> tuple[str, list[T], int]:
        parts = cursor.split(":")
        if (
            len(parts) != 3
            or parts[0] != "asc"
            or not (parts[2].isascii() and parts[2].isdigit())
        ):
            raise GatewayError("CURSOR_EXPIRED")
        scan_id, offset = parts[1], int(parts[2])
        with self._lock:
            items = self._entries.get(scan_id)
            if items is None:
                raise GatewayError("CURSOR_EXPIRED")
            self._entries.move_to_end(scan_id)
        return scan_id, items, offset

    @staticmethod
    def format_cursor(scan_id: str, offset: int) -> str:
        return f"asc:{scan_id}:{offset}"


def collect_asc_pages[T](
    fetch_page: Callable[[int, str | None], tuple[Iterable[T], str | None]],
    *,
    max_scan: int,
    max_page_size: int,
) -> list[T]:
    items: list[T] = []
    token: str | None = None
    for _ in range(max_scan + 2):
        remaining = max_scan - len(items)
        page_items, token = fetch_page(min(max_page_size, remaining + 1), token)
        items.extend(page_items)
        if len(items) > max_scan:
            raise GatewayError("LIMIT_EXCEEDED", ASC_LIMIT_EXCEEDED_MESSAGE)
        if not token:
            break
        if len(items) >= max_scan:
            raise GatewayError("LIMIT_EXCEEDED", ASC_LIMIT_EXCEEDED_MESSAGE)
    else:
        raise GatewayError("LIMIT_EXCEEDED", ASC_LIMIT_EXCEEDED_MESSAGE)
    return items


def build_quoted_body(reply_body: str, sender: str, date: str, original_body: str,
                      limit: int = MAX_QUOTED_DRAFT_CHARS) -> str:
    """Costruisce un blocco citato in testo semplice sanificato con prefisso '> ' e lunghezza limitata."""
    clean_sender = one_line(sender, 320)
    clean_date = one_line(date, 120)
    if clean_date and clean_sender:
        header = f"On {clean_date}, {clean_sender} wrote:"
    elif clean_sender:
        header = f"{clean_sender} wrote:"
    elif clean_date:
        header = f"On {clean_date}:"
    else:
        header = "Original message:"
    sanitized = clean_text(original_body.replace("\u2028", "\n").replace("\u2029", "\n"))
    quoted = "\n".join(f"> {line}" for line in sanitized.split("\n"))
    prefix = f"{reply_body}\n\n{header}\n"
    combined = prefix + quoted
    if len(combined) <= limit:
        return combined
    marker = "\n> [...]"
    budget = limit - len(prefix) - len(marker)
    if budget <= 0:
        return (prefix + "> [...]")[:limit]
    return prefix + quoted[:budget] + marker


def build_rfc822(sender: str, draft: Draft) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(draft.to)
    if draft.cc:
        msg["Cc"] = ", ".join(draft.cc)
    msg["Subject"] = draft.subject
    if draft.in_reply_to:
        msg["In-Reply-To"] = draft.in_reply_to
    references = draft.references or ([draft.in_reply_to] if draft.in_reply_to else [])
    if references:
        msg["References"] = " ".join(references)
    msg.set_content(draft.body)  # solo text/plain
    return msg.as_bytes(policy=SMTP)
