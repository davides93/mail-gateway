import collections
from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import datetime
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
import secrets
import threading
import time
from typing import Protocol, TypeVar

from ..errors import GatewayError
from ..sanitize import clean_text, one_line

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_THREAD_SCAN = 500  # messaggi esaminati al massimo per conversazione: oltre, si dichiara
MAX_FOLDERS = 200
MAX_QUOTED_DRAFT_CHARS = 50_000
MAX_ASC_SCAN = 1000
MAX_ASC_CURSORS = 64
ASC_LIMIT_EXCEEDED_MESSAGE = (
    "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date"
)
DEFAULT_FETCH_WORKERS = 4
FOLDERS = ("inbox", "sent", "drafts", "all")
ORDERS = ("desc", "asc")
_PER_ITEM_FETCH_ERRORS = frozenset({"NOT_FOUND", "LIMIT_EXCEEDED", "PROVIDER_UNAVAILABLE"})

_K = TypeVar("_K")
_V = TypeVar("_V")


def opt_int(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


@dataclass
class Folder:
    native_id: str
    display_name: str
    role: str
    parent_native_id: str | None = None
    unread_count: int | None = None
    total_count: int | None = None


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
    thread_id: str | None = None
    is_unread: bool | None = None
    is_flagged: bool | None = None


@dataclass
class SearchResult:
    messages: list[Summary]
    next_cursor: str | None = None
    total_count: int | None = None
    total_estimate: int | None = None

    def __iter__(self):
        yield self.messages
        yield self.next_cursor


@dataclass
class Fetched:
    raw: bytes
    received_at: str | None = None
    thread_id: str | None = None
    native_id: str | None = None


@dataclass
class Thread:
    """Una pagina di conversazione, in ordine cronologico."""

    messages: list[Fetched]
    total: int                       # messaggi leggibili, con le opzioni della richiesta
    next_id: str | None = None       # native_id del primo messaggio dopo la pagina
    duplicates: int = 0              # copie identiche unite in una
    limits: tuple[str, ...] = ()     # codici fissi dei limiti che restano

    def __len__(self) -> int:
        return len(self.messages)


def thread_window(items: list, ids: list[str], start_id: str | None, limit: int
                  ) -> tuple[list, str | None]:
    """Gli elementi da `start_id` (o dall'inizio), al massimo `limit`, e l'id da cui riprendere."""
    start = 0
    if start_id is not None:
        if start_id not in ids:
            raise GatewayError("CURSOR_EXPIRED")
        start = ids.index(start_id)
    end = start + limit
    return items[start:end], ids[end] if end < len(ids) else None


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
               ) -> SearchResult: ...
    def fetch(self, native_id: str) -> Fetched: ...
    def fetch_thread(self, native_thread_id: str, limit: int, start_id: str | None = None,
                     include_trash_and_spam: bool = False) -> Thread: ...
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


def run_concurrent_batch(
    tasks: list[tuple[_K, Callable[[], _V]]],
    *,
    max_workers: int = DEFAULT_FETCH_WORKERS,
    deadline: float | None = None,
    clock: Callable[[], float] | None = None,
    thread_name_prefix: str = "mailgw-fetch",
) -> dict[_K, _V | GatewayError]:
    """Esegue un batch di task in parallelo con concorrenza limitata e rispetto della deadline."""
    if not tasks:
        return {}
    now = clock or time.monotonic
    if deadline is not None and now() >= deadline:
        return {key: GatewayError("PROVIDER_UNAVAILABLE") for key, _ in tasks}

    workers = max(1, min(max_workers, len(tasks)))
    if workers == 1:
        results: dict[_K, _V | GatewayError] = {}
        for key, fn in tasks:
            if deadline is not None and now() >= deadline:
                results[key] = GatewayError("PROVIDER_UNAVAILABLE")
                continue
            try:
                results[key] = fn()
            except GatewayError as exc:
                if exc.code in _PER_ITEM_FETCH_ERRORS:
                    results[key] = GatewayError(exc.code)
                else:
                    raise
        return results

    results = {}
    abort_event = threading.Event()

    def _run(fn: Callable[[], _V]) -> _V | GatewayError | None:
        if abort_event.is_set():
            return None
        if deadline is not None and now() >= deadline:
            return GatewayError("PROVIDER_UNAVAILABLE")
        try:
            return fn()
        except GatewayError as exc:
            if exc.code in _PER_ITEM_FETCH_ERRORS:
                return GatewayError(exc.code)
            abort_event.set()
            raise

    executor = ThreadPoolExecutor(
        max_workers=workers,
        thread_name_prefix=thread_name_prefix,
    )
    timed_out = False
    try:
        future_to_key = {executor.submit(_run, fn): key for key, fn in tasks}
        pending = set(future_to_key)
        while pending:
            if deadline is not None:
                remaining = deadline - now()
                if remaining <= 0:
                    timed_out = True
                    break
                done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
                if not done:
                    timed_out = True
                    break
            else:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                key = future_to_key[future]
                try:
                    outcome = future.result()
                except BaseException:
                    abort_event.set()
                    for f in pending:
                        f.cancel()
                    raise
                if outcome is not None:
                    results[key] = outcome
        if timed_out:
            abort_event.set()
            for f in pending:
                f.cancel()
    finally:
        executor.shutdown(wait=not timed_out, cancel_futures=True)

    for key, _ in tasks:
        results.setdefault(key, GatewayError("PROVIDER_UNAVAILABLE"))
    return results
