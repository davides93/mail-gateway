from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import datetime
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
import threading
import time
from typing import Protocol, TypeVar

from ..errors import GatewayError
from ..sanitize import clean_text, one_line

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_FOLDERS = 200
MAX_QUOTED_DRAFT_CHARS = 50_000
DEFAULT_FETCH_WORKERS = 4
FOLDERS = ("inbox", "sent", "drafts", "all")
ORDERS = ("desc", "asc")
_PER_ITEM_FETCH_ERRORS = frozenset({"NOT_FOUND", "LIMIT_EXCEEDED", "PROVIDER_UNAVAILABLE"})

_K = TypeVar("_K")
_V = TypeVar("_V")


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
