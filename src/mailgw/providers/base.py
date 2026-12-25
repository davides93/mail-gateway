import datetime
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
from typing import Protocol

from ..sanitize import clean_text, one_line

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_FOLDERS = 200
MAX_QUOTED_DRAFT_CHARS = 50_000
FOLDERS = ("inbox", "sent", "drafts", "all")
ORDERS = ("desc", "asc")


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
