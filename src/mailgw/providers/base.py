import datetime
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
from typing import Protocol

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_FOLDERS = 200
FOLDERS = ("inbox", "sent", "drafts", "all")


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
    subject: str = ""
    after: datetime.date | None = None
    before: datetime.date | None = None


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
    thread_id: str | None = None
    reply_to_native_id: str | None = None


class Provider(Protocol):
    """Superficie completa di un provider. Non esiste send/delete/move/flag."""

    kind: str
    address: str
    supports_reply: bool

    def list_folders(self) -> tuple[list[Folder], bool]: ...
    def search(self, criteria: Criteria, limit: int, cursor: str | None
               ) -> tuple[list[Summary], str | None]: ...
    def fetch(self, native_id: str) -> Fetched: ...
    def create_draft(self, draft: Draft) -> None: ...


def iso(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_rfc822(sender: str, draft: Draft) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(draft.to)
    if draft.cc:
        msg["Cc"] = ", ".join(draft.cc)
    msg["Subject"] = draft.subject
    if draft.in_reply_to:
        msg["In-Reply-To"] = draft.in_reply_to
        msg["References"] = draft.in_reply_to
    msg.set_content(draft.body)  # solo text/plain
    return msg.as_bytes(policy=SMTP)
