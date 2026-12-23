"""Parsing MIME comune a tutti i provider (tutti restituiscono RFC 5322 grezzo)."""
import email
import email.parser
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.utils import getaddresses

from .calendar_ics import (
    MAX_CALENDAR_EVENTS,
    MAX_CALENDAR_PART_BYTES,
    MAX_CALENDAR_TOTAL_BYTES,
    CalendarEvent,
    is_calendar_part,
    parse_ics,
)
from .sanitize import clean_text, html_to_text_and_links, one_line

MAX_PARTS = 200
MAX_DEPTH = 20
MAX_ATTACHED_MESSAGES = 5
MAX_ATTACHED_MESSAGE_DEPTH = 3
MAX_ATTACHED_BODY_CHARS = 4_000
MAX_ATTACHED_ATTACHMENTS = 50
ATTACHED_HEADERS_WARNING = (
    "Intestazioni del messaggio allegato non verificate: "
    "mittente, destinatari, oggetto e data possono essere falsificati."
)
_CONTENT_TYPE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,60}/[a-z0-9][a-z0-9.+-]{0,80}")
_MESSAGE_ID = re.compile(r"<[!-;=?-~]{1,250}>")


@dataclass
class Attachment:
    name: str
    content_type: str
    data: bytes
    unreadable: bool = False  # contenuto non estratto: resta vuoto


@dataclass
class AttachedMessage:
    subject: str = ""
    sender: str = ""
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    date: str = ""
    body: str = ""
    body_truncated: bool = False
    attachments: list[dict[str, object]] = field(default_factory=list)
    calendar_events: list[CalendarEvent] = field(default_factory=list)
    attached_messages: list["AttachedMessage"] = field(default_factory=list)
    headers_warning: str = ATTACHED_HEADERS_WARNING

    def to_dict(self) -> dict:
        return {
            "headers_warning": self.headers_warning,
            "subject": self.subject,
            "from": self.sender,
            "to": list(self.to),
            "cc": list(self.cc),
            "date_header": self.date,
            "body_text": self.body,
            "body_truncated": self.body_truncated,
            "attachments": list(self.attachments),
            "calendar_events": [e.to_dict() for e in self.calendar_events],
            "attached_messages": [m.to_dict() for m in self.attached_messages],
        }

    def to_compact_dict(self) -> dict:
        return {
            "headers_warning": self.headers_warning,
            "subject": self.subject,
            "from": self.sender,
            "to": list(self.to),
            "cc": list(self.cc),
            "date_header": self.date,
            "attachments_count": len(self.attachments),
            "calendar_events": [e.to_compact_dict() for e in self.calendar_events],
            "attached_messages": [m.to_compact_dict() for m in self.attached_messages],
        }


@dataclass
class ParsedMessage:
    subject: str = ""
    sender: str = ""
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    reply_to: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    body: str = ""
    body_source: str = "message"
    envelope_from: str = ""  # PEC: mittente della busta, distinto da quello interno
    links: list[dict[str, str]] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    calendar_events: list[CalendarEvent] = field(default_factory=list)
    attached_messages: list[AttachedMessage] = field(default_factory=list)
    calendar_truncated: bool = False  # parti non esaminate o eventi saltati per i limiti


@dataclass
class _CalendarBudget:
    """Limiti calendario di un'email, condivisi con le email allegate."""

    events_left: int = MAX_CALENDAR_EVENTS
    bytes_left: int = MAX_CALENDAR_TOTAL_BYTES
    truncated: bool = False

    def extract(self, part, data: bytes) -> list[CalendarEvent]:
        if not data:
            return []
        if self.events_left <= 0 or len(data) > min(MAX_CALENDAR_PART_BYTES, self.bytes_left):
            self.truncated = True
            return []
        self.bytes_left -= len(data)  # prima dell'analisi: conta anche se non escono eventi
        events = parse_ics(
            data,
            charset=part.get_content_charset(),
            content_type_method=_content_type_method(part),
            limit=self.events_left + 1,  # uno in più per sapere se ne restano fuori
        )
        if len(events) > self.events_left:
            self.truncated = True
            del events[self.events_left:]
        self.events_left -= len(events)
        return events


def decode_words(raw: str) -> str:
    try:
        return one_line(str(make_header(decode_header(raw))))
    except Exception:
        return one_line(raw)


def _raw_header(msg, name: str) -> str:
    # raw_items evita il parser strutturato, che può sollevare su input malformati.
    for key, value in msg.raw_items():
        if key.lower() == name:
            return str(value)
    return ""


def addresses(raw: str) -> list[str]:
    try:
        pairs = getaddresses([raw])
        found = [one_line(f"{decode_words(n)} <{a}>" if n else a, 320) for n, a in pairs if n or a]
    except Exception:
        found = []
    return (found or ([one_line(decode_words(raw), 320)] if raw.strip() else []))[:50]


def _leaves(part, budget: _CalendarBudget, depth=0):
    if depth > MAX_DEPTH:
        budget.truncated = True
        return
    if part.get_content_maintype() == "multipart" and part.is_multipart():
        for child in part.get_payload():
            yield from _leaves(child, budget, depth + 1)
    else:
        yield part


def _payload(part) -> bytes:
    if part.is_multipart():  # message/rfc822
        payload = part.get_payload()
        if not isinstance(payload, list):
            return b""
        chunks = []
        for child in payload:
            if hasattr(child, "as_bytes"):
                chunks.append(child.as_bytes())
        return b"".join(chunks)
    return part.get_payload(decode=True) or b""


def _decode(part) -> str:
    data = _payload(part)
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def _content_type_method(part) -> str:
    try:
        param = part.get_param("method")
    except Exception:
        return ""
    if isinstance(param, tuple):
        param = param[-1]
    return str(param) if param else ""


def _extract_attached_message(
    part,
    data: bytes,
    *,
    depth: int,
    attached_budget: list[int],
    calendar_budget: _CalendarBudget,
) -> AttachedMessage | None:
    try:
        child_msg = None
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for item in payload:
                    if isinstance(item, email.message.Message):
                        child_msg = item
                        break
        elif data.strip():
            child_msg = email.message_from_bytes(data, policy=policy.compat32)
        if child_msg is None:
            return None
        attached_budget[0] -= 1
        parsed = _walk(
            child_msg,
            _attached_depth=depth + 1,
            _attached_budget=attached_budget,
            _calendar_budget=calendar_budget,
        )
        body_truncated = len(parsed.body) > MAX_ATTACHED_BODY_CHARS
        meta_attachments = [
            {
                "filename": one_line(a.name),
                "mime_type": a.content_type,
                "size_bytes": len(a.data),
            }
            for a in parsed.attachments[:MAX_ATTACHED_ATTACHMENTS]
        ]
        return AttachedMessage(
            subject=parsed.subject,
            sender=parsed.sender,
            to=parsed.to,
            cc=parsed.cc,
            date=parsed.date,
            body=parsed.body[:MAX_ATTACHED_BODY_CHARS],
            body_truncated=body_truncated,
            attachments=meta_attachments,
            calendar_events=parsed.calendar_events,
            attached_messages=parsed.attached_messages,
        )
    except Exception:
        calendar_budget.truncated = True
        return None


def _walk(
    msg,
    *,
    _attached_depth: int = 0,
    _attached_budget: list[int] | None = None,
    _calendar_budget: _CalendarBudget | None = None,
    _skip_attached: bool = False,
) -> ParsedMessage:
    if _attached_budget is None:
        _attached_budget = [MAX_ATTACHED_MESSAGES]
    if _calendar_budget is None:
        _calendar_budget = _CalendarBudget()
    plain, html, attachments = [], [], []
    calendar_events: list[CalendarEvent] = []
    attached_messages: list[AttachedMessage] = []
    for index, part in enumerate(_leaves(msg, _calendar_budget)):
        if index >= MAX_PARTS:
            _calendar_budget.truncated = True
            break
        kind = part.get_content_type().lower()
        name = part.get_filename()
        disposition = part.get_content_disposition()
        if name is None and disposition != "attachment" and kind in ("text/plain", "text/html"):
            (plain if kind == "text/plain" else html).append(_decode(part))
            continue
        decoded_name = decode_words(str(name)) if name else "allegato"
        unreadable = False
        try:
            data = _payload(part)
        except Exception:  # per esempio un'allegata annidata oltre il limite di ricorsione
            data, unreadable = b"", True
        attachments.append(Attachment(
            name=decoded_name,
            content_type=kind if _CONTENT_TYPE.fullmatch(kind) else "application/octet-stream",
            data=data,
            unreadable=unreadable,
        ))
        if is_calendar_part(kind, decoded_name if name else None):
            # La prima lettura di una busta PEC butta via i suoi eventi: non li analizza.
            if not _skip_attached:
                calendar_events.extend(_calendar_budget.extract(part, data))
        elif kind == "message/rfc822" and not _skip_attached:
            if _attached_depth >= MAX_ATTACHED_MESSAGE_DEPTH or _attached_budget[0] <= 0:
                _calendar_budget.truncated = True
                continue
            attached = _extract_attached_message(
                part,
                data,
                depth=_attached_depth,
                attached_budget=_attached_budget,
                calendar_budget=_calendar_budget,
            )
            if attached is not None:
                attached_messages.append(attached)
    message_id = _raw_header(msg, "message-id").strip()
    html_text, links = html_to_text_and_links("\n".join(html)) if html else ("", [])
    return ParsedMessage(
        subject=decode_words(_raw_header(msg, "subject")),
        sender=one_line(decode_words(_raw_header(msg, "from")), 320),
        to=addresses(_raw_header(msg, "to")),
        cc=addresses(_raw_header(msg, "cc")),
        reply_to=addresses(_raw_header(msg, "reply-to")),
        date=decode_words(_raw_header(msg, "date")),
        message_id=message_id if _MESSAGE_ID.fullmatch(message_id) else "",
        body=clean_text("\n".join(plain)) if plain else html_text,
        links=links,
        attachments=attachments,
        calendar_events=calendar_events,
        attached_messages=attached_messages,
        calendar_truncated=_calendar_budget.truncated,
    )


UNREADABLE = "[Messaggio non leggibile: struttura non valida]"


def _unreadable(raw: bytes) -> ParsedMessage:
    """Solo le intestazioni, se almeno quelle si leggono."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    parsed = ParsedMessage(body=UNREADABLE, calendar_truncated=True)  # nessuna parte esaminata
    try:
        msg = email.parser.BytesHeaderParser(policy=policy.compat32).parsebytes(head)
        parsed.subject = decode_words(_raw_header(msg, "subject"))
        parsed.sender = one_line(decode_words(_raw_header(msg, "from")), 320)
        parsed.to = addresses(_raw_header(msg, "to"))
        parsed.reply_to = addresses(_raw_header(msg, "reply-to"))
        parsed.date = decode_words(_raw_header(msg, "date"))
    except Exception:
        pass
    return parsed


def parse(raw: bytes, pec: bool = False) -> ParsedMessage:
    """Non solleva mai: un'email ostile non deve far fallire le altre.

    Con `pec`, il contenuto di postacert.eml è usato solo se la busta si dichiara PEC.
    La firma NON è verificata: quell'intestazione non prova l'autenticità.
    """
    try:
        message = email.message_from_bytes(raw, policy=policy.compat32)
        is_pec_envelope = pec and _raw_header(message, "x-trasporto").strip().lower() == "posta-certificata"
        outer = _walk(message, _skip_attached=is_pec_envelope)
        if is_pec_envelope:
            for attachment in outer.attachments:
                if attachment.name.lower() == "postacert.eml":
                    inner = _walk(email.message_from_bytes(attachment.data, policy=policy.compat32))
                    inner.calendar_truncated = inner.calendar_truncated or attachment.unreadable
                    inner.body_source = "pec_inner"
                    inner.envelope_from = outer.sender
                    inner.message_id = outer.message_id
                    inner.attachments = outer.attachments + inner.attachments
                    return inner
            outer = _walk(message)
        return outer
    except Exception:  # RecursionError compreso
        return _unreadable(raw)
