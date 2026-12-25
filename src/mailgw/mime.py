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
from .charsets import SafeMessage, decode_text, safe_charset
from .sanitize import MAX_HEADER_CHARS, clean_text, html_to_text_and_links, one_line

MAX_PARTS = 200
MAX_DEPTH = 20
MAX_REFERENCES = 20
MAX_AUTH_HEADERS = 5
MAX_CURATED_HEADERS_TOTAL_CHARS = 2_500
_TRIAGE_HEADER_MAP = (
    ("list-unsubscribe", "list_unsubscribe"),
    ("list-unsubscribe-post", "list_unsubscribe_post"),
    ("list-id", "list_id"),
    ("auto-submitted", "auto_submitted"),
    ("precedence", "precedence"),
)
_TRIAGE_HEADER_LOOKUP = dict(_TRIAGE_HEADER_MAP)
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
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_URL_TOKEN = re.compile(r"<?https?://\S+>?", re.IGNORECASE)
_NON_WORD = re.compile(r"[\W_]+")
_LOW_VALUE_TEXT_PLACEHOLDERS = (
    "view this email in your browser",
    "view this message in your browser",
    "view in browser",
    "view in your browser",
    "view as a web page",
    "view online",
    "open this email in a browser",
    "having trouble viewing this email",
    "if you cannot see this email",
    "if you are unable to view",
    "does not support html",
    "doesn't support html",
    "html-capable email",
    "html compatible email",
    "html-compatible email",
    "enable html",
    "viewed in html",
    "requires html",
    "requires an html",
    "plain text version is not available",
    "plain-text version is not available",
    "no plain text version",
    "this email contains html",
    "this message contains html",
    "visualizza nel browser",
    "visualizza questa email nel browser",
    "non visualizzi correttamente",
    "non supporta html",
)
_LOW_VALUE_TEXT_FOOTER_MARKERS = (
    "unsubscribe",
    "manage preferences",
    "email preferences",
    "privacy policy",
    "terms of service",
    "all rights reserved",
    "copyright",
    "you are receiving this email",
    "sent to",
    "disiscriviti",
)


def cap_references(ids: list[str], limit: int = MAX_REFERENCES) -> list[str]:
    """Deduplica mantenendo l'ordine e limita la catena tenendo radice e ID più recenti."""
    deduped = list(dict.fromkeys(ids))
    if len(deduped) <= limit:
        return deduped
    return [deduped[0], *deduped[-(limit - 1) :]]


@dataclass
class Attachment:
    name: str
    content_type: str
    data: bytes
    charset: str | None = None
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
    in_reply_to: str = ""
    references: list[str] = field(default_factory=list)
    body: str = ""
    body_source: str = "message"
    envelope_from: str = ""  # PEC: mittente della busta, distinto da quello interno
    links: list[dict[str, str]] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    auth_headers: list[str] = field(default_factory=list)
    triage_headers: dict[str, str] = field(default_factory=dict)
    calendar_events: list[CalendarEvent] = field(default_factory=list)
    attached_messages: list[AttachedMessage] = field(default_factory=list)
    calendar_truncated: bool = (
        False  # parti non esaminate o eventi saltati per i limiti
    )


@dataclass
class _CalendarBudget:
    """Limiti calendario di un'email, condivisi con le email allegate."""

    events_left: int = MAX_CALENDAR_EVENTS
    bytes_left: int = MAX_CALENDAR_TOTAL_BYTES
    truncated: bool = False

    def extract(self, part, data: bytes) -> list[CalendarEvent]:
        if not data:
            return []
        if self.events_left <= 0 or len(data) > min(
            MAX_CALENDAR_PART_BYTES, self.bytes_left
        ):
            self.truncated = True
            return []
        self.bytes_left -= len(
            data
        )  # prima dell'analisi: conta anche se non escono eventi
        events = parse_ics(
            data,
            charset=part.get_content_charset(),
            content_type_method=_content_type_method(part),
            limit=self.events_left + 1,  # uno in più per sapere se ne restano fuori
        )
        if len(events) > self.events_left:
            self.truncated = True
            del events[self.events_left :]
        self.events_left -= len(events)
        return events


def _safe_word(chunk, charset: str | None):
    """Riscrive in utf-8 le parole codificate il cui charset non va usato."""
    if charset is None or safe_charset(charset) == charset:
        return chunk, charset
    return decode_text(chunk, "utf-8").encode("utf-8"), "utf-8"


def decode_words(raw: str) -> str:
    try:
        words = [_safe_word(chunk, charset) for chunk, charset in decode_header(raw)]
        return one_line(str(make_header(words)))
    except Exception:  # noqa: BLE001
        return one_line(raw)


def _raw_header(msg, name: str) -> str:
    # raw_items evita il parser strutturato, che può sollevare su input malformati.
    for key, value in msg.raw_items():
        if key.lower() == name:
            return str(value)
    return ""


def _extract_curated_headers(msg) -> tuple[list[str], dict[str, str]]:
    auth_headers: list[str] = []
    triage_found: dict[str, str] = {}
    for key, value in msg.raw_items():
        lower = key.lower()
        if lower == "authentication-results":
            if len(auth_headers) < MAX_AUTH_HEADERS:
                cleaned = one_line(str(value), MAX_HEADER_CHARS)
                if cleaned:
                    auth_headers.append(cleaned)
        elif lower in _TRIAGE_HEADER_LOOKUP:
            field_name = _TRIAGE_HEADER_LOOKUP[lower]
            if field_name not in triage_found:
                cleaned = one_line(str(value), MAX_HEADER_CHARS)
                if cleaned:
                    triage_found[field_name] = cleaned
    triage_headers = {
        field_name: triage_found[field_name]
        for _, field_name in _TRIAGE_HEADER_MAP
        if field_name in triage_found
    }
    return auth_headers, triage_headers


def _apply_header_budget(
    auth_headers: list[str],
    triage_headers: dict[str, str],
    budget: int = MAX_CURATED_HEADERS_TOTAL_CHARS,
) -> tuple[list[str], dict[str, str]]:
    remaining = max(0, budget)
    kept_auth: list[str] = []
    for value in auth_headers:
        if remaining <= 0:
            break
        chunk = value[:remaining]
        if chunk:
            kept_auth.append(chunk)
            remaining -= len(chunk)
    kept_triage: dict[str, str] = {}
    for _, field_name in _TRIAGE_HEADER_MAP:
        if remaining <= 0:
            break
        header = triage_headers.get(field_name)
        if not header:
            continue
        chunk = header[:remaining]
        if chunk:
            kept_triage[field_name] = chunk
            remaining -= len(chunk)
    return kept_auth, kept_triage


def addresses(raw: str) -> list[str]:
    try:
        pairs = getaddresses([raw])
        found = [
            one_line(f"{decode_words(n)} <{a}>" if n else a, 320)
            for n, a in pairs
            if n or a
        ]
    except Exception:  # noqa: BLE001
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


def decode_bytes(data: bytes, charset: str | None = None) -> str:
    return decode_text(data, charset)


def _decode(part) -> str:
    return decode_bytes(_payload(part), part.get_content_charset())


def _is_low_value_plain(plain_text: str, html_text: str) -> bool:
    if not plain_text.strip():
        return True
    without_comments = _HTML_COMMENT.sub("", plain_text)
    if not without_comments.strip():
        return True
    normalized = " ".join(without_comments.lower().split())
    if not any(marker in normalized for marker in _LOW_VALUE_TEXT_PLACEHOLDERS):
        return False
    substantive_chars = 0
    for line in without_comments.splitlines():
        line_norm = " ".join(line.lower().split())
        if not line_norm:
            continue
        if any(m in line_norm for m in _LOW_VALUE_TEXT_PLACEHOLDERS):
            continue
        if any(m in line_norm for m in _LOW_VALUE_TEXT_FOOTER_MARKERS):
            continue
        stripped = _NON_WORD.sub("", _URL_TOKEN.sub("", line_norm))
        substantive_chars += len(stripped)
        if substantive_chars > 80:
            return False
    return substantive_chars == 0 or len(html_text) > len(plain_text)


def _select_body(plain_text: str, html_text: str) -> str:
    if html_text.strip() and _is_low_value_plain(plain_text, html_text):
        return html_text
    return plain_text


def _content_type_method(part) -> str:
    try:
        param = part.get_param("method")
    except Exception:  # noqa: BLE001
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
            child_msg = email.message_from_bytes(
                data, _class=SafeMessage, policy=policy.compat32
            )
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
    except Exception:  # noqa: BLE001
        calendar_budget.truncated = True
        return None


def _walk(
    msg,
    *,
    apply_budget: bool = True,
    _attached_depth: int = 0,
    _attached_budget: list[int] | None = None,
    _calendar_budget: _CalendarBudget | None = None,
    _skip_attached: bool = False,
) -> ParsedMessage:
    if _attached_budget is None:
        _attached_budget = [MAX_ATTACHED_MESSAGES]
    if _calendar_budget is None:
        _calendar_budget = _CalendarBudget()
    plain: list[str] = []
    html: list[str] = []
    attachments: list[Attachment] = []
    calendar_events: list[CalendarEvent] = []
    attached_messages: list[AttachedMessage] = []
    for index, part in enumerate(_leaves(msg, _calendar_budget)):
        if index >= MAX_PARTS:
            _calendar_budget.truncated = True
            break
        kind = part.get_content_type().lower()
        name = part.get_filename()
        disposition = part.get_content_disposition()
        if (
            name is None
            and disposition != "attachment"
            and kind in ("text/plain", "text/html")
        ):
            (plain if kind == "text/plain" else html).append(_decode(part))
            continue
        raw_charset = part.get_content_charset()
        charset = (
            raw_charset.strip()
            if isinstance(raw_charset, str) and raw_charset.strip()
            else None
        )
        decoded_name = decode_words(str(name)) if name else "allegato"
        unreadable = False
        try:
            data = _payload(part)
        except (
            Exception  # noqa: BLE001
        ):  # per esempio un'allegata annidata oltre il limite di ricorsione
            data, unreadable = b"", True
        attachments.append(
            Attachment(
                name=decoded_name,
                content_type=kind
                if _CONTENT_TYPE.fullmatch(kind)
                else "application/octet-stream",
                data=data,
                charset=charset,
                unreadable=unreadable,
            )
        )
        if is_calendar_part(kind, decoded_name if name else None):
            # La prima lettura di una busta PEC butta via i suoi eventi: non li analizza.
            if not _skip_attached:
                calendar_events.extend(_calendar_budget.extract(part, data))
        elif kind == "message/rfc822" and not _skip_attached:
            if (
                _attached_depth >= MAX_ATTACHED_MESSAGE_DEPTH
                or _attached_budget[0] <= 0
            ):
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
    in_reply_to_ids = _MESSAGE_ID.findall(_raw_header(msg, "in-reply-to"))
    references = cap_references(_MESSAGE_ID.findall(_raw_header(msg, "references")))
    plain_text = clean_text("\n".join(plain))
    html_text, links = html_to_text_and_links("\n".join(html)) if html else ("", [])
    auth_headers, triage_headers = _extract_curated_headers(msg)
    if apply_budget:
        auth_headers, triage_headers = _apply_header_budget(
            auth_headers, triage_headers
        )
    return ParsedMessage(
        subject=decode_words(_raw_header(msg, "subject")),
        sender=one_line(decode_words(_raw_header(msg, "from")), 320),
        to=addresses(_raw_header(msg, "to")),
        cc=addresses(_raw_header(msg, "cc")),
        reply_to=addresses(_raw_header(msg, "reply-to")),
        date=decode_words(_raw_header(msg, "date")),
        message_id=message_id if _MESSAGE_ID.fullmatch(message_id) else "",
        in_reply_to=in_reply_to_ids[0] if in_reply_to_ids else "",
        references=references,
        body=_select_body(plain_text, html_text),
        links=links,
        attachments=attachments,
        auth_headers=auth_headers,
        triage_headers=triage_headers,
        calendar_events=calendar_events,
        attached_messages=attached_messages,
        calendar_truncated=_calendar_budget.truncated,
    )


def thread_root(parsed: ParsedMessage) -> str | None:
    """Radice canonica del thread RFC 5322 (primo References, altrimenti In-Reply-To o Message-ID)."""
    if parsed.references:
        return parsed.references[0]
    if parsed.in_reply_to:
        return parsed.in_reply_to
    if parsed.message_id:
        return parsed.message_id
    return None


def message_id_header(raw: bytes) -> str:
    """Estrae l'intestazione Message-ID esterna se valida, altrimenti stringa vuota."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    try:
        msg = email.parser.BytesHeaderParser(policy=policy.compat32).parsebytes(head)
    except Exception:  # noqa: BLE001
        return ""
    message_id = _raw_header(msg, "message-id").strip()
    return message_id if _MESSAGE_ID.fullmatch(message_id) else ""


def thread_root_headers(raw: bytes) -> str | None:
    """Estrae la radice del thread dalle sole intestazioni esterne senza decodificare il corpo."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    try:
        msg = email.parser.BytesHeaderParser(policy=policy.compat32).parsebytes(head)
    except Exception:  # noqa: BLE001
        return None
    references = _MESSAGE_ID.findall(_raw_header(msg, "references"))[:50]
    if references:
        return references[0]
    in_reply_to = _MESSAGE_ID.search(_raw_header(msg, "in-reply-to"))
    if in_reply_to:
        return in_reply_to.group(0)
    message_id = _raw_header(msg, "message-id").strip()
    return message_id if _MESSAGE_ID.fullmatch(message_id) else None


UNREADABLE = "[Messaggio non leggibile: struttura non valida]"


def _unreadable(raw: bytes) -> ParsedMessage:
    """Solo le intestazioni, se almeno quelle si leggono."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    parsed = ParsedMessage(
        body=UNREADABLE, calendar_truncated=True
    )  # nessuna parte esaminata
    try:
        msg = email.parser.BytesHeaderParser(
            SafeMessage, policy=policy.compat32
        ).parsebytes(head)
        parsed.subject = decode_words(_raw_header(msg, "subject"))
        parsed.sender = one_line(decode_words(_raw_header(msg, "from")), 320)
        parsed.to = addresses(_raw_header(msg, "to"))
        parsed.reply_to = addresses(_raw_header(msg, "reply-to"))
        parsed.date = decode_words(_raw_header(msg, "date"))
        auth_headers, triage_headers = _extract_curated_headers(msg)
        parsed.auth_headers, parsed.triage_headers = _apply_header_budget(
            auth_headers, triage_headers
        )
    except Exception:  # noqa: BLE001
        pass
    return parsed


def parse(raw: bytes, pec: bool = False) -> ParsedMessage:
    """Non solleva mai: un'email ostile non deve far fallire le altre.

    Con `pec`, il contenuto di postacert.eml è usato solo se la busta si dichiara PEC.
    La firma NON è verificata: quell'intestazione non prova l'autenticità.
    """
    try:
        message = email.message_from_bytes(
            raw, _class=SafeMessage, policy=policy.compat32
        )
        is_pec_envelope = (
            pec
            and _raw_header(message, "x-trasporto").strip().lower()
            == "posta-certificata"
        )
        outer = _walk(message, apply_budget=False, _skip_attached=is_pec_envelope)
        if is_pec_envelope:
            for attachment in outer.attachments:
                if attachment.name.lower() == "postacert.eml":
                    inner = _walk(
                        email.message_from_bytes(
                            attachment.data, _class=SafeMessage, policy=policy.compat32
                        ),
                        apply_budget=False,
                    )
                    inner.calendar_truncated = (
                        inner.calendar_truncated or attachment.unreadable
                    )
                    inner.body_source = "pec_inner"
                    inner.envelope_from = outer.sender
                    inner.message_id = outer.message_id
                    inner.in_reply_to = inner.in_reply_to or outer.in_reply_to
                    inner.references = inner.references or outer.references
                    inner.attachments = outer.attachments + inner.attachments
                    inner.auth_headers, inner.triage_headers = _apply_header_budget(
                        outer.auth_headers, inner.triage_headers
                    )
                    return inner
            outer = _walk(message, apply_budget=False)
        outer.auth_headers, outer.triage_headers = _apply_header_budget(
            outer.auth_headers, outer.triage_headers
        )
        return outer
    except Exception:  # RecursionError compreso  # noqa: BLE001
        return _unreadable(raw)
