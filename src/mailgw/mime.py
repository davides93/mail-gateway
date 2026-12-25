"""Parsing MIME comune a tutti i provider (tutti restituiscono RFC 5322 grezzo)."""
import email
import email.parser
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.utils import getaddresses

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
_CONTENT_TYPE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,60}/[a-z0-9][a-z0-9.+-]{0,80}")
_MESSAGE_ID = re.compile(r"<[!-;=?-~]{1,250}>")


def cap_references(ids: list[str], limit: int = MAX_REFERENCES) -> list[str]:
    """Deduplica mantenendo l'ordine e limita la catena tenendo radice e ID più recenti."""
    deduped = list(dict.fromkeys(ids))
    if len(deduped) <= limit:
        return deduped
    return [deduped[0], *deduped[-(limit - 1):]]


@dataclass
class Attachment:
    name: str
    content_type: str
    data: bytes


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
        value = triage_headers.get(field_name)
        if not value:
            continue
        chunk = value[:remaining]
        if chunk:
            kept_triage[field_name] = chunk
            remaining -= len(chunk)
    return kept_auth, kept_triage


def addresses(raw: str) -> list[str]:
    try:
        pairs = getaddresses([raw])
        found = [one_line(f"{decode_words(n)} <{a}>" if n else a, 320) for n, a in pairs if n or a]
    except Exception:
        found = []
    return (found or ([one_line(decode_words(raw), 320)] if raw.strip() else []))[:50]


def _leaves(part, depth=0):
    if depth > MAX_DEPTH:
        return
    if part.get_content_maintype() == "multipart" and part.is_multipart():
        for child in part.get_payload():
            yield from _leaves(child, depth + 1)
    else:
        yield part


def _payload(part) -> bytes:
    if part.is_multipart():  # message/rfc822
        return b"".join(child.as_bytes() for child in part.get_payload())
    return part.get_payload(decode=True) or b""


def _decode(part) -> str:
    data = _payload(part)
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def _walk(msg, *, apply_budget: bool = True) -> ParsedMessage:
    plain, html, attachments = [], [], []
    for index, part in enumerate(_leaves(msg)):
        if index >= MAX_PARTS:
            break
        kind = part.get_content_type().lower()
        name = part.get_filename()
        disposition = part.get_content_disposition()
        if name is None and disposition != "attachment" and kind in ("text/plain", "text/html"):
            (plain if kind == "text/plain" else html).append(_decode(part))
            continue
        attachments.append(Attachment(
            name=decode_words(str(name)) if name else "allegato",
            content_type=kind if _CONTENT_TYPE.fullmatch(kind) else "application/octet-stream",
            data=_payload(part),
        ))
    message_id = _raw_header(msg, "message-id").strip()
    in_reply_to_ids = _MESSAGE_ID.findall(_raw_header(msg, "in-reply-to"))
    references = cap_references(_MESSAGE_ID.findall(_raw_header(msg, "references")))
    html_text, links = html_to_text_and_links("\n".join(html)) if html else ("", [])
    auth_headers, triage_headers = _extract_curated_headers(msg)
    if apply_budget:
        auth_headers, triage_headers = _apply_header_budget(auth_headers, triage_headers)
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
        body=clean_text("\n".join(plain)) if plain else html_text,
        links=links,
        attachments=attachments,
        auth_headers=auth_headers,
        triage_headers=triage_headers,
    )


UNREADABLE = "[Messaggio non leggibile: struttura non valida]"


def _unreadable(raw: bytes) -> ParsedMessage:
    """Solo le intestazioni, se almeno quelle si leggono."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    parsed = ParsedMessage(body=UNREADABLE)
    try:
        msg = email.parser.BytesHeaderParser(policy=policy.compat32).parsebytes(head)
        parsed.subject = decode_words(_raw_header(msg, "subject"))
        parsed.sender = one_line(decode_words(_raw_header(msg, "from")), 320)
        parsed.to = addresses(_raw_header(msg, "to"))
        parsed.reply_to = addresses(_raw_header(msg, "reply-to"))
        parsed.date = decode_words(_raw_header(msg, "date"))
        auth_headers, triage_headers = _extract_curated_headers(msg)
        parsed.auth_headers, parsed.triage_headers = _apply_header_budget(auth_headers, triage_headers)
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
        outer = _walk(message, apply_budget=False)
        if pec and _raw_header(message, "x-trasporto").strip().lower() == "posta-certificata":
            for attachment in outer.attachments:
                if attachment.name.lower() == "postacert.eml":
                    inner = _walk(
                        email.message_from_bytes(attachment.data, policy=policy.compat32),
                        apply_budget=False,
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
        outer.auth_headers, outer.triage_headers = _apply_header_budget(
            outer.auth_headers, outer.triage_headers
        )
        return outer
    except Exception:  # RecursionError compreso
        return _unreadable(raw)
