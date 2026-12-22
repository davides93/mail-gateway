"""Parsing MIME comune a tutti i provider (tutti restituiscono RFC 5322 grezzo)."""
import email
import email.parser
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.utils import getaddresses

from .charsets import SafeMessage, decode_text, safe_charset
from .sanitize import clean_text, html_to_text_and_links, one_line

MAX_PARTS = 200
MAX_DEPTH = 20
_CONTENT_TYPE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,60}/[a-z0-9][a-z0-9.+-]{0,80}")
_MESSAGE_ID = re.compile(r"<[!-;=?-~]{1,250}>")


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
    body: str = ""
    body_source: str = "message"
    envelope_from: str = ""  # PEC: mittente della busta, distinto da quello interno
    links: list[dict[str, str]] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)


def _safe_word(chunk, charset: str | None):
    """Riscrive in utf-8 le parole codificate il cui charset non va usato."""
    if charset is None or safe_charset(charset) == charset:
        return chunk, charset
    return decode_text(chunk, "utf-8").encode("utf-8"), "utf-8"


def decode_words(raw: str) -> str:
    try:
        words = [_safe_word(chunk, charset) for chunk, charset in decode_header(raw)]
        return one_line(str(make_header(words)))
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
    return decode_text(_payload(part), part.get_content_charset())


def _walk(msg) -> ParsedMessage:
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
    )


UNREADABLE = "[Messaggio non leggibile: struttura non valida]"


def _unreadable(raw: bytes) -> ParsedMessage:
    """Solo le intestazioni, se almeno quelle si leggono."""
    head = raw[:65536].replace(b"\r\n", b"\n").split(b"\n\n", 1)[0]
    parsed = ParsedMessage(body=UNREADABLE)
    try:
        msg = email.parser.BytesHeaderParser(SafeMessage, policy=policy.compat32).parsebytes(head)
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
        message = email.message_from_bytes(raw, _class=SafeMessage, policy=policy.compat32)
        outer = _walk(message)
        if pec and _raw_header(message, "x-trasporto").strip().lower() == "posta-certificata":
            for attachment in outer.attachments:
                if attachment.name.lower() == "postacert.eml":
                    inner = _walk(email.message_from_bytes(
                        attachment.data, _class=SafeMessage, policy=policy.compat32))
                    inner.body_source = "pec_inner"
                    inner.envelope_from = outer.sender
                    inner.message_id = outer.message_id
                    inner.attachments = outer.attachments + inner.attachments
                    return inner
        return outer
    except Exception:  # RecursionError compreso
        return _unreadable(raw)
