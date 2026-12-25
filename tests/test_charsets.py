"""Regola unica sui charset scelti dal mittente, in ogni punto in cui vengono usati."""

import base64
import email
import encodings.punycode
from email import policy
from urllib.parse import quote

import pytest

from mailgw import mime
from mailgw.charsets import SafeMessage, decode_text, safe_charset

# Testo che, letto con quel codec, cambierebbe: deve invece restare com'è scritto.
LITERAL = {
    "punycode": "abc-",
    "PunyCode": "abc-",
    "-punycode-": "abc-",
    "idna": "xn--bcher-kva",
    "IDNA": "xn--bcher-kva",
}


def _message(headers: list[str], body: bytes = b"ciao") -> bytes:
    return "".join(h + "\r\n" for h in headers).encode() + b"\r\n" + body


def _multipart(
    boundary_param: str, boundary: str, part: bytes, extra: list[str] | None = None
) -> bytes:
    mark = b"--" + boundary.encode()
    body = mark + b"\r\n" + part + b"\r\n" + mark + b"--\r\n"
    return _message(
        [*(extra or []), "Content-Type: multipart/mixed; " + boundary_param], body
    )


def _attachment(*headers: str) -> bytes:
    return _multipart("boundary=B", "B", _message(list(headers), b"x"))


def _pec(inner_headers: list[str], body: bytes) -> bytes:
    part = _message(
        [
            "Content-Type: message/rfc822",
            'Content-Disposition: attachment; filename="postacert.eml"',
        ],
        _message(inner_headers, body),
    )
    return _multipart("boundary=B", "B", part, ["X-Trasporto: posta-certificata"])


def _paths(charset: str, text: str) -> dict:
    """Percorso -> (messaggio, lettura del valore che deve risultare uguale a `text`)."""
    word = f"=?{charset}?q?{text}?="
    rfc2231 = f"{charset}''{text}"

    def name(parsed):
        return parsed.attachments[0].name

    disposition = "Content-Disposition: attachment; "
    return {
        "body": (
            _message([f"Content-Type: text/plain; charset={charset}"], text.encode()),
            lambda p: p.body,
        ),
        "html": (
            _message([f"Content-Type: text/html; charset={charset}"], text.encode()),
            lambda p: p.body,
        ),
        "subject": (_message([f"Subject: {word}"]), lambda p: p.subject),
        "date": (_message([f"Date: {word}"]), lambda p: p.date),
        "from": (
            _message([f"From: {word} <x@example.test>"]),
            lambda p: p.sender.removesuffix(" <x@example.test>"),
        ),
        "to": (
            _message([f"To: {word} <x@example.test>"]),
            lambda p: p.to[0].removesuffix(" <x@example.test>"),
        ),
        "cc": (
            _message([f"Cc: {word} <x@example.test>"]),
            lambda p: p.cc[0].removesuffix(" <x@example.test>"),
        ),
        "reply-to": (
            _message([f"Reply-To: {word} <x@example.test>"]),
            lambda p: p.reply_to[0].removesuffix(" <x@example.test>"),
        ),
        "encoded-filename": (_attachment(disposition + f'filename="{word}"'), name),
        "filename*": (_attachment(disposition + f"filename*={rfc2231}"), name),
        "filename*0*": (_attachment(disposition + f"filename*0*={rfc2231}"), name),
        "name*": (_attachment(f"Content-Type: application/pdf; name*={rfc2231}"), name),
        "boundary*": (
            _multipart(
                f"boundary*={rfc2231}",
                text,
                _message(["Content-Type: text/plain"], b"corpo"),
            ),
            lambda p: text if p.body == "corpo" else p.body,
        ),
        "pec-body": (
            _pec([f"Content-Type: text/plain; charset={charset}"], text.encode()),
            lambda p: p.body,
        ),
        "pec-subject": (_pec([f"Subject: {word}"], b"ciao"), lambda p: p.subject),
    }


PATHS = list(_paths("utf-8", "a"))


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("charset", list(LITERAL))
def test_domain_name_codecs_are_read_as_utf8(charset, path):
    raw, read = _paths(charset, LITERAL[charset])[path]
    assert read(mime.parse(raw, pec=path.startswith("pec"))) == LITERAL[charset]


def test_punycode_decoder_is_never_used_on_received_mail(monkeypatch):
    used = []
    original = encodings.punycode.punycode_decode
    monkeypatch.setattr(
        encodings.punycode,
        "punycode_decode",
        lambda *args: used.append(path) or original(*args),
    )
    cases = _paths("punycode", "abc-")
    cases["charset*"] = (
        _message(["Content-Type: text/plain; charset*=punycode''utf-8-"]),
        None,
    )
    cases["charset-value"] = (
        _message(["Content-Type: text/plain; charset*=utf-8''punycode"]),
        None,
    )
    inner = _message(
        [
            "Content-Type: text/plain; charset=punycode",
            "Content-Transfer-Encoding: 8bit",
        ],
        "è".encode(),
    )
    cases["nested-8bit"] = (
        _multipart(
            "boundary=B", "B", _message(["Content-Type: message/rfc822"], inner)
        ),
        None,
    )
    for path, (raw, _) in cases.items():
        mime.parse(raw, pec=path.startswith("pec"))
    assert used == []


@pytest.mark.parametrize("path", ["filename*", "filename*0*", "name*", "boundary*"])
def test_codec_that_always_fails_does_not_make_the_message_unreadable(path):
    raw, read = _paths("undefined", "abc")[path]
    assert read(mime.parse(raw)) == "abc"


def test_every_parser_uses_the_rule_for_nested_parts():
    inner = _message(["Content-Type: text/plain; charset=punycode"], b"abc-")
    raw = _multipart(
        "boundary=B", "B", _message(["Content-Type: message/rfc822"], inner)
    )
    message = email.message_from_bytes(raw, _class=SafeMessage, policy=policy.compat32)
    assert [part.get_content_charset() for part in message.walk()][-1] == "utf-8"


ORDINARY = [
    ("utf-8", "Perché già così: 10 €"),
    ("iso-8859-1", "Perché già così"),
    ("iso-8859-15", "Perché costa 10 €"),
    ("windows-1252", "“Perché” costa 10 €"),
    ("iso-2022-jp", "こんにちは世界"),
    ("gb18030", "你好，世界 €"),
    ("utf-7", "Perché già così"),
]


@pytest.mark.parametrize("charset,text", ORDINARY)
def test_ordinary_charsets_are_unchanged(charset, text):
    data = text.encode(charset)
    word = f"=?{charset}?b?{base64.b64encode(data).decode()}?="
    body = _message(
        [
            f"Content-Type: text/plain; charset={charset}",
            "Content-Transfer-Encoding: base64",
        ],
        base64.b64encode(data),
    )
    named = _attachment(
        f"Content-Disposition: attachment; filename*={charset}''{quote(data)}"
    )
    assert safe_charset(charset) == charset
    assert mime.parse(body).body == text
    assert mime.parse(_message([f"Subject: {word}"])).subject == text
    assert mime.parse(named).attachments[0].name == text


def test_unknown_charset_behaves_as_before():
    word = "=?x-sconosciuto?q?caff=C3=A8?="
    body = _message(
        ["Content-Type: text/plain; charset=x-sconosciuto"], "caffè".encode()
    )
    assert mime.parse(body).body == "caffè"
    assert mime.parse(_message([f"Subject: {word}"])).subject == word
    assert safe_charset("x-sconosciuto") == "x-sconosciuto"


@pytest.mark.parametrize(
    "charset",
    [None, "x-sconosciuto", "rot13", "a\x00b", "punycode", "idna", "undefined"],
)
def test_decode_text_falls_back_to_utf8(charset):
    assert decode_text("caffè".encode() + b"\xff", charset) == "caffè\ufffd"
