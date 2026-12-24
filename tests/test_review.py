"""Regressioni dai rilievi di Rigel (R1, R2, R6, R7)."""

import subprocess
import time
import unicodedata

import pytest

from mailgw import mime, sanitize, validate
from mailgw.errors import GatewayError
from mailgw.sanitize import (
    MAX_BODY_CHARS,
    MAX_LINKS,
    clean_text,
    html_to_text,
    html_to_text_and_links,
    one_line,
)
from mailgw_proxy.attachments import AttachmentStore, safe_name


def nested(depth):
    head = "".join(
        f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n'
        for i in range(depth)
    )
    return ("Subject: ostile\n" + head + "x").encode()


@pytest.mark.parametrize(
    "raw",
    [
        b"Subject: ostile\nContent-Type: multipart/mixed; boundary*=utf-8''a%00b\n\nx",
        b"Subject: ostile\nContent-Disposition: attachment; filename*=utf-8\x00''a%00\n\nx",
        nested(3000),
    ],
)
def test_hostile_structure_never_raises(raw):
    assert mime.parse(raw).subject == "ostile"


@pytest.mark.parametrize(
    "html",
    [
        "<svg>" * 50_000 + "</math>" * 50_000,
        "<svg>" * 100_000 + "</p>" * 100_000,
        '<a href="https://example.test/x">t' * 50_000,
        '<a href="javascript:alert(1)">x</a>' * 50_000,
    ],
)
def test_hostile_html_is_linear(html):
    start = time.monotonic()
    html_to_text(html)
    assert time.monotonic() - start < 5


def test_hostile_newsletter_links_stay_linear_and_capped():
    html = "".join(
        f'<a href="https://track.example.test/{i}">link {i}</a>' for i in range(5000)
    )
    start = time.monotonic()
    _, links = html_to_text_and_links(html)
    assert time.monotonic() - start < 5
    assert len(links) == MAX_LINKS


def test_skipping_still_works():
    assert html_to_text("<svg><template>no</svg><p>si</p>") == "si"


@pytest.mark.macos
def test_attachments_are_quarantined_and_active_types_blocked(tmp_path):
    tmp_path.chmod(0o700)
    relative = AttachmentStore(str(tmp_path), 100).save("a.WEBLOC", b"x")
    assert relative.endswith("-a.WEBLOC.bloccato")
    value = subprocess.run(
        ["/usr/bin/xattr", "-p", "com.apple.quarantine", tmp_path / relative],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert value.startswith("0081;")
    assert safe_name("atto.pdf") == "atto.pdf"


def test_draft_hidden_content_is_rejected():
    for call, value in (
        (validate.draft_subject, "=?utf-8?q?x?="),
        (validate.draft_body, "a\u202eb"),
        (validate.draft_body, "a\u200bb"),
    ):
        with pytest.raises(GatewayError):
            call(value)
    assert validate.draft_body("ok \U0001f468\u200d\U0001f469")


def _reference_clean_text(value: str, limit: int = MAX_BODY_CHARS) -> str:
    if limit <= 0 or not value:
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    kept = (c for c in value if c in "\n\t" or unicodedata.category(c)[0] != "C")
    return "".join(kept)[:limit]


def test_clean_text_empty_and_non_positive_limits():
    assert clean_text("") == ""
    assert clean_text("abc", 0) == ""
    assert clean_text("abc", -10) == ""


def test_clean_text_ascii_controls_and_crlf_chunk_boundaries():
    all_ascii = "".join(chr(i) for i in range(128))
    assert clean_text(all_ascii, 200) == _reference_clean_text(all_ascii, 200)
    assert "\n" in clean_text(all_ascii, 200)
    assert "\t" in clean_text(all_ascii, 200)
    assert "\x00" not in clean_text(all_ascii, 200)
    assert "\x7f" not in clean_text(all_ascii, 200)

    # \r\n split across the 4096-character chunk boundary (small limit < 4096, preceded by controls)
    split_4096 = ("\x00" * 4095) + "\r\n" + "ok"
    assert clean_text(split_4096, 10) == "\nok"
    assert clean_text(split_4096, 10) == _reference_clean_text(split_4096, 10)

    # \r\n split across a larger limit-sized chunk boundary (5000)
    split_5000 = ("\x00" * 4999) + "\r\n" + "fine" + "\r\r\n" + "end\r"
    assert clean_text(split_5000, 5000) == _reference_clean_text(split_5000, 5000)
    assert clean_text(split_5000, 5000) == "\nfine\n\nend\n"


def test_clean_text_unicode_categories_and_multichunk_controls():
    assert unicodedata.category("\u0378") == "Cn"
    sample = (
        "Ciao\t\n"
        "\x00\x1f\x7f"  # ASCII Cc
        "\x85\x9f"  # C1 Cc
        "a\u202eb\u2066c"  # Cf bidi overrides/isolates
        "d\u200be\u200df\ufeffg"  # Cf zero-width / BOM
        "h\ud800i"  # Cs surrogate
        "j\ue000k\uf8ffl"  # Co private use
        "m\u0378n"  # Cn unassigned
        " — café \U0001f4e7"
    )
    assert clean_text(sample, 100) == _reference_clean_text(sample, 100)
    assert clean_text(sample, 100) == "Ciao\t\nabcdefghijklmn — café \U0001f4e7"

    # Mostly disallowed control characters spanning multiple chunks before reaching limit
    sparse = ("\x00" * 5000 + "A\u202e") * 5 + ("\u200b" * 5000 + "B") * 5
    assert clean_text(sparse, 7) == "AAAAABB"
    assert clean_text(sparse, 7) == _reference_clean_text(sparse, 7)
    assert clean_text("\x00" * 20_000, 100) == ""


def test_clean_text_and_one_line_are_bounded_on_large_inputs(monkeypatch):
    scanned_chars = 0
    original_strip = sanitize._strip_controls

    def tracked_strip(chunk: str) -> str:
        nonlocal scanned_chars
        scanned_chars += len(chunk)
        return original_strip(chunk)

    monkeypatch.setattr(sanitize, "_strip_controls", tracked_strip)

    ascii_body = "riga di prova\r\n" * 300_000  # ~4.5 MB
    scanned_chars = 0
    start = time.monotonic()
    cleaned_ascii = clean_text(ascii_body)
    elapsed_ascii = time.monotonic() - start
    assert len(cleaned_ascii) == MAX_BODY_CHARS
    assert "\r" not in cleaned_ascii
    assert scanned_chars <= 2 * (MAX_BODY_CHARS + 1)
    assert elapsed_ascii < 5.0

    unicode_body = "cafè\u200b prova\r\n" * 250_000  # ~3.25 MB non-ASCII
    scanned_chars = 0
    start = time.monotonic()
    cleaned_unicode = clean_text(unicode_body)
    elapsed_unicode = time.monotonic() - start
    assert len(cleaned_unicode) == MAX_BODY_CHARS
    assert "\u200b" not in cleaned_unicode
    assert scanned_chars <= 2 * (MAX_BODY_CHARS + 1)
    assert elapsed_unicode < 5.0

    huge_header = "Oggetto\u202e lungo " * 10_000  # ~150 KB
    scanned_chars = 0
    start = time.monotonic()
    cleaned_header = one_line(huge_header)
    elapsed_header = time.monotonic() - start
    assert len(cleaned_header) == 500
    assert "\u202e" not in cleaned_header
    assert scanned_chars <= 4096
    assert elapsed_header < 2.0
