"""Regressioni dai rilievi di Rigel (R1, R2, R6, R7)."""
import subprocess
import time

import pytest

from mailgw import mime, validate
from mailgw.errors import GatewayError
from mailgw.sanitize import MAX_LINKS, html_to_text, html_to_text_and_links
from mailgw_proxy.attachments import AttachmentStore, safe_name


def nested(depth):
    head = "".join(f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n' for i in range(depth))
    return ("Subject: ostile\n" + head + "x").encode()


@pytest.mark.parametrize("raw", [
    b"Subject: ostile\nContent-Type: multipart/mixed; boundary*=utf-8''a%00b\n\nx",
    b"Subject: ostile\nContent-Disposition: attachment; filename*=utf-8\x00''a%00\n\nx",
    nested(3000),
])
def test_hostile_structure_never_raises(raw):
    assert mime.parse(raw).subject == "ostile"


@pytest.mark.parametrize("html", [
    "<svg>" * 50_000 + "</math>" * 50_000,
    "<svg>" * 100_000 + "</p>" * 100_000,
    '<a href="https://example.test/x">t' * 50_000,
    '<a href="javascript:alert(1)">x</a>' * 50_000,
])
def test_hostile_html_is_linear(html):
    start = time.monotonic()
    html_to_text(html)
    assert time.monotonic() - start < 5


def test_hostile_newsletter_links_stay_linear_and_capped():
    html = "".join(f'<a href="https://track.example.test/{i}">link {i}</a>' for i in range(5000))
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
    value = subprocess.run(["/usr/bin/xattr", "-p", "com.apple.quarantine", tmp_path / relative],
                           capture_output=True, text=True, check=True).stdout
    assert value.startswith("0081;")
    assert safe_name("atto.pdf") == "atto.pdf"


def test_draft_hidden_content_is_rejected():
    for call, value in ((validate.draft_subject, "=?utf-8?q?x?="),
                        (validate.draft_body, "a\u202eb"), (validate.draft_body, "a\u200bb")):
        with pytest.raises(GatewayError):
            call(value)
    assert validate.draft_body("ok \U0001F468\u200d\U0001F469")
