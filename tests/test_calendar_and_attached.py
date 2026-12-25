"""Test per l'estrazione stdlib di inviti calendario (.ics) e messaggi allegati (message/rfc822)."""

import json
import random
import time
from email.message import EmailMessage

import pytest

from fakes import fake_http
from mailgw import calendar_ics, mime
from mailgw.cache import MessageMeta, estimate_size
from mailgw.providers.base import Fetched, Summary
from mailgw.service import MailService


def _make_ics(
    *,
    method: str = "REQUEST",
    status: str = "CONFIRMED",
    uid: str = "evt-1@example.test",
    summary: str = "Revisione trimestrale",
    dtstart: str = 'DTSTART;TZID="Europe/Rome":20261222T100000',
    dtend: str = 'DTEND;TZID="Europe/Rome":20261222T110000',
    duration: str = "",
    rrule: str = "",
    recurrence_id: str = "",
    location: str = "Sala 1 / https://meet.example.test/room-1",
    organizer: str = 'ORGANIZER;CN="Rossi, Mario":mailto:mario@example.test',
    description: str = "Ordine del giorno\\nJoin: https://video.example.test/call?id=42\\nNota\\, importante\\; fine",
    url: str = "https://calendar.example.test/event/1",
    attendees: list[str] | None = None,
    extra_vevent_lines: list[str] | None = None,
) -> bytes:
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Test//MailGW//EN"]
    if method:
        lines.append(f"METHOD:{method}")
    lines.append("BEGIN:VEVENT")
    if uid:
        lines.append(f"UID:{uid}")
    if status:
        lines.append(f"STATUS:{status}")
    if recurrence_id:
        lines.append(recurrence_id)
    if summary:
        lines.append(f"SUMMARY:{summary}")
    if dtstart:
        lines.append(dtstart)
    if dtend:
        lines.append(dtend)
    if duration:
        lines.append(f"DURATION:{duration}")
    if rrule:
        lines.append(f"RRULE:{rrule}")
    if location:
        lines.append(f"LOCATION:{location}")
    if organizer:
        lines.append(organizer)
    if description:
        lines.append(f"DESCRIPTION:{description}")
    if url:
        lines.append(f"URL:{url}")
    for att in attendees or []:
        lines.append(att)
    for extra in extra_vevent_lines or []:
        lines.append(extra)
    lines.extend(["END:VEVENT", "END:VCALENDAR"])
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _make_calendar_only_email(
    ics_bytes: bytes,
    *,
    content_type: str = "text/calendar",
    filename: str | None = "invite.ics",
    ct_method: str | None = "REQUEST",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = "Mario Rossi <mario@example.test>"
    msg["To"] = "me@example.test"
    msg["Subject"] = "Invito: Revisione trimestrale"
    msg["Date"] = "Mon, 21 Dec 2026 09:00:00 +0100"
    maintype, subtype = content_type.split("/", 1)
    params = (
        {"method": ct_method} if ct_method and content_type == "text/calendar" else {}
    )
    msg.set_content(
        ics_bytes, maintype=maintype, subtype=subtype, filename=filename, params=params
    )
    return msg.as_bytes()


def _make_plain_email(
    sender: str,
    subject: str,
    body: str,
    *,
    to: str = "dest@example.test",
    cc: str = "",
    date: str = "Mon, 21 Dec 2026 08:30:00 +0100",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    msg["Subject"] = subject
    msg["Date"] = date
    msg.set_content(body)
    return msg


def test_parse_calendar_only_invite_with_folding_valarm_and_safe_urls():
    # Folded SUMMARY (space + tab), VALARM that must not clobber VEVENT, unsafe URLs filtered out
    folded_summary = "Revisione \r\n trimestrale\r\n\t Q4 \u202e\x00sicura"
    ics = _make_ics(
        summary=folded_summary,
        rrule="FREQ=WEEKLY;COUNT=4",
        duration="PT1H",
        url="https://calendar.example.test/e/1",
        location="https://meet.example.test/abc, javascript:alert(1) file:///etc/passwd",
        description=(
            "Dettagli\\nLink: https://video.example.test/join?x=1).\\n"
            "Duplicato: https://meet.example.test/abc\\n"
            "Mail: mailto:someone@example.test\\n"
            "Bad: data:text/html,boom\\n"
            "Controllo: \x07\u202eok"
        ),
        attendees=[
            'ATTENDEE;CN="Bianchi, Anna";PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT:mailto:anna@example.test',
            "ATTENDEE;PARTSTAT=TENTATIVE:MAILTO:luca@example.test",
        ],
        extra_vevent_lines=[
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            "SUMMARY:ALLARME NON DEVE SOVRASCRIVERE",
            "DESCRIPTION:Descrizione allarme da ignorare",
            "TRIGGER:-PT15M",
            "END:VALARM",
            "ATTACH:https://evil.example.test/should-not-appear",
        ],
    )
    raw = _make_calendar_only_email(ics)
    parsed = mime.parse(raw)

    assert parsed.body == ""
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].name == "invite.ics"
    assert parsed.attachments[0].content_type == "text/calendar"

    assert len(parsed.calendar_events) == 1
    ev = parsed.calendar_events[0]
    assert ev.method == "REQUEST"
    assert ev.status == "CONFIRMED"
    assert ev.uid == "evt-1@example.test"
    assert ev.summary == "Revisione trimestrale Q4 sicura"
    assert "\u202e" not in ev.summary and "\x00" not in ev.summary
    assert ev.start == "2026-12-22T10:00:00"
    assert ev.end == "2026-12-22T11:00:00"
    assert ev.timezone == "Europe/Rome"
    assert ev.duration == "PT1H"
    assert ev.recurrence == "FREQ=WEEKLY;COUNT=4"
    assert ev.organizer == "Rossi, Mario <mario@example.test>"
    assert "Descrizione allarme" not in ev.description
    assert "Dettagli\nLink:" in ev.description
    assert "\x07" not in ev.description and "\u202e" not in ev.description
    assert ev.attendees == [
        {
            "address": "anna@example.test",
            "name": "Bianchi, Anna",
            "status": "ACCEPTED",
            "role": "REQ-PARTICIPANT",
        },
        {"address": "luca@example.test", "status": "TENTATIVE"},
    ]
    assert ev.meeting_urls == [
        "https://calendar.example.test/e/1",
        "https://meet.example.test/abc",
        "https://video.example.test/join?x=1",
    ]


@pytest.mark.parametrize(
    "content_type,filename",
    [
        ("text/calendar", None),
        ("application/ics", "meeting.ics"),
        ("text/x-vcalendar", "meeting.vcs"),
        ("application/octet-stream", "INVITE.ICS"),
    ],
)
def test_calendar_part_detection_variants(content_type, filename):
    ics = _make_ics(
        method="", dtstart="DTSTART:20261223T140000Z", dtend="DTEND:20261223T150000Z"
    )
    msg = EmailMessage()
    msg["From"] = "org@example.test"
    msg["To"] = "me@example.test"
    msg["Subject"] = "Variant"
    msg.set_content("Corpo testo")
    maintype, subtype = content_type.split("/", 1)
    params = {"method": "REQUEST"} if content_type == "text/calendar" else {}
    msg.add_attachment(
        ics, maintype=maintype, subtype=subtype, filename=filename, params=params
    )

    parsed = mime.parse(msg.as_bytes())
    assert len(parsed.calendar_events) == 1
    ev = parsed.calendar_events[0]
    assert ev.start == "2026-12-23T14:00:00Z"
    assert ev.end == "2026-12-23T15:00:00Z"
    assert ev.timezone == "UTC"
    if content_type == "text/calendar":
        assert ev.method == "REQUEST"
    assert len(parsed.attachments) == 1


def test_calendar_update_and_cancellation():
    update_ics = _make_ics(
        method="REQUEST",
        status="CONFIRMED",
        uid="series-1@example.test",
        recurrence_id="RECURRENCE-ID;TZID=Europe/Rome:20261229T100000",
        summary="Spostata alle 11",
    )
    cancel_ics = _make_ics(
        method="CANCEL",
        status="CANCELLED",
        uid="series-1@example.test",
        summary="Annullata: Riunione",
    )
    upd = mime.parse(_make_calendar_only_email(update_ics, ct_method="REQUEST"))
    assert upd.calendar_events[0].recurrence_id == "2026-12-29T10:00:00"
    assert upd.calendar_events[0].summary == "Spostata alle 11"

    can = mime.parse(_make_calendar_only_email(cancel_ics, ct_method="CANCEL"))
    assert can.calendar_events[0].method == "CANCEL"
    assert can.calendar_events[0].status == "CANCELLED"


def test_calendar_bounds_and_malformed_inputs_never_raise():
    # 1. Oversized .ics part (> 1 MiB) skipped cleanly, still in attachments
    oversized = (
        b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:"
        + (b"A" * (calendar_ics.MAX_CALENDAR_PART_BYTES + 100))
        + b"\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    parsed_big = mime.parse(_make_calendar_only_email(oversized))
    assert parsed_big.calendar_events == []
    assert len(parsed_big.attachments) == 1
    assert len(parsed_big.attachments[0].data) > calendar_ics.MAX_CALENDAR_PART_BYTES

    # 2. > 20 VEVENT blocks truncated cleanly to 20
    vevents = []
    for i in range(25):
        vevents.extend(
            [
                "BEGIN:VEVENT",
                f"UID:u-{i}",
                f"SUMMARY:Evento {i}",
                "END:VEVENT",
            ]
        )
    many_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        + "\r\n".join(vevents)
        + "\r\nEND:VCALENDAR\r\n"
    ).encode()
    parsed_many = mime.parse(_make_calendar_only_email(many_ics))
    assert len(parsed_many.calendar_events) == calendar_ics.MAX_CALENDAR_EVENTS
    assert parsed_many.calendar_events[0].uid == "u-0"
    assert parsed_many.calendar_events[-1].uid == "u-19"

    # 3. > 50 attendees, > 20 meeting_urls, > 2000 char description
    attendees = [f"ATTENDEE:mailto:u{i}@example.test" for i in range(60)]
    urls_text = " ".join(f"https://meet.example.test/r/{i}" for i in range(25))
    long_desc = urls_text + " " + ("X" * 3000)
    capped_ics = _make_ics(
        attendees=attendees, description=long_desc, location="", url=""
    )
    parsed_capped = mime.parse(_make_calendar_only_email(capped_ics))
    ev = parsed_capped.calendar_events[0]
    assert len(ev.attendees) == calendar_ics.MAX_CALENDAR_ATTENDEES
    assert len(ev.meeting_urls) == calendar_ics.MAX_CALENDAR_URLS
    assert len(ev.description) == calendar_ics.MAX_CALENDAR_DESCRIPTION_CHARS

    # 4. Malformed .ics and invalid charset never raise
    bad_raw = (
        b"From: a@example.test\r\n"
        b"Subject: rotto\r\n"
        b"Content-Type: text/calendar; charset=nonexistent-charset\r\n\r\n"
        b"\xff\xfeBEGIN:VEVENT\r\nNO_COLON_LINE\r\n:EMPTY_NAME\r\n"
    )
    parsed_bad = mime.parse(bad_raw)
    assert parsed_bad.calendar_events == []


def test_attached_rfc822_message_extraction_and_bounds():
    inner = _make_plain_email(
        "Alice <alice@example.test>",
        "Documento inoltrato",
        "Corpo lungo: " + ("B" * 5000),
        to="bob@example.test",
        cc="carol@example.test",
    )
    inner.add_attachment(
        b"%PDF-1.4", maintype="application", subtype="pdf", filename="contratto.pdf"
    )
    inner.add_attachment(
        _make_ics(summary="Riunione allegata"),
        maintype="text",
        subtype="calendar",
        filename="cal.ics",
    )

    outer = _make_plain_email(
        "Forwarder <fwd@example.test>", "Fwd: Documento inoltrato", "Vedi allegato."
    )
    outer.add_attachment(inner, filename="forwarded.eml")

    parsed = mime.parse(outer.as_bytes())
    assert parsed.body_source == "message"
    assert parsed.sender == "Forwarder <fwd@example.test>"
    assert parsed.subject == "Fwd: Documento inoltrato"
    assert [a.name for a in parsed.attachments] == ["forwarded.eml"]

    assert len(parsed.attached_messages) == 1
    att_msg = parsed.attached_messages[0]
    assert att_msg.headers_warning == mime.ATTACHED_HEADERS_WARNING
    assert att_msg.subject == "Documento inoltrato"
    assert att_msg.sender == "Alice <alice@example.test>"
    assert att_msg.to == ["bob@example.test"]
    assert att_msg.cc == ["carol@example.test"]
    assert att_msg.body_truncated is True
    assert len(att_msg.body) == mime.MAX_ATTACHED_BODY_CHARS
    assert len(att_msg.attachments) == 2
    assert att_msg.attachments[0] == {
        "filename": "contratto.pdf",
        "mime_type": "application/pdf",
        "size_bytes": 8,
    }
    assert len(att_msg.calendar_events) == 1
    assert att_msg.calendar_events[0].summary == "Riunione allegata"


def test_attached_rfc822_depth_and_count_limits_and_hostile_nesting():
    # Depth 5 chain: depth 1, 2, 3 parsed; depth 4 and 5 truncated cleanly
    deep = _make_plain_email("d5@example.test", "Level 5", "Body 5")
    for lvl in range(4, 0, -1):
        wrapper = _make_plain_email(
            f"d{lvl}@example.test", f"Level {lvl}", f"Body {lvl}"
        )
        wrapper.add_attachment(deep, filename=f"level{lvl + 1}.eml")
        deep = wrapper
    outer = _make_plain_email("root@example.test", "Root", "Body root")
    outer.add_attachment(deep, filename="level1.eml")

    parsed = mime.parse(outer.as_bytes())
    assert len(parsed.attached_messages) == 1
    l1 = parsed.attached_messages[0]
    assert l1.subject == "Level 1"
    assert len(l1.attached_messages) == 1
    l2 = l1.attached_messages[0]
    assert l2.subject == "Level 2"
    assert len(l2.attached_messages) == 1
    l3 = l2.attached_messages[0]
    assert l3.subject == "Level 3"
    assert l3.attached_messages == []  # truncated at depth 3
    assert any(a["filename"] == "level4.eml" for a in l3.attachments)

    # > 5 attached messages at depth 1 truncated cleanly to 5
    many_outer = _make_plain_email("root@example.test", "Digest", "Ecco i messaggi")
    for i in range(7):
        child = _make_plain_email(f"s{i}@example.test", f"Sub {i}", f"Body {i}")
        many_outer.add_attachment(child, filename=f"m{i}.eml")
    parsed_many = mime.parse(many_outer.as_bytes())
    assert len(parsed_many.attached_messages) == mime.MAX_ATTACHED_MESSAGES
    assert [m.subject for m in parsed_many.attached_messages] == [
        f"Sub {i}" for i in range(5)
    ]
    assert len(parsed_many.attachments) == 7

    # Malformed message/rfc822 part never raises
    hostile_raw = (
        b"From: a@example.test\r\n"
        b"Subject: bad\r\n"
        b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        b"--b\r\nContent-Type: message/rfc822\r\n\r\n\x00\xff\xfe\r\n--b--\r\n"
    )
    parsed_hostile = mime.parse(hostile_raw)
    assert parsed_hostile.subject == "bad"


def test_pec_unwrapping_preserved_and_non_pec_eml_never_overrides_outer():
    inner = _make_plain_email(
        "mittente@pec.example.test", "Comunicazione PEC", "Corpo PEC"
    )
    inner.add_attachment(
        _make_ics(summary="Udienza PEC"),
        maintype="text",
        subtype="calendar",
        filename="udienza.ics",
    )
    outer = _make_plain_email(
        "busta@pec.example.test", "POSTA CERTIFICATA: Comunicazione PEC", "Busta"
    )
    outer["X-Trasporto"] = "posta-certificata"
    outer.add_attachment(inner, filename="postacert.eml")

    # Valid PEC unwraps postacert.eml into outer message, keeping inner calendar_events and no bogus attached_messages
    parsed_pec = mime.parse(outer.as_bytes(), pec=True)
    assert parsed_pec.body_source == "pec_inner"
    assert parsed_pec.envelope_from == "busta@pec.example.test"
    assert parsed_pec.subject == "Comunicazione PEC"
    assert parsed_pec.attached_messages == []
    assert len(parsed_pec.calendar_events) == 1
    assert parsed_pec.calendar_events[0].summary == "Udienza PEC"
    assert [a.name for a in parsed_pec.attachments] == ["postacert.eml", "udienza.ics"]

    # Without X-Trasporto: posta-certificata, postacert.eml is treated as an untrusted attached message
    del outer["X-Trasporto"]
    forged = mime.parse(outer.as_bytes(), pec=True)
    assert forged.body_source == "message"
    assert forged.sender == "busta@pec.example.test"
    assert forged.subject == "POSTA CERTIFICATA: Comunicazione PEC"
    assert len(forged.attached_messages) == 1
    assert forged.attached_messages[0].subject == "Comunicazione PEC"
    assert forged.attached_messages[0].headers_warning == mime.ATTACHED_HEADERS_WARNING


def test_service_read_message_and_read_messages_expose_untrusted_calendar_and_attached():
    canary = fake_http()
    canary_url = f"http://127.0.0.1:{canary.server_address[1]}/join"
    ics = _make_ics(
        summary="Standup giornaliero",
        location=canary_url,
        description="Link: " + canary_url + " " + ("D" * 1500),
        attendees=["ATTENDEE;CN=Anna;PARTSTAT=ACCEPTED:mailto:anna@example.test"],
        url="",
    )
    cal_email = _make_calendar_only_email(ics)

    forwarded_inner = _make_plain_email(
        "orig@example.test", "Thread originale", "Testo interno " + ("Z" * 2000)
    )
    fwd_email = _make_plain_email(
        "fwd@example.test", "Fwd: Thread originale", "Guarda sotto."
    )
    fwd_email.add_attachment(forwarded_inner, filename="orig.eml")

    class MultiProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(
                    "m_cal",
                    "2026-12-21T09:00:00Z",
                    len(cal_email),
                    True,
                    "Invito",
                    "mario@example.test",
                    [],
                    "",
                ),
                Summary(
                    "m_fwd",
                    "2026-12-21T09:05:00Z",
                    len(fwd_email.as_bytes()),
                    True,
                    "Fwd",
                    "fwd@example.test",
                    [],
                    "",
                ),
            ], None

        def fetch(self, native_id):
            if native_id == "m_cal":
                return Fetched(cal_email, "2026-12-21T09:00:00Z")
            return Fetched(fwd_email.as_bytes(), "2026-12-21T09:05:00Z")

    try:
        service = MailService({"g": MultiProvider()})
        ids = [
            m["message_id"]
            for m in service.dispatch("search_messages", {"account_id": "g"})[
                "messages"
            ]
        ]
        cal_id, fwd_id = ids

        # Single read_message on calendar-only email
        cal_res = service.dispatch(
            "read_message", {"account_id": "g", "message_id": cal_id}
        )
        assert not {"calendar_events", "attached_messages"} & set(cal_res)
        cal_uc = cal_res["untrusted_content"]
        assert cal_uc["body_text"] == ""
        assert len(cal_uc["calendar_events"]) == 1
        ev = cal_uc["calendar_events"][0]
        assert ev["summary"] == "Standup giornaliero"
        assert ev["meeting_urls"] == [canary_url]
        assert len(ev["description"]) > 1000
        assert ev["attendees"] == [
            {"address": "anna@example.test", "name": "Anna", "status": "ACCEPTED"}
        ]
        assert len(cal_res["attachments"]) == 1
        assert (
            cal_res["attachments"][0]["untrusted_content"]["filename"] == "invite.ics"
        )

        # Single read_message on forwarded .eml
        fwd_res = service.dispatch(
            "read_message", {"account_id": "g", "message_id": fwd_id}
        )
        assert not {"calendar_events", "attached_messages"} & set(fwd_res)
        assert fwd_res["body_source"] == "message"
        fwd_uc = fwd_res["untrusted_content"]
        assert fwd_uc["from"] == "fwd@example.test"
        assert fwd_uc["subject"] == "Fwd: Thread originale"
        assert len(fwd_uc["attached_messages"]) == 1
        am = fwd_uc["attached_messages"][0]
        assert am["headers_warning"] == mime.ATTACHED_HEADERS_WARNING
        assert am["subject"] == "Thread originale"
        assert am["from"] == "orig@example.test"
        assert am["body_text"].startswith("Testo interno ZZZ")
        assert len(fwd_res["attachments"]) == 1
        assert fwd_res["attachments"][0]["untrusted_content"]["filename"] == "orig.eml"

        # Batch read_messages: compact calendar_events & metadata-only attached_messages, respects max_total_chars
        batch = service.dispatch(
            "read_messages",
            {
                "account_id": "g",
                "message_ids": [cal_id, fwd_id],
                "max_total_chars": 10,
            },
        )
        assert batch["retrieved_count"] == 2 and batch["failed_count"] == 0
        b_cal, b_fwd = batch["messages"]
        assert not {"calendar_events", "attached_messages"} & set(b_cal)
        assert not {"calendar_events", "attached_messages"} & set(b_fwd)

        b_ev = b_cal["untrusted_content"]["calendar_events"][0]
        assert b_ev["summary"] == "Standup giornaliero"
        assert b_ev["attendees_count"] == 1
        assert "description" not in b_ev
        assert "attendees" not in b_ev

        b_am = b_fwd["untrusted_content"]["attached_messages"][0]
        assert b_am["headers_warning"] == mime.ATTACHED_HEADERS_WARNING
        assert b_am["subject"] == "Thread originale"
        assert b_am["from"] == "orig@example.test"
        assert "body_text" not in b_am

        total_body = sum(
            len(m["untrusted_content"]["body_text"]) for m in batch["messages"]
        )
        assert total_body <= 10
        assert canary.requests == []  # zero remote fetches
    finally:
        canary.shutdown()
        canary.server_close()


def test_cache_estimate_size_counts_calendar_and_attached():
    base = mime.ParsedMessage(subject="s", body="b")
    with_extra = mime.parse(
        _make_calendar_only_email(_make_ics(summary="Evento cache"))
    )
    meta = MessageMeta(received_at="2026-12-21T09:00:00Z")
    assert estimate_size(meta, with_extra) > estimate_size(meta, base)


# --- Limiti di lavoro e di output sui calendari ostili ---

MIB = 1024 * 1024


def _unfold_reference(text: str) -> list[str]:
    """Lo srotolamento di prima (quadratico), tenuto come riferimento del risultato."""
    if text.startswith("\ufeff"):
        text = text[1:]
    unfolded: list[str] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line and line[0] in (" ", "\t") and unfolded:
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)
    return unfolded


def test_unfold_lines_keeps_the_same_result():
    cases = [
        "",
        "\n",
        " iniziale\r\n piegata",
        "\ufeffA:1\r\n 2\r3\n\t4",
        "a\n\n \tb",
        "a\n \n b",
        "a\n  due spazi",
    ]
    rng = random.Random(116)
    cases += [
        "".join(
            rng.choices(
                ["\ufeff", " ", "\t", "\r", "\n", "a", ":"], k=rng.randrange(40)
            )
        )
        for _ in range(3000)
    ]
    for text in cases:
        assert calendar_ics._unfold_lines(text) == _unfold_reference(text), repr(text)


def test_unfold_lines_is_linear_on_many_short_folds():
    # Margine larghissimo: lineare sta in pochi centesimi, quadratico supera di molto la soglia.
    text = "X-A:\U0001f600" + "a" * (512 * 1024) + "\r\n b" * 120_000
    started = time.perf_counter()
    lines = calendar_ics._unfold_lines(text)
    assert time.perf_counter() - started < 2.0
    assert len(lines) == 1 and len(lines[0]) == 5 + 512 * 1024 + 120_000


@pytest.mark.parametrize(
    "charset", ["punycode", "PunyCode", "idna", "nessuno", "rot13", "a\x00b"]
)
def test_calendar_unsafe_or_unknown_charset_is_read_as_utf8(charset):
    events = calendar_ics.parse_ics(_make_ics(summary="Riunione è"), charset=charset)
    assert [e.summary for e in events] == ["Riunione è"]


def _email_with_calendars(
    sizes: list[int], *, attach: EmailMessage | None = None
) -> EmailMessage:
    msg = _make_plain_email("mario@example.test", "Calendari", "testo")
    for number, size in enumerate(sizes):
        msg.add_attachment(
            b"X" * size, maintype="text", subtype="calendar", filename=f"{number}.ics"
        )
    if attach is not None:
        msg.add_attachment(attach, filename="inoltrata.eml")
    return msg


def _record_parsed_bytes(monkeypatch) -> list[int]:
    analyzed: list[int] = []

    def _fake(raw, **kwargs):
        analyzed.append(len(raw))
        return []  # nessun evento: il limite deve consumarsi lo stesso

    monkeypatch.setattr(mime, "parse_ics", _fake)
    return analyzed


def test_calendar_work_is_bounded_per_message_even_without_events(monkeypatch):
    analyzed = _record_parsed_bytes(monkeypatch)
    nested = _email_with_calendars([MIB] * 3)
    parsed = mime.parse(_email_with_calendars([MIB] * 5, attach=nested).as_bytes())
    assert analyzed == [MIB, MIB]
    assert parsed.calendar_truncated is True

    # Una parte che non sta nei byte rimasti è saltata, una più piccola dopo si legge ancora.
    analyzed.clear()
    parsed = mime.parse(
        _email_with_calendars([MIB, MIB - 2048, 500_000, 1000]).as_bytes()
    )
    assert analyzed == [MIB, MIB - 2048, 1000]
    assert parsed.calendar_truncated is True

    # Anche i calendari dentro email allegate consumano lo stesso limite.
    analyzed.clear()
    nested = _email_with_calendars([MIB], attach=_email_with_calendars([MIB, MIB]))
    parsed = mime.parse(_email_with_calendars([1000], attach=nested).as_bytes())
    assert analyzed == [1000, MIB]
    assert parsed.calendar_truncated is True


def test_calendar_oversized_part_and_event_limit_are_flagged():
    big = _make_calendar_only_email(b"X" * (MIB + 1))
    assert mime.parse(big).calendar_truncated is True

    def _many(count):
        ics = (
            b"BEGIN:VCALENDAR\r\n"
            + b"BEGIN:VEVENT\r\nSUMMARY:x\r\nEND:VEVENT\r\n" * count
            + b"END:VCALENDAR\r\n"
        )
        return mime.parse(_make_calendar_only_email(ics))

    exact, over = _many(20), _many(21)
    assert (len(exact.calendar_events), exact.calendar_truncated) == (20, False)
    assert (len(over.calendar_events), over.calendar_truncated) == (20, True)
    assert (
        mime.parse(_make_calendar_only_email(_make_ics())).calendar_truncated is False
    )


def _pec(
    inner: EmailMessage | None, envelope_sizes: list[int], invite: bytes | None = None
) -> bytes:
    msg = _email_with_calendars(envelope_sizes)
    msg["X-Trasporto"] = "posta-certificata"
    if invite is not None:
        msg.add_attachment(
            invite, maintype="text", subtype="calendar", filename="busta.ics"
        )
    if inner is not None:
        msg.add_attachment(inner, filename="postacert.eml")
    return msg.as_bytes()


def test_calendar_limits_with_pec_envelope():
    inner = _make_plain_email("orig@example.test", "Interno", "corpo")
    inner.add_attachment(
        _make_ics(summary="Invito interno"),
        maintype="text",
        subtype="calendar",
        filename="a.ics",
    )
    # I calendari della busta sono scartati: non devono consumare il limite del messaggio interno.
    parsed = mime.parse(_pec(inner, [MIB, MIB]), pec=True)
    assert [e.summary for e in parsed.calendar_events] == ["Invito interno"]
    assert parsed.calendar_truncated is False

    # Busta senza postacert.eml: la seconda lettura tiene i suoi eventi.
    parsed = mime.parse(
        _pec(None, [], invite=_make_ics(summary="Invito busta")), pec=True
    )
    assert [e.summary for e in parsed.calendar_events] == ["Invito busta"]
    assert parsed.calendar_truncated is False


def _heavy_ics(events: int = 20) -> bytes:
    attendees = "".join(
        f'ATTENDEE;CN="Persona Numero {i}";PARTSTAT=ACCEPTED:mailto:persona{i}@example.test\r\n'
        for i in range(50)
    )
    quotes = '"' * 1900
    body = "".join(
        f"BEGIN:VEVENT\r\nSUMMARY:Evento {n}\r\nDESCRIPTION:{quotes} https://meet.example.test/{n}\r\n{attendees}END:VEVENT\r\n"
        for n in range(events)
    )
    return f"BEGIN:VCALENDAR\r\n{body}END:VCALENDAR\r\n".encode()


def _events_chars(content: dict) -> int:
    """Caratteri JSON delle liste di eventi, parentesi e separatori compresi."""
    own = len(json.dumps(content["calendar_events"], ensure_ascii=False))
    return own + sum(_events_chars(child) for child in content["attached_messages"])


class _StaticProvider:
    kind = "gmail"
    address = "me@example.test"
    supports_reply = True

    def __init__(self, raws: list[bytes]):
        self._raws = raws

    def search(self, criteria, limit, cursor):
        return [
            Summary(
                str(n),
                "2026-12-22T09:00:00Z",
                len(raw),
                True,
                "s",
                "a@example.test",
                [],
                "",
            )
            for n, raw in enumerate(self._raws)
        ], None

    def fetch(self, native_id):
        return Fetched(self._raws[int(native_id)], "2026-12-22T09:00:00Z")


def test_calendar_output_is_capped_and_flagged():
    forwarded = _email_with_calendars([])
    forwarded.add_attachment(
        _heavy_ics(10), maintype="text", subtype="calendar", filename="f.ics"
    )
    heavy = _email_with_calendars([], attach=forwarded)
    heavy.add_attachment(
        _heavy_ics(10), maintype="text", subtype="calendar", filename="h.ics"
    )
    small = _make_calendar_only_email(_make_ics(summary="Invito piccolo"))
    service = MailService(
        {"g": _StaticProvider([heavy.as_bytes(), small, _heavy_ics_email()])}
    )
    heavy_id, small_id, other_id = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]

    def _read(message_id):
        return service.dispatch(
            "read_message", {"account_id": "g", "message_id": message_id}
        )

    first = _read(heavy_id)
    content = first["untrusted_content"]
    assert first["calendar_events_truncated"] is True
    assert _events_chars(content) <= 20_000
    nested = content["attached_messages"][0]["calendar_events"]
    assert len(content["calendar_events"]) == 10 and len(nested) == 10
    assert [e["summary"] for e in content["calendar_events"]] == [
        f"Evento {n}" for n in range(10)
    ]
    # La cache non è stata modificata: la seconda lettura dà lo stesso risultato.
    assert _read(heavy_id) == first

    plain = _read(small_id)
    assert plain["calendar_events_truncated"] is False
    assert plain["untrusted_content"]["calendar_events"][0]["description"]

    ids = [heavy_id, other_id, small_id]
    batch = service.dispatch("read_messages", {"account_id": "g", "message_ids": ids})[
        "messages"
    ]
    assert sum(_events_chars(item["untrusted_content"]) for item in batch) <= 20_000
    # Il tetto è unico per il batch: a restare fuori sono gli eventi grandi, non quelli piccoli.
    assert batch[0]["calendar_events_truncated"] is False
    assert batch[1]["calendar_events_truncated"] is True
    assert 0 < len(batch[1]["untrusted_content"]["calendar_events"]) < 20
    # L'invito piccolo resta intero anche se gli altri messaggi del batch sono enormi.
    assert batch[2]["calendar_events_truncated"] is False
    assert (
        batch[2]["untrusted_content"]["calendar_events"][0]["summary"]
        == "Invito piccolo"
    )


def _heavy_ics_email() -> bytes:
    # Sommari lunghi: anche gli eventi compatti del batch superano il tetto.
    body = "".join(
        f"BEGIN:VEVENT\r\nSUMMARY:{'s' * 500}\r\nLOCATION:{'l' * 500}\r\nEND:VEVENT\r\n"
        for _ in range(20)
    )
    return _make_calendar_only_email(
        f"BEGIN:VCALENDAR\r\n{body}END:VCALENDAR\r\n".encode()
    )


def test_calendar_output_cap_trims_one_huge_event_instead_of_dropping_it():
    content = {
        "calendar_events": [calendar_ics.parse_ics(_heavy_ics(1))[0].to_dict()],
        "attached_messages": [],
    }
    assert calendar_ics.cap_calendar_output([content], 3_000) == [True]
    [event] = content["calendar_events"]
    assert len(json.dumps(event, ensure_ascii=False)) <= 3_000
    assert event["summary"] == "Evento 0" and event["meeting_urls"]


# --- Il campo dice sempre se un limite ha lasciato parti non esaminate ---

_TEXT_PART = b"Content-Type: text/plain\r\n\r\nx"


def _calendar_part(summary: str = "Invito vero") -> bytes:
    return b"Content-Type: text/calendar\r\n\r\n" + _make_ics(summary=summary)


def _multipart(parts: list[bytes], tag: str = "m", headers: bytes = b"") -> bytes:
    mark = tag.encode()
    body = b"".join(b"--%s\r\n%s\r\n" % (mark, part) for part in parts)
    return (
        headers
        + b"Content-Type: multipart/mixed; boundary=%s\r\n\r\n%s--%s--\r\n"
        % (mark, body, mark)
    )


def _forward(inner: bytes, name: str = "inoltrata.eml") -> bytes:
    disposition = b'Content-Disposition: attachment; filename="%s"\r\n' % name.encode()
    return b"Content-Type: message/rfc822\r\n" + disposition + b"\r\n" + inner


def _nested(containers: int, leaf: bytes) -> bytes:
    """`leaf` dentro `containers` multipart annidati (costruito senza ricorsione)."""
    head = b"".join(
        b"Content-Type: multipart/mixed; boundary=n%d\r\n\r\n--n%d\r\n" % (n, n)
        for n in range(containers)
    )
    tail = b"".join(b"\r\n--n%d--\r\n" % n for n in reversed(range(containers)))
    return head + leaf + tail


def _pec_with(inner: bytes) -> bytes:
    return _multipart(
        [_forward(inner, "postacert.eml")],
        "busta",
        headers=b"X-Trasporto: posta-certificata\r\n",
    )


def _summaries(parsed) -> list[str]:
    own = [e.summary for e in parsed.calendar_events]
    return own + [s for child in parsed.attached_messages for s in _summaries(child)]


def _outcome(raw: bytes, pec: bool = False) -> tuple[bool, bool]:
    parsed = mime.parse(raw, pec=pec)
    return "Invito vero" in _summaries(parsed), parsed.calendar_truncated


@pytest.mark.parametrize(
    "wrap",
    [lambda m: m, lambda m: _multipart([_forward(m)], "w")],
    ids=["diretta", "inoltrata"],
)
def test_truncation_flag_at_part_limit(wrap):
    at_limit = _multipart([_TEXT_PART] * 199 + [_calendar_part()])
    over = _multipart([_TEXT_PART] * 200 + [_calendar_part()])
    assert _outcome(wrap(at_limit)) == (True, False)
    assert _outcome(wrap(over)) == (False, True)


def test_truncation_flag_at_attached_message_limit():
    def _forwards(count):
        fillers = [_forward(_TEXT_PART)] * (count - 1)
        return _multipart([*fillers, _forward(_calendar_part())])

    assert _outcome(_forwards(5)) == (True, False)
    assert _outcome(_forwards(6)) == (False, True)
    # Il limite è per email: conta anche le allegate dentro un'allegata.
    assert _outcome(_multipart([_forward(_forwards(4))], "w")) == (True, False)
    assert _outcome(_multipart([_forward(_forwards(5))], "w")) == (False, True)


def test_truncation_flag_at_attached_depth_limit():
    def _chain(depth):
        message = _calendar_part()
        for level in range(depth):
            message = _multipart([_forward(message)], f"d{level}")
        return message

    assert _outcome(_chain(3)) == (True, False)
    assert _outcome(_chain(4)) == (False, True)


# Le profondità oltre qualche centinaio arrivano anche al limite di ricorsione di Python.
@pytest.mark.parametrize(
    "containers", [21, 25, 200, 500, 800, 900, 950, 990, 1000, 1200, 3000]
)
def test_truncation_flag_beyond_container_limit(containers):
    deep = _nested(containers, _calendar_part())
    assert _outcome(deep) == (False, True)
    assert _outcome(_multipart([_forward(deep)], "w")) == (False, True)
    assert _outcome(_pec_with(deep), pec=True) == (False, True)


def test_truncation_flag_is_off_at_container_limit():
    deep = _nested(20, _calendar_part())
    assert _outcome(deep) == (True, False)
    assert _outcome(_multipart([_forward(deep)], "w")) == (True, False)
    assert _outcome(_pec_with(deep), pec=True) == (True, False)


# --- Eventi senza campi, quota per email, tetto con i separatori ---


def _ics_of(*events: str, header: str = "") -> bytes:
    body = "".join(f"BEGIN:VEVENT\r\n{event}END:VEVENT\r\n" for event in events)
    return f"BEGIN:VCALENDAR\r\n{header}{body}END:VCALENDAR\r\n".encode()


def test_events_without_fields_are_dropped_and_do_not_use_the_event_limit():
    header = "METHOD:REQUEST\r\nX-WR-TIMEZONE:Europe/Rome\r\n"
    empty = [
        "",
        "SUMMARY:\r\n",
        "SUMMARY:   \r\n",
        "SUMMARY:\\n\r\n",
        "DTSTART;TZID=Europe/Rome:\r\n",
        "URL:ftp://example.test/x\r\n",
        "X-ALTRO:valore\r\n",
    ] * 10
    ics = _ics_of(*empty, "SUMMARY:Invito vero\r\n", *empty, header=header)
    parsed = mime.parse(_make_calendar_only_email(ics))
    assert _summaries(parsed) == ["Invito vero"]
    assert parsed.calendar_truncated is False
    # Basta un campo proprio dell'evento per tenerlo.
    for line in (
        "UID:a",
        "STATUS:CANCELLED",
        "DTSTART:20261222T100000Z",
        "DURATION:PT1H",
        "RRULE:FREQ=DAILY",
        "RECURRENCE-ID:20261222",
        "LOCATION:Sala",
        "DESCRIPTION:testo",
        "ORGANIZER:mailto:a@example.test",
        "ATTENDEE:mailto:a@example.test",
        "URL:https://example.test/x",
        "DTEND:20261222",
    ):
        assert len(calendar_ics.parse_ics(_ics_of(line + "\r\n"))) == 1, line


def _batch(raws: list[bytes]):
    service = MailService({"g": _StaticProvider(raws)})
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]
    items = service.dispatch("read_messages", {"account_id": "g", "message_ids": ids})[
        "messages"
    ]
    return service, ids, items


def _alone(raw: bytes) -> list[dict]:
    """Gli eventi compatti dell'email letta in un batch da sola."""
    return _batch([raw])[2][0]["untrusted_content"]["calendar_events"]


def _many_small_events() -> bytes:
    return _make_calendar_only_email(_ics_of(*["SUMMARY:x\r\n"] * 20))


def _many_empty_events() -> bytes:
    return _make_calendar_only_email(_ics_of(*[""] * 20))


@pytest.mark.parametrize(
    "noisy", [_many_small_events, _many_empty_events, _heavy_ics_email]
)
@pytest.mark.parametrize("count", [6, 7, 8, 9])
@pytest.mark.parametrize("position", ["prima", "ultima"])
def test_batch_invite_survives_other_emails(noisy, count, position):
    invite = _make_calendar_only_email(_make_ics(summary="Invito vero"))
    raws = [noisy() for _ in range(count)]
    index = 0 if position == "prima" else count
    raws.insert(index, invite)
    _, _, items = _batch(raws)
    assert items[index]["untrusted_content"]["calendar_events"] == _alone(invite)
    assert items[index]["calendar_events_truncated"] is False
    assert sum(_events_chars(item["untrusted_content"]) for item in items) <= 20_000
    if noisy is not _many_empty_events:  # ogni email conserva almeno un evento
        assert all(item["untrusted_content"]["calendar_events"] for item in items)


_TEAMS_LINK = (
    "https://teams.microsoft.com/l/meetup-join/19%3ameeting_"
    + "N2Y0" * 12
    + "%40thread.v2/0"
    "?context=%7b%22Tid%22%3a%2200000000-0000-0000-0000-000000000000%22%2c%22Oid%22%3a%22"
    "11111111-1111-1111-1111-111111111111%22%7d"
)
_TEAMS_OPTIONS = (
    "https://teams.microsoft.com/meetingOptions/?organizerId=11111111-1111-1111-1111-111111111111"
    "&tenantId=00000000-0000-0000-0000-000000000000&threadId=19_meeting_"
    + "N2Y0" * 12
    + "@thread.v2&messageId=0&language=it-IT"
)
_REAL_INVITES = {
    "google": _make_ics(
        uid="7kq2m4p9c1d8e5f0a3b6@google.com",
        summary="Allineamento trimestrale con il cliente",
        location="https://meet.google.com/abc-defg-hij",
        description="Partecipa con Google Meet: https://meet.google.com/abc-defg-hij\\nAltri numeri: "
        "https://tel.meet/abc-defg-hij?pin=1234567890123\\nAssistenza: "
        "https://support.google.com/a/users/answer/9282720",
    ),
    "teams": _make_ics(
        uid="040000008200E00074C5B7101A82E008" + "0" * 80,
        summary="Stato avanzamento lavori - settimana 52",
        location="Riunione di Microsoft Teams",
        url="",
        description=f"Partecipa: {_TEAMS_LINK}\\nOpzioni: {_TEAMS_OPTIONS}\\nInfo: https://aka.ms/JoinTeamsMeeting",
    ),
    "apple": _make_ics(
        uid="6B1F0C1E-2D7A-4C1B-9E55-0F6A3C2D8B41",
        summary="Pranzo di lavoro",
        location="Trattoria di Prova\\nVia Roma 1\\, 20063 Cernusco sul Naviglio MI\\, Italia",
        description="",
        url="",
        organizer='ORGANIZER;CN="Anna Bianchi":mailto:anna.bianchi@example.test',
    ),
}


@pytest.mark.parametrize("kind", _REAL_INVITES)
def test_batch_usual_invite_fits_in_the_smallest_share(kind):
    invite = _make_calendar_only_email(_REAL_INVITES[kind])
    _, _, items = _batch([_heavy_ics_email() for _ in range(9)] + [invite])
    assert items[9]["untrusted_content"]["calendar_events"] == _alone(invite)
    assert items[9]["calendar_events_truncated"] is False
    assert sum(_events_chars(item["untrusted_content"]) for item in items) <= 20_000
    assert all(
        item["untrusted_content"]["calendar_events"]
        and item["calendar_events_truncated"]
        for item in items[:9]
    )


def test_calendar_output_cap_counts_separators_and_empty_lists():
    def _contents():
        small = {"method": "", "summary": "x" * 80}
        full = {
            "calendar_events": [dict(small) for _ in range(20)],
            "attached_messages": [
                {"calendar_events": [dict(small)], "attached_messages": []}
            ],
        }
        empty = [{"calendar_events": [], "attached_messages": []} for _ in range(9)]
        return [*empty, full]

    exact = sum(_events_chars(c) for c in _contents())
    contents = _contents()
    assert calendar_ics.cap_calendar_output(contents, exact) == [False] * 10
    assert contents == _contents()

    for limit in (exact - 1, exact - 40, exact // 2, 300):
        contents = _contents()
        assert calendar_ics.cap_calendar_output(contents, limit) == [False] * 9 + [
            True
        ], limit
        assert sum(_events_chars(c) for c in contents) <= limit, limit


def test_batch_with_deep_or_oversized_messages_is_flagged():
    over = _multipart([_TEXT_PART] * 200 + [_calendar_part()])
    service, ids, items = _batch(
        [over, _nested(3000, _calendar_part()), _make_calendar_only_email(_make_ics())]
    )
    assert [item["calendar_events_truncated"] for item in items] == [True, True, False]
    for message_id, flag in zip(ids, [True, True, False], strict=False):
        read = service.dispatch(
            "read_message", {"account_id": "g", "message_id": message_id}
        )
        assert read["calendar_events_truncated"] is flag
