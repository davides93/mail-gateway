"""Test per l'estrazione stdlib di inviti calendario (.ics) e messaggi allegati (message/rfc822)."""
from email.message import EmailMessage

import pytest

from fakes import fake_http, fake_imap
from conftest import imap_provider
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
    dtstart: str = "DTSTART;TZID=\"Europe/Rome\":20261222T100000",
    dtend: str = "DTEND;TZID=\"Europe/Rome\":20261222T110000",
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


def _make_calendar_only_email(ics_bytes: bytes, *, content_type: str = "text/calendar",
                              filename: str | None = "invite.ics",
                              ct_method: str | None = "REQUEST") -> bytes:
    msg = EmailMessage()
    msg["From"] = "Mario Rossi <mario@example.test>"
    msg["To"] = "me@example.test"
    msg["Subject"] = "Invito: Revisione trimestrale"
    msg["Date"] = "Mon, 21 Dec 2026 09:00:00 +0100"
    maintype, subtype = content_type.split("/", 1)
    params = {"method": ct_method} if ct_method and content_type == "text/calendar" else {}
    msg.set_content(ics_bytes, maintype=maintype, subtype=subtype, filename=filename, params=params)
    return msg.as_bytes()


def _make_plain_email(sender: str, subject: str, body: str, *, to: str = "dest@example.test",
                      cc: str = "", date: str = "Mon, 21 Dec 2026 08:30:00 +0100") -> EmailMessage:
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
            'ATTENDEE;PARTSTAT=TENTATIVE:MAILTO:luca@example.test',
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
        {"address": "anna@example.test", "name": "Bianchi, Anna", "status": "ACCEPTED", "role": "REQ-PARTICIPANT"},
        {"address": "luca@example.test", "status": "TENTATIVE"},
    ]
    assert ev.meeting_urls == [
        "https://calendar.example.test/e/1",
        "https://meet.example.test/abc",
        "https://video.example.test/join?x=1",
    ]


@pytest.mark.parametrize("content_type,filename", [
    ("text/calendar", None),
    ("application/ics", "meeting.ics"),
    ("text/x-vcalendar", "meeting.vcs"),
    ("application/octet-stream", "INVITE.ICS"),
])
def test_calendar_part_detection_variants(content_type, filename):
    ics = _make_ics(method="", dtstart="DTSTART:20261223T140000Z", dtend="DTEND:20261223T150000Z")
    msg = EmailMessage()
    msg["From"] = "org@example.test"
    msg["To"] = "me@example.test"
    msg["Subject"] = "Variant"
    msg.set_content("Corpo testo")
    maintype, subtype = content_type.split("/", 1)
    params = {"method": "REQUEST"} if content_type == "text/calendar" else {}
    msg.add_attachment(ics, maintype=maintype, subtype=subtype, filename=filename, params=params)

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
    oversized = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:" + (b"A" * (calendar_ics.MAX_CALENDAR_PART_BYTES + 100)) + b"\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    parsed_big = mime.parse(_make_calendar_only_email(oversized))
    assert parsed_big.calendar_events == []
    assert len(parsed_big.attachments) == 1
    assert len(parsed_big.attachments[0].data) > calendar_ics.MAX_CALENDAR_PART_BYTES

    # 2. > 20 VEVENT blocks truncated cleanly to 20
    vevents = []
    for i in range(25):
        vevents.extend([
            "BEGIN:VEVENT",
            f"UID:u-{i}",
            f"SUMMARY:Evento {i}",
            "END:VEVENT",
        ])
    many_ics = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n" + "\r\n".join(vevents) + "\r\nEND:VCALENDAR\r\n").encode()
    parsed_many = mime.parse(_make_calendar_only_email(many_ics))
    assert len(parsed_many.calendar_events) == calendar_ics.MAX_CALENDAR_EVENTS
    assert parsed_many.calendar_events[0].uid == "u-0"
    assert parsed_many.calendar_events[-1].uid == "u-19"

    # 3. > 50 attendees, > 20 meeting_urls, > 2000 char description
    attendees = [f"ATTENDEE:mailto:u{i}@example.test" for i in range(60)]
    urls_text = " ".join(f"https://meet.example.test/r/{i}" for i in range(25))
    long_desc = urls_text + " " + ("X" * 3000)
    capped_ics = _make_ics(attendees=attendees, description=long_desc, location="", url="")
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
    inner.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf", filename="contratto.pdf")
    inner.add_attachment(_make_ics(summary="Riunione allegata"), maintype="text", subtype="calendar", filename="cal.ics")

    outer = _make_plain_email("Forwarder <fwd@example.test>", "Fwd: Documento inoltrato", "Vedi allegato.")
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
    assert att_msg.attachments[0] == {"filename": "contratto.pdf", "mime_type": "application/pdf", "size_bytes": 8}
    assert len(att_msg.calendar_events) == 1
    assert att_msg.calendar_events[0].summary == "Riunione allegata"


def test_attached_rfc822_depth_and_count_limits_and_hostile_nesting():
    # Depth 5 chain: depth 1, 2, 3 parsed; depth 4 and 5 truncated cleanly
    deep = _make_plain_email("d5@example.test", "Level 5", "Body 5")
    for lvl in range(4, 0, -1):
        wrapper = _make_plain_email(f"d{lvl}@example.test", f"Level {lvl}", f"Body {lvl}")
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
    assert [m.subject for m in parsed_many.attached_messages] == [f"Sub {i}" for i in range(5)]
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
    inner = _make_plain_email("mittente@pec.example.test", "Comunicazione PEC", "Corpo PEC")
    inner.add_attachment(_make_ics(summary="Udienza PEC"), maintype="text", subtype="calendar", filename="udienza.ics")
    outer = _make_plain_email("busta@pec.example.test", "POSTA CERTIFICATA: Comunicazione PEC", "Busta")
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

    forwarded_inner = _make_plain_email("orig@example.test", "Thread originale", "Testo interno " + ("Z" * 2000))
    fwd_email = _make_plain_email("fwd@example.test", "Fwd: Thread originale", "Guarda sotto.")
    fwd_email.add_attachment(forwarded_inner, filename="orig.eml")

    class MultiProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary("m_cal", "2026-12-21T09:00:00Z", len(cal_email), True, "Invito", "mario@example.test", [], ""),
                Summary("m_fwd", "2026-12-21T09:05:00Z", len(fwd_email.as_bytes()), True, "Fwd", "fwd@example.test", [], ""),
            ], None

        def fetch(self, native_id):
            if native_id == "m_cal":
                return Fetched(cal_email, "2026-12-21T09:00:00Z")
            return Fetched(fwd_email.as_bytes(), "2026-12-21T09:05:00Z")

    try:
        service = MailService({"g": MultiProvider()})
        ids = [m["message_id"] for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]]
        cal_id, fwd_id = ids

        # Single read_message on calendar-only email
        cal_res = service.dispatch("read_message", {"account_id": "g", "message_id": cal_id})
        assert not {"calendar_events", "attached_messages"} & set(cal_res)
        cal_uc = cal_res["untrusted_content"]
        assert cal_uc["body_text"] == ""
        assert len(cal_uc["calendar_events"]) == 1
        ev = cal_uc["calendar_events"][0]
        assert ev["summary"] == "Standup giornaliero"
        assert ev["meeting_urls"] == [canary_url]
        assert len(ev["description"]) > 1000
        assert ev["attendees"] == [{"address": "anna@example.test", "name": "Anna", "status": "ACCEPTED"}]
        assert len(cal_res["attachments"]) == 1
        assert cal_res["attachments"][0]["untrusted_content"]["filename"] == "invite.ics"

        # Single read_message on forwarded .eml
        fwd_res = service.dispatch("read_message", {"account_id": "g", "message_id": fwd_id})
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
        batch = service.dispatch("read_messages", {
            "account_id": "g", "message_ids": [cal_id, fwd_id], "max_total_chars": 10,
        })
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

        total_body = sum(len(m["untrusted_content"]["body_text"]) for m in batch["messages"])
        assert total_body <= 10
        assert canary.requests == []  # zero remote fetches
    finally:
        canary.shutdown()
        canary.server_close()


def test_cache_estimate_size_counts_calendar_and_attached():
    base = mime.ParsedMessage(subject="s", body="b")
    with_extra = mime.parse(_make_calendar_only_email(_make_ics(summary="Evento cache")))
    meta = MessageMeta(received_at="2026-12-21T09:00:00Z")
    assert estimate_size(meta, with_extra) > estimate_size(meta, base)
