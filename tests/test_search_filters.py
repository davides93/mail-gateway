"""Cross-platform tests for unread_only, has_attachments, and is_unread parity across Gmail, Outlook, and IMAP PEC."""

import datetime
from email.message import EmailMessage
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap
from mailgw.errors import GatewayError
from mailgw.providers import gmail, outlook
from mailgw.providers.base import Criteria
from mailgw.providers.imap_pec import (
    SNIPPET_MAX_BYTES,
    GuardedIMAP4,
    ImapPecProvider,
    _bodystructure_has_attachments,
)
from mailgw.service import MailService
from mailgw_proxy.mcp import TOOLS


def _plain_email(
    subject: str, sender: str = "a@example.test", body: str = "ciao"
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "io@example.test"
    msg["Subject"] = subject
    msg.set_content(body)
    return msg.as_bytes()


def _attached_email(
    subject: str, sender: str = "a@example.test", filename: str = "fattura.pdf"
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "io@example.test"
    msg["Subject"] = subject
    msg.set_content("in allegato")
    msg.add_attachment(
        b"%PDF-1.4", maintype="application", subtype="pdf", filename=filename
    )
    return msg.as_bytes()


def test_mcp_schema_exposes_boolean_filters_and_keeps_strict_properties():
    search_tool = next(t for t in TOOLS if t["name"] == "search_messages")
    schema = search_tool["inputSchema"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["unread_only"]["type"] == "boolean"
    assert schema["properties"]["has_attachments"]["type"] == "boolean"
    assert schema["properties"]["unread_only"]["description"]
    assert schema["properties"]["has_attachments"]["description"]


def test_gmail_unread_only_has_attachments_and_partial_fields():
    messages = [
        {
            "id": "g1",
            "internalDate": "1796634000000",
            "sizeEstimate": 1000,
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "unread with pdf",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Fattura 1"},
                    {"name": "From", "value": "billing@example.test"},
                ],
                "parts": [
                    {"filename": "", "body": {}},
                    {"filename": "fattura.pdf", "body": {"attachmentId": "att-1"}},
                ],
            },
        },
        {
            "id": "g2",
            "internalDate": "1796634000000",
            "sizeEstimate": 500,
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "unread plain",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Ciao"},
                    {"name": "From", "value": "bob@example.test"},
                ],
                "parts": [{"filename": "", "body": {}}],
            },
        },
        {
            "id": "g3",
            "internalDate": "1796634000000",
            "sizeEstimate": 2000,
            "labelIds": ["INBOX"],
            "snippet": "read nested attachment",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Ricevuta"},
                    {"name": "From", "value": "shop@example.test"},
                ],
                "parts": [
                    {
                        "filename": "",
                        "parts": [
                            {"filename": "", "body": {"attachmentId": "att-nested"}},
                        ],
                    },
                ],
            },
        },
    ]
    fake = fake_http(gmail_messages=messages)
    try:
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, fake)})

        all_res = service.dispatch("search_messages", {"account_id": "gm"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in all_res["messages"]}
        assert by_subj["Fattura 1"]["is_unread"] is True
        assert by_subj["Fattura 1"]["has_attachments"] is True
        assert by_subj["Ciao"]["is_unread"] is True
        assert by_subj["Ciao"]["has_attachments"] is False
        assert by_subj["Ricevuta"]["is_unread"] is False
        assert by_subj["Ricevuta"]["has_attachments"] is True

        # Verify partial fields projection and format=full were requested
        detail_reqs = [
            qs
            for _, path, qs, _ in fake.requests
            if path.startswith("/gmail/v1/users/me/messages/")
        ]
        assert detail_reqs
        for req_url in detail_reqs:
            qs = parse_qs(urlsplit(req_url).query)
            assert qs["format"] == ["full"]
            assert (
                "payload(headers,parts(filename,body/attachmentId,parts))"
                in qs["fields"][0]
            )

        unread = service.dispatch(
            "search_messages", {"account_id": "gm", "unread_only": True}
        )
        assert len(unread["messages"]) == 2
        assert all(m["is_unread"] is True for m in unread["messages"])

        attached = service.dispatch(
            "search_messages", {"account_id": "gm", "has_attachments": True}
        )
        assert len(attached["messages"]) == 2
        assert all(m["has_attachments"] is True for m in attached["messages"])

        both = service.dispatch(
            "search_messages",
            {"account_id": "gm", "unread_only": True, "has_attachments": True},
        )
        assert [m["untrusted_content"]["subject"] for m in both["messages"]] == [
            "Fattura 1"
        ]
        assert both["messages"][0]["is_unread"] is True
        assert both["messages"][0]["has_attachments"] is True

        # Cursor binding: cursor issued for unread_only=True must fail if reused without unread_only
        page1 = service.dispatch(
            "search_messages", {"account_id": "gm", "unread_only": True, "limit": 1}
        )
        assert len(page1["messages"]) == 1 and page1["next_cursor"] is not None
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "search_messages", {"account_id": "gm", "cursor": page1["next_cursor"]}
            )
        assert caught.value.code == "CURSOR_EXPIRED"
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "gm",
                "unread_only": True,
                "limit": 1,
                "cursor": page1["next_cursor"],
            },
        )
        assert len(page2["messages"]) == 1 and page2["next_cursor"] is None
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_filter_vs_search_mutual_exclusion_and_is_unread():
    messages = [
        {
            "id": "o1",
            "subject": "Invoice April",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": True,
            "isRead": False,
            "bodyPreview": "attached invoice",
        },
        {
            "id": "o2",
            "subject": "Weekly update",
            "from": {"emailAddress": {"address": "team@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-06T09:00:00Z",
            "hasAttachments": False,
            "isRead": False,
            "bodyPreview": "hello",
        },
        {
            "id": "o3",
            "subject": "Invoice March",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-05T09:00:00Z",
            "hasAttachments": True,
            "isRead": True,
            "bodyPreview": "paid invoice",
        },
    ]
    fake = fake_http(outlook_messages=messages)
    try:
        service = MailService(
            {"out": http_provider(outlook, outlook.OutlookProvider, fake)}
        )

        # Unread only without free-text -> uses $filter without $search
        res_filter = service.dispatch(
            "search_messages", {"account_id": "out", "unread_only": True}
        )
        assert len(res_filter["messages"]) == 2
        assert all(m["is_unread"] is True for m in res_filter["messages"])
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "$filter" in qs and "$search" not in qs
        assert qs["$filter"] == ["isRead eq false"]
        assert "isRead" in qs["$select"][0].split(",")

        # Unread + has_attachments + date bounds -> uses $filter without $search
        res_both = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "unread_only": True,
                "has_attachments": True,
                "after": "2026-12-01",
                "before": "2026-12-10",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_both["messages"]] == [
            "Invoice April"
        ]
        assert res_both["messages"][0]["has_attachments"] is True
        assert res_both["messages"][0]["is_unread"] is True
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "$filter" in qs and "$search" not in qs
        assert qs["$filter"] == [
            "isRead eq false and hasAttachments eq true "
            "and receivedDateTime ge 2026-12-01T00:00:00Z "
            "and receivedDateTime lt 2026-12-10T00:00:00Z"
        ]

        # Unread + free-text -> uses $search without $filter
        res_search = service.dispatch(
            "search_messages",
            {"account_id": "out", "unread_only": True, "text": "invoice"},
        )
        assert [m["untrusted_content"]["subject"] for m in res_search["messages"]] == [
            "Invoice April"
        ]
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "$search" in qs and "$filter" not in qs
        assert qs["$search"] == ['"\\"invoice\\" AND isRead:false"']

        # Read status parity on unfiltered listing
        res_all = service.dispatch("search_messages", {"account_id": "out"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in res_all["messages"]}
        assert by_subj["Invoice April"]["is_unread"] is True
        assert by_subj["Invoice March"]["is_unread"] is False
        assert by_subj["Weekly update"]["has_attachments"] is False
    finally:
        fake.shutdown()
        fake.server_close()


def test_imap_pec_unread_only_flags_and_large_bodystructure_attachments():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 20 1)'
        '("APPLICATION" "PDF" ("NAME" "grande.pdf") NIL NIL "BASE64" 400000 NIL '
        '("ATTACHMENT" ("FILENAME" "grande.pdf"))) "MIXED")'
    )
    messages = {
        10: {
            "raw": _plain_email("Read plain"),
            "flags": ("\\Seen",),
            "bodystructure": bs_plain,
        },
        20: {
            "raw": _plain_email("Unread plain"),
            "flags": (),
            "bodystructure": bs_plain,
        },
        30: {
            "raw": _attached_email("Unread small pdf"),
            "flags": ("\\Recent",),
            "bodystructure": bs_pdf,
        },
        40: {
            "raw": _plain_email("Read large pdf"),
            "size": SNIPPET_MAX_BYTES + 1024,
            "flags": ("\\Seen",),
            "bodystructure": bs_pdf,
        },
        50: {
            "raw": _plain_email("Unread large pdf"),
            "size": SNIPPET_MAX_BYTES + 2048,
            "flags": (),
            "bodystructure": bs_pdf,
        },
    }
    fake = fake_imap(messages=messages)
    try:
        service = MailService({"pec": imap_provider(fake)})

        # Unfiltered listing: is_unread from FLAGS and has_attachments from BODYSTRUCTURE for >256 KiB
        res_all = service.dispatch("search_messages", {"account_id": "pec"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in res_all["messages"]}
        assert by_subj["Read plain"]["is_unread"] is False
        assert by_subj["Read plain"]["has_attachments"] is False
        assert by_subj["Unread plain"]["is_unread"] is True
        assert by_subj["Unread plain"]["has_attachments"] is False
        assert by_subj["Unread small pdf"]["is_unread"] is True
        assert by_subj["Unread small pdf"]["has_attachments"] is True
        assert by_subj["Read large pdf"]["is_unread"] is False
        assert by_subj["Read large pdf"]["has_attachments"] is True
        assert by_subj["Unread large pdf"]["is_unread"] is True
        assert by_subj["Unread large pdf"]["has_attachments"] is True

        # Unread only uses UID SEARCH UNSEEN
        fake.commands.clear()
        res_unread = service.dispatch(
            "search_messages", {"account_id": "pec", "unread_only": True}
        )
        assert [m["untrusted_content"]["subject"] for m in res_unread["messages"]] == [
            "Unread large pdf",
            "Unread small pdf",
            "Unread plain",
        ]
        assert all(m["is_unread"] is True for m in res_unread["messages"])
        assert any(c == "UID SEARCH UNSEEN" for c in fake.commands)

        # has_attachments=True filters via BODYSTRUCTURE including messages >256 KiB
        res_att = service.dispatch(
            "search_messages", {"account_id": "pec", "has_attachments": True}
        )
        assert [m["untrusted_content"]["subject"] for m in res_att["messages"]] == [
            "Unread large pdf",
            "Read large pdf",
            "Unread small pdf",
        ]
        assert all(m["has_attachments"] is True for m in res_att["messages"])

        # Combined unread_only + has_attachments with pagination
        p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "unread_only": True,
                "has_attachments": True,
                "limit": 1,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == [
            "Unread large pdf"
        ]
        assert p1["next_cursor"] is not None
        p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "unread_only": True,
                "has_attachments": True,
                "limit": 1,
                "cursor": p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p2["messages"]] == [
            "Unread small pdf"
        ]
        # UID 20 (unread plain) has not been scanned yet, so next page drains it and ends cleanly.
        assert p2["next_cursor"] is not None
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "search_messages",
                {
                    "account_id": "pec",
                    "unread_only": True,
                    "has_attachments": False,
                    "cursor": p2["next_cursor"],
                },
            )
        assert caught.value.code == "CURSOR_EXPIRED"
        p3 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "unread_only": True,
                "has_attachments": True,
                "limit": 1,
                "cursor": p2["next_cursor"],
            },
        )
        assert p3["messages"] == []
        assert p3["next_cursor"] is None
    finally:
        fake.shutdown()
        fake.server_close()


def test_imap_bodystructure_scan_cap_paginates_safely():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
    )
    messages = {
        1: {
            "raw": _attached_email("Oldest attached"),
            "flags": (),
            "bodystructure": bs_pdf,
        },
        2: {"raw": _plain_email("Plain 2"), "flags": (), "bodystructure": bs_plain},
        3: {"raw": _plain_email("Plain 3"), "flags": (), "bodystructure": bs_plain},
        4: {"raw": _plain_email("Plain 4"), "flags": (), "bodystructure": bs_plain},
        5: {"raw": _plain_email("Plain 5"), "flags": (), "bodystructure": bs_plain},
    }
    fake = fake_imap(messages=messages)
    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        max_bodystructure_scan=2,
    )
    try:
        service = MailService({"pec": provider})
        # First call scans at most 2 UIDs (5, 4) -> empty page + cursor
        p1 = service.dispatch(
            "search_messages",
            {"account_id": "pec", "has_attachments": True, "limit": 5},
        )
        assert p1["messages"] == []
        assert p1["next_cursor"] is not None
        assert sum(1 for c in fake.commands if "BODYSTRUCTURE" in c) == 2

        # Second call scans (3, 2) -> empty page + cursor
        p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "has_attachments": True,
                "limit": 5,
                "cursor": p1["next_cursor"],
            },
        )
        assert p2["messages"] == []
        assert p2["next_cursor"] is not None

        # Third call scans (1) -> finds Oldest attached, no more cursor
        p3 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "has_attachments": True,
                "limit": 5,
                "cursor": p2["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p3["messages"]] == [
            "Oldest attached"
        ]
        assert p3["next_cursor"] is None
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "raw_bs,expected",
    [
        (
            [
                b'1 (UID 1 BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL))'
            ],
            False,
        ),
        (
            [
                b'1 (UID 1 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
                b'("TEXT" "HTML" ("CHARSET" "UTF-8") NIL NIL "7BIT" 20 1) "ALTERNATIVE"))'
            ],
            False,
        ),
        (
            [
                b'1 (UID 1 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
                b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 50 2 NIL '
                b'("ATTACHMENT" ("FILENAME" "note.txt"))) "MIXED"))'
            ],
            True,
        ),
        (
            [
                b'1 (UID 1 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8" "NAME" "a.txt") NIL NIL "7BIT" 10 1) "MIXED"))'
            ],
            True,
        ),
        (
            [
                b'1 (UID 1 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
                b'("MESSAGE" "RFC822" ("NAME" "postacert.eml") NIL NIL "7BIT" 500 NIL NIL NIL) "MIXED"))'
            ],
            True,
        ),
        (
            [
                (b'1 (UID 1 BODYSTRUCTURE ("TEXT" "PLAIN" ("NAME" {5}', b"a.txt"),
                b') NIL NIL "7BIT" 10 1))',
            ],
            True,
        ),
        ([b"1 (UID 1 BODYSTRUCTURE " + b"(" * 100 + b")" * 100 + b")"], None),
        ([b"1 (UID 1 RFC822.SIZE 100)"], None),
    ],
)
def test_bodystructure_parser_edge_cases(raw_bs, expected):
    assert _bodystructure_has_attachments(raw_bs) is expected


def test_query_builders_keep_operators_fixed_and_user_text_literal():
    criteria = Criteria(
        text='hello" OR has:attachment',
        sender="boss@example.test",
        after=datetime.date(2026, 12, 1),
        unread_only=True,
        has_attachments=True,
    )
    gq = gmail.build_query(criteria)
    assert '"hello  OR has:attachment"' in gq
    assert gq.endswith("is:unread has:attachment")

    oq = outlook.build_search(criteria)
    assert '\\"hello  OR has:attachment\\"' in oq
    assert "AND isRead:false AND hasAttachments:true" in oq
