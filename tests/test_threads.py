"""Test per thread_id opaco e strumento read_thread su Gmail, Outlook e IMAP/PEC."""

from email.message import EmailMessage

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap
from mailgw import gate as gatemod
from mailgw import mime
from mailgw.errors import GatewayError
from mailgw.history import History
from mailgw.providers import gmail, outlook
from mailgw.providers.base import MAX_MESSAGE_BYTES, Fetched, Thread, thread_window
from mailgw.providers.imap_pec import GuardedIMAP4
from mailgw.service import ALL_TOOLS, MailService
from mailgw_proxy.mcp import McpProxy


def _make_email(
    *,
    sender: str,
    to: str,
    subject: str,
    body: str,
    date: str,
    message_id: str | None = None,
    in_reply_to: str | None = None,
    references: str | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = date
    if message_id:
        msg["Message-ID"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
    if references:
        msg["References"] = references
    msg.set_content(body)
    return msg.as_bytes()


def _make_pec_email(
    *,
    outer_from: str,
    inner_from: str,
    subject: str,
    body: str,
    message_id: str | None = None,
    in_reply_to: str | None = None,
    references: str | None = None,
) -> bytes:
    inner = EmailMessage()
    inner["From"] = inner_from
    inner["To"] = "dest@pec.example.test"
    inner["Subject"] = subject
    inner.set_content(body)
    outer = EmailMessage()
    outer["From"] = outer_from
    outer["To"] = "dest@pec.example.test"
    outer["Subject"] = "POSTA CERTIFICATA: " + subject
    outer["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    outer["X-Trasporto"] = "posta-certificata"
    if message_id:
        outer["Message-ID"] = message_id
    if in_reply_to:
        outer["In-Reply-To"] = in_reply_to
    if references:
        outer["References"] = references
    outer.set_content("busta")
    outer.add_attachment(inner, filename="postacert.eml")
    return outer.as_bytes()


# ---- MIME threading helpers ----------------------------------------------------------------


def test_mime_thread_root_precedence_and_none():
    m_root = _make_email(
        sender="a@example.test",
        to="b@example.test",
        subject="Root",
        body="hi",
        date="Mon, 07 Dec 2026 09:00:00 +0000",
        message_id="<root@example.test>",
    )
    assert mime.thread_root(mime.parse(m_root)) == "<root@example.test>"
    assert mime.thread_root_headers(m_root) == "<root@example.test>"

    m_reply = _make_email(
        sender="b@example.test",
        to="a@example.test",
        subject="Re: Root",
        body="reply",
        date="Mon, 07 Dec 2026 10:00:00 +0000",
        message_id="<reply1@example.test>",
        in_reply_to="<root@example.test>",
    )
    assert mime.thread_root(mime.parse(m_reply)) == "<root@example.test>"
    assert mime.thread_root_headers(m_reply) == "<root@example.test>"

    m_deep = _make_email(
        sender="a@example.test",
        to="b@example.test",
        subject="Different subject",
        body="deep",
        date="Mon, 07 Dec 2026 11:00:00 +0000",
        message_id="<reply2@example.test>",
        in_reply_to="<reply1@example.test>",
        references="<root@example.test> <reply1@example.test>",
    )
    parsed_deep = mime.parse(m_deep)
    assert parsed_deep.in_reply_to == "<reply1@example.test>"
    assert parsed_deep.references == ["<root@example.test>", "<reply1@example.test>"]
    assert mime.thread_root(parsed_deep) == "<root@example.test>"
    assert mime.thread_root_headers(m_deep) == "<root@example.test>"

    m_standalone = _make_email(
        sender="c@example.test",
        to="b@example.test",
        subject="No headers",
        body="alone",
        date="Mon, 07 Dec 2026 12:00:00 +0000",
    )
    assert mime.thread_root(mime.parse(m_standalone)) is None
    assert mime.thread_root_headers(m_standalone) is None


# ---- Gmail thread support ------------------------------------------------------------------


def test_gmail_thread_id_and_read_thread():
    m1 = _make_email(
        sender="alice@example.test",
        to="me@example.test",
        subject="Topic",
        body="Prima parte",
        date="Mon, 07 Dec 2026 09:00:00 +0000",
        message_id="<g1@example.test>",
    )
    m2 = _make_email(
        sender="me@example.test",
        to="alice@example.test",
        subject="Re: Topic",
        body="Seconda parte",
        date="Mon, 07 Dec 2026 10:00:00 +0000",
        message_id="<g2@example.test>",
        in_reply_to="<g1@example.test>",
    )
    fake = fake_http(m1)
    fake.gmail_messages = {
        "gm2": {
            "raw": m2,
            "internalDate": "1796637600000",
            "threadId": "raw-gmail-thread-42",
            "subject": "Re: Topic",
            "from": "me@example.test",
        },
        "gm1": {
            "raw": m1,
            "internalDate": "1796634000000",
            "threadId": "raw-gmail-thread-42",
            "subject": "Topic",
            "from": "alice@example.test",
        },
    }
    fake.gmail_threads = {
        "raw-gmail-thread-42": [
            {
                "id": "gm2",
                "threadId": "raw-gmail-thread-42",
                "internalDate": "1796637600000",
            },
            {
                "id": "gm1",
                "threadId": "raw-gmail-thread-42",
                "internalDate": "1796634000000",
            },
        ]
    }
    try:
        provider = http_provider(gmail, gmail.GmailProvider, fake)
        service = MailService({"gmail1": provider})

        found = service.dispatch("search_messages", {"account_id": "gmail1"})
        tid = found["messages"][0]["thread_id"]
        assert isinstance(tid, str) and tid.startswith("t_")
        assert "raw-gmail-thread-42" not in str(found)

        msg = service.dispatch(
            "read_message",
            {"account_id": "gmail1", "message_id": found["messages"][0]["message_id"]},
        )
        assert msg["thread_id"] == tid
        _batch_keeps_thread_ids(service, "gmail1", found["messages"])

        thread = service.dispatch(
            "read_thread", {"account_id": "gmail1", "thread_id": tid}
        )
        assert thread["thread_id"] == tid
        assert thread["total_messages"] == 2
        assert thread["returned_messages"] == 2
        assert thread["truncated"] is False
        assert thread["next_cursor"] is None
        assert "raw-gmail-thread-42" not in str(thread)
        # Chronological order: gm1 (09:00) before gm2 (10:00)
        bodies = [
            m["untrusted_content"]["body_text"].strip() for m in thread["messages"]
        ]
        assert bodies == ["Prima parte", "Seconda parte"]
        for item in thread["messages"]:
            assert item["message_id"].startswith("m_")
            uc = item["untrusted_content"]
            assert uc["source"] == "email" and uc["notice"]
            assert "subject" in uc and "from" in uc and "body_text" in uc
    finally:
        fake.shutdown()
        fake.server_close()


def _batch_keeps_thread_ids(service, account, found):
    """Lo stesso messaggio ha lo stesso thread_id in ricerca e in lettura a gruppi."""
    batch = service.dispatch(
        "read_messages",
        {"account_id": account, "message_ids": [m["message_id"] for m in found]},
    )
    assert [item["thread_id"] for item in batch["messages"]] == [
        m["thread_id"] for m in found
    ]


# ---- Outlook thread support ----------------------------------------------------------------


def test_outlook_thread_id_and_read_thread():
    m1 = _make_email(
        sender="bob@example.test",
        to="me@example.test",
        subject="Q4",
        body="Messaggio uno",
        date="Mon, 07 Dec 2026 09:00:00 +0000",
    )
    m2 = _make_email(
        sender="me@example.test",
        to="bob@example.test",
        subject="Re: Q4",
        body="Messaggio due",
        date="Mon, 07 Dec 2026 11:00:00 +0000",
    )
    fake = fake_http(m1)
    conv = "AAQk-conv'quoted"
    fake.outlook_messages = {
        "om2": {
            "raw": m2,
            "receivedDateTime": "2026-12-07T11:00:00Z",
            "conversationId": conv,
            "subject": "Re: Q4",
            "from": "me@example.test",
        },
        "om1": {
            "raw": m1,
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "conversationId": conv,
            "subject": "Q4",
            "from": "bob@example.test",
        },
    }
    try:
        provider = http_provider(outlook, outlook.OutlookProvider, fake)
        service = MailService({"outlook1": provider})

        found = service.dispatch("search_messages", {"account_id": "outlook1"})
        tid = found["messages"][0]["thread_id"]
        assert isinstance(tid, str) and tid.startswith("t_")
        assert conv not in str(found)

        read_one = service.dispatch(
            "read_message",
            {
                "account_id": "outlook1",
                "message_id": found["messages"][0]["message_id"],
            },
        )
        assert read_one["thread_id"] == tid
        _batch_keeps_thread_ids(service, "outlook1", found["messages"])

        thread = service.dispatch(
            "read_thread", {"account_id": "outlook1", "thread_id": tid}
        )
        assert thread["total_messages"] == 2
        assert thread["returned_messages"] == 2
        assert thread["truncated"] is False
        assert thread["next_cursor"] is None
        assert conv not in str(thread)
        bodies = [
            m["untrusted_content"]["body_text"].strip() for m in thread["messages"]
        ]
        assert bodies == ["Messaggio uno", "Messaggio due"]
        # Verify single quote in conversationId was escaped in OData $filter
        filter_reqs = [
            q for m, p, q, _ in fake.requests if m == "GET" and p == "/v1.0/me/messages"
        ]
        assert filter_reqs and (
            "AAQk-conv''quoted" in filter_reqs[0]
            or "AAQk-conv%27%27quoted" in filter_reqs[0]
        )
    finally:
        fake.shutdown()
        fake.server_close()


# ---- IMAP/PEC thread support ---------------------------------------------------------------


def test_imap_pec_thread_across_inbox_and_sent_and_null_when_no_headers():
    m1 = _make_pec_email(
        outer_from="busta1@pec.example.test",
        inner_from="alice@pec.example.test",
        subject="Contratto",
        body="Primo invio",
        message_id="<root-pec@example.test>",
    )
    m2 = _make_email(
        sender="io@pec.example.test",
        to="alice@pec.example.test",
        subject="Re: Contratto",
        body="Mia risposta inviata",
        date="Mon, 07 Dec 2026 11:00:00 +0100",
        message_id="<sent-reply@example.test>",
        in_reply_to="<root-pec@example.test>",
        references="<root-pec@example.test>",
    )
    m3 = _make_email(
        sender="alice@pec.example.test",
        to="io@pec.example.test",
        subject="Oggetto cambiato",
        body="Terzo messaggio",
        date="Mon, 07 Dec 2026 12:00:00 +0100",
        message_id="<reply2@example.test>",
        in_reply_to="<sent-reply@example.test>",
        references="<root-pec@example.test> <sent-reply@example.test>",
    )
    m_alone = _make_email(
        sender="solo@pec.example.test",
        to="io@pec.example.test",
        subject="Senza header",
        body="Standalone",
        date="Mon, 07 Dec 2026 13:00:00 +0100",
    )

    fake = fake_imap(m1)
    fake.folders = {
        "INBOX": [
            (10, " 7-Dec-2026 10:00:00 +0100", m1),
            (12, " 7-Dec-2026 12:00:00 +0100", m3),
            (13, " 7-Dec-2026 13:00:00 +0100", m_alone),
        ],
        "Sent": [
            (20, " 7-Dec-2026 11:00:00 +0100", m2),
        ],
    }
    try:
        provider = imap_provider(fake)
        service = MailService({"pec1": provider})

        found = service.dispatch("search_messages", {"account_id": "pec1"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in found["messages"]}
        # Standalone message without threading headers -> thread_id is None
        assert by_subj["Senza header"]["thread_id"] is None
        standalone_read = service.dispatch(
            "read_message",
            {"account_id": "pec1", "message_id": by_subj["Senza header"]["message_id"]},
        )
        assert standalone_read["thread_id"] is None

        # Thread messages share the same opaque thread_id handle
        tid_root = by_subj["POSTA CERTIFICATA: Contratto"]["thread_id"]
        tid_reply2 = by_subj["Oggetto cambiato"]["thread_id"]
        assert isinstance(tid_root, str) and tid_root.startswith("t_")
        assert tid_root == tid_reply2
        assert "<root-pec@example.test>" not in str(found)

        # read_message returns the same thread_id
        read_m3 = service.dispatch(
            "read_message",
            {
                "account_id": "pec1",
                "message_id": by_subj["Oggetto cambiato"]["message_id"],
            },
        )
        assert read_m3["thread_id"] == tid_root
        _batch_keeps_thread_ids(service, "pec1", found["messages"])

        # read_thread returns all 3 messages across INBOX and Sent in chronological order
        thread = service.dispatch(
            "read_thread", {"account_id": "pec1", "thread_id": tid_root}
        )
        assert thread["total_messages"] == 3
        assert thread["returned_messages"] == 3
        assert thread["truncated"] is False
        assert thread["next_cursor"] is None
        assert "<root-pec@example.test>" not in str(thread)
        bodies = [
            m["untrusted_content"]["body_text"].strip() for m in thread["messages"]
        ]
        assert bodies == ["Primo invio", "Mia risposta inviata", "Terzo messaggio"]
        assert thread["messages"][0]["body_source"] == "pec_inner"
        assert (
            thread["messages"][0]["untrusted_content"]["envelope_from"]
            == "busta1@pec.example.test"
        )

        # Verify HEADER searches used literals, never inline header values
        header_cmds = [
            c for c in fake.commands if c.startswith("UID SEARCH") and "HEADER" in c
        ]
        assert header_cmds
        assert all(
            c
            in (
                "UID SEARCH CHARSET UTF-8 HEADER MESSAGE-ID",
                "UID SEARCH CHARSET UTF-8 HEADER IN-REPLY-TO",
                "UID SEARCH CHARSET UTF-8 HEADER REFERENCES",
            )
            for c in header_cmds
        )
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


# ---- Security invariants: cross-account, unknown params, guards ----------------------------


def test_cross_account_thread_id_and_unknown_params_rejected():
    m1 = _make_email(
        sender="a@example.test",
        to="b@example.test",
        subject="S",
        body="B",
        date="Mon, 07 Dec 2026 09:00:00 +0000",
        message_id="<x1@example.test>",
    )
    fake = fake_imap(m1)
    try:
        provider = imap_provider(fake)
        service = MailService({"acc_a": provider, "acc_b": provider})
        found = service.dispatch("search_messages", {"account_id": "acc_a"})
        tid = found["messages"][0]["thread_id"]
        assert tid and tid.startswith("t_")

        # Cross-account thread_id -> NOT_FOUND
        with pytest.raises(GatewayError) as exc:
            service.dispatch("read_thread", {"account_id": "acc_b", "thread_id": tid})
        assert exc.value.code == "NOT_FOUND"

        # Unknown thread_id -> NOT_FOUND
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "read_thread", {"account_id": "acc_a", "thread_id": "t_0000000000"}
            )
        assert exc.value.code == "NOT_FOUND"

        # Invalid thread_id format -> INVALID_ARGUMENT
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "read_thread", {"account_id": "acc_a", "thread_id": "../bad"}
            )
        assert exc.value.code == "INVALID_ARGUMENT"

        # Unknown parameter at MailService layer -> INVALID_ARGUMENT
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "read_thread", {"account_id": "acc_a", "thread_id": tid, "extra": 1}
            )
        assert exc.value.code == "INVALID_ARGUMENT"

        # Unknown parameter at McpProxy layer -> INVALID_ARGUMENT (never forwarded)
        forwarded = []

        class StubClient:
            def call(self, op, params):
                forwarded.append((op, params))
                return {}

        proxy = McpProxy(StubClient(), None)
        with pytest.raises(GatewayError) as exc:
            proxy.call_tool(
                "read_thread", {"account_id": "acc_a", "thread_id": tid, "extra": 1}
            )
        assert exc.value.code == "INVALID_ARGUMENT"
        assert forwarded == []
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "module,method,path",
    [
        (gmail, "POST", "/gmail/v1/users/me/threads/t1"),
        (gmail, "DELETE", "/gmail/v1/users/me/threads/t1"),
        (gmail, "PATCH", "/gmail/v1/users/me/threads/t1"),
        (gmail, "POST", "/gmail/v1/users/me/threads/t1/trash"),
        (gmail, "POST", "/gmail/v1/users/me/threads/t1/modify"),
        (outlook, "DELETE", "/v1.0/me/messages"),
        (outlook, "PATCH", "/v1.0/me/messages"),
        (outlook, "PUT", "/v1.0/me/messages"),
    ],
)
def test_http_guard_rejects_non_get_thread_routes(module, method, path):
    fake = fake_http()
    try:
        provider = http_provider(
            module,
            module.__dict__.get("GmailProvider")
            or module.__dict__.get("OutlookProvider"),
            fake,
        )
        with pytest.raises(GatewayError) as caught:
            provider._http.request(method, path)
        assert caught.value.code == "INTERNAL"
        assert fake.requests == []
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "bad_header",
    [
        "X-CUSTOM",
        "SUBJECT",
        "FROM",
        "TO",
        "RECEIVED",
        "MESSAGE-ID extra",
    ],
)
def test_imap_guard_rejects_disallowed_search_headers(bad_header):
    fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Sent", "Bozze"})
        conn.login("a", "b")
        conn.state = "SELECTED"
        sent = list(fake.commands)
        conn.literal = b"<id@example.test>"
        with pytest.raises(GatewayError) as caught:
            conn.uid("SEARCH", "CHARSET", "UTF-8", "HEADER", bad_header)
        assert caught.value.code == "INTERNAL"
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


# ---- Budget, pagination, and MAX_MESSAGE_BYTES ---------------------------------------------


def test_read_thread_pagination_max_messages_max_chars_and_size_limit():
    class MemProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def __init__(self, messages):
            self._messages = messages

        def search(self, criteria, limit, cursor):
            from mailgw.providers.base import Summary

            return [
                Summary(
                    "id0",
                    "2026-12-07T09:00:00Z",
                    100,
                    False,
                    "S",
                    "a@b",
                    [],
                    "",
                    thread_id="t_native",
                )
            ], None

        def fetch(self, native_id):
            return self._messages[0]

        def fetch_thread(
            self, native_thread_id, limit, start_id=None, include_trash_and_spam=False
        ):
            ids = [m.native_id for m in self._messages]
            page, next_id = thread_window(self._messages, ids, start_id, limit)
            return Thread(page, len(self._messages), next_id)

        def create_draft(self, draft):
            pass

    msgs = [
        Fetched(
            _make_email(
                sender="a@example.test",
                to="b@example.test",
                subject=f"S{i}",
                body=("X" * 400) + f"-{i}",
                date=f"Mon, 07 Dec 2026 0{i}:00:00 +0000",
            ),
            received_at=f"2026-12-07T0{i}:00:00Z",
            thread_id="t_native",
            native_id=f"id{i}",
        )
        for i in range(1, 5)
    ]
    service = MailService({"g": MemProvider(msgs)})
    tid = service.dispatch("search_messages", {"account_id": "g"})["messages"][0][
        "thread_id"
    ]

    # 1. max_messages pagination
    p1 = service.dispatch(
        "read_thread", {"account_id": "g", "thread_id": tid, "max_messages": 2}
    )
    assert p1["total_messages"] == 4
    assert p1["returned_messages"] == 2
    assert p1["truncated"] is True
    assert p1["next_cursor"] is not None
    assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == ["S1", "S2"]

    p2 = service.dispatch(
        "read_thread",
        {
            "account_id": "g",
            "thread_id": tid,
            "max_messages": 2,
            "cursor": p1["next_cursor"],
        },
    )
    assert p2["returned_messages"] == 2
    assert p2["truncated"] is False
    assert p2["next_cursor"] is None
    assert [m["untrusted_content"]["subject"] for m in p2["messages"]] == ["S3", "S4"]

    # 2. max_chars budget pagination
    c1 = service.dispatch(
        "read_thread", {"account_id": "g", "thread_id": tid, "max_chars": 500}
    )
    assert c1["returned_messages"] == 1
    assert c1["truncated"] is True
    assert c1["next_cursor"] is not None
    assert len(c1["messages"][0]["untrusted_content"]["body_text"]) <= 500

    c2 = service.dispatch(
        "read_thread",
        {
            "account_id": "g",
            "thread_id": tid,
            "max_chars": 500,
            "cursor": c1["next_cursor"],
        },
    )
    assert c2["returned_messages"] == 1
    assert c2["messages"][0]["untrusted_content"]["subject"] == "S2"

    # 3. Single message exceeding max_chars is truncated cleanly and still advances
    tiny = service.dispatch(
        "read_thread", {"account_id": "g", "thread_id": tid, "max_chars": 50}
    )
    assert tiny["returned_messages"] == 1
    assert tiny["truncated"] is True
    assert len(tiny["messages"][0]["untrusted_content"]["body_text"]) == 50
    assert tiny["next_cursor"] is not None

    # 4. Bad cursor -> CURSOR_EXPIRED
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_thread", {"account_id": "g", "thread_id": tid, "cursor": "tc_bad"}
        )
    assert exc.value.code == "CURSOR_EXPIRED"

    # 5. Oversized message (> MAX_MESSAGE_BYTES) -> LIMIT_EXCEEDED
    huge_provider = MemProvider(
        [
            Fetched(
                b"A" * (MAX_MESSAGE_BYTES + 1),
                "2026-12-07T09:00:00Z",
                "t_native",
                native_id="huge",
            )
        ]
    )
    huge_service = MailService({"g": huge_provider})
    huge_tid = huge_service.dispatch("search_messages", {"account_id": "g"})[
        "messages"
    ][0]["thread_id"]
    with pytest.raises(GatewayError) as exc:
        huge_service.dispatch("read_thread", {"account_id": "g", "thread_id": huge_tid})
    assert exc.value.code == "LIMIT_EXCEEDED"


# ---- Gate modes, enabled_tools, and precheck -----------------------------------------------


def test_read_thread_gate_modes_and_enabled_tools(tmp_path):
    m1 = _make_email(
        sender="a@example.test",
        to="b@example.test",
        subject="Discussione",
        body="Ciao",
        date="Mon, 07 Dec 2026 09:00:00 +0000",
        message_id="<gate-root@example.test>",
    )
    fake = fake_imap(m1)
    try:
        provider = imap_provider(fake)
        service = MailService({"pec1": provider})
        history = History(str(tmp_path / "h.sqlite3"))

        assert "read_thread" in ALL_TOOLS
        assert len(ALL_TOOLS) == 10
        assert gatemod.DEFAULT_MODES["read_thread"] == gatemod.FREE

        state_dir = tmp_path / "state"
        state_dir.mkdir(mode=0o700)
        ceiling = [frozenset(ALL_TOOLS)]
        gate = gatemod.Gate(
            service,
            lambda: (b"k1", b"k2"),
            history,
            state_dir=str(state_dir),
            ceiling=lambda: ceiling[0],
            wait=2.0,
        )

        # Default mode is free: works without approval
        tid = gate.dispatch("search_messages", {"account_id": "pec1"}, "bot1")[
            "messages"
        ][0]["thread_id"]
        res = gate.dispatch(
            "read_thread", {"account_id": "pec1", "thread_id": tid}, "bot1"
        )
        assert res["returned_messages"] == 1

        # Disabling read_thread in enabled_tools hides it from get_capabilities and returns TOOL_DISABLED
        reduced = [t for t in ALL_TOOLS if t != "read_thread"]
        ceiling[0] = frozenset(reduced)
        service.set_enabled_tools(reduced)
        assert (
            "read_thread"
            not in gate.dispatch("get_capabilities", {}, "bot1")["enabled_tools"]
        )
        with pytest.raises(GatewayError) as exc:
            gate.dispatch(
                "read_thread", {"account_id": "pec1", "thread_id": tid}, "bot1"
            )
        assert exc.value.code == "TOOL_DISABLED"

        # Re-enable and set mode to ask -> routes through precheck and waits for approval
        ceiling[0] = frozenset(ALL_TOOLS)
        service.set_enabled_tools(None)
        gate.set_mode("read_thread", gatemod.ASK)
        assert gate.modes()["read_thread"] == gatemod.ASK
        with pytest.raises(GatewayError) as exc:
            gate.dispatch(
                "read_thread", {"account_id": "pec1", "thread_id": tid}, "bot1"
            )
        assert exc.value.code == "APPROVAL_PENDING"
        pending = gate.pending()
        assert len(pending) == 1 and pending[0]["op"] == "read_thread"
        assert "Discussione" in pending[0]["details"]

        # Setting mode to off cancels pending and returns TOOL_DISABLED
        gate.set_mode("read_thread", gatemod.OFF)
        assert gate.pending() == []
        assert (
            "read_thread"
            not in gate.dispatch("get_capabilities", {}, "bot1")["enabled_tools"]
        )
        with pytest.raises(GatewayError) as exc:
            gate.dispatch(
                "read_thread", {"account_id": "pec1", "thread_id": tid}, "bot1"
            )
        assert exc.value.code == "TOOL_DISABLED"
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()
