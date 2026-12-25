"""Cross-platform tests for search filters: recipient (`to`), sort `order`, UTC `after`/`before`, `unread_only`, `has_attachments`, and `is_unread` parity."""

import datetime
import imaplib
import json
import re
import socketserver
import threading
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap
from mailgw import validate
from mailgw.errors import GatewayError
from mailgw.providers import gmail, outlook
from mailgw.providers.base import (
    ASC_LIMIT_EXCEEDED_MESSAGE,
    MAX_ASC_SCAN,
    AscCursorCache,
    Criteria,
    collect_asc_pages,
)
from mailgw.providers.http import HttpTransport
from mailgw.providers.imap_pec import (
    _MAX_BS_PARTS,
    FETCH_BATCH_SIZE,
    SNIPPET_MAX_BYTES,
    GuardedIMAP4,
    ImapPecProvider,
    _bodystructure_has_attachments,
    _bodystructure_has_attachments_batch,
)
from mailgw.service import ALL_TOOLS, MailService
from mailgw_proxy.mcp import TOOLS, McpProxy


def _serve(server):
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    return server


def _raw_email(
    subject: str,
    sender: str = "sender@example.test",
    recipient: str = "partner@example.test",
    body: str = "ciao",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = "Wed, 16 Dec 2026 10:00:00 +0000"
    msg.set_content(body)
    return msg.as_bytes()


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


# ---------------------------------------------------------------------------
# 1. MCP tool schema & validation tests
# ---------------------------------------------------------------------------


def test_mcp_tools_list_exposes_per_tool_to_and_order_and_iso_dates():
    class StubClient:
        def call(self, op, params):
            assert op == "get_capabilities"
            return {"enabled_tools": list(ALL_TOOLS)}

    proxy = McpProxy(StubClient(), None)
    resp = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    by_name = {t["name"]: t for t in resp["result"]["tools"]}
    assert all(t["inputSchema"]["additionalProperties"] is False for t in TOOLS)

    search_props = by_name["search_messages"]["inputSchema"]["properties"]
    draft_props = by_name["create_draft"]["inputSchema"]["properties"]

    assert search_props["to"]["type"] == "string"
    assert search_props["to"]["maxLength"] == 320
    assert draft_props["to"]["type"] == "array"
    assert draft_props["to"]["minItems"] == 0
    assert draft_props["to"]["maxItems"] == 20
    assert "to" not in by_name["create_draft"]["inputSchema"]["required"]

    assert search_props["order"]["type"] == "string"
    assert search_props["order"]["enum"] == ["desc", "asc"]

    pattern = re.compile(search_props["after"]["pattern"])
    assert search_props["after"]["pattern"] == search_props["before"]["pattern"]
    for good in (
        "2026-12-16",
        "2026-12-16T09:30:00Z",
        "2026-12-16T11:30:00+02:00",
        "2026-12-16T04:30:00.123456-05:00",
    ):
        assert pattern.fullmatch(good), good
    for bad in ("2026-12-16T09:30:00", "2026/12/16", "2026-12-16 09:30:00Z", "ieri"):
        assert not pattern.fullmatch(bad), bad


def test_validate_date_accepts_date_and_aware_iso_and_rejects_naive():
    assert validate.date("2026-12-16", "after") == datetime.datetime(
        2026, 12, 16, 0, 0, 0, tzinfo=datetime.UTC
    )
    assert validate.date("2026-12-16T09:30:00Z", "after") == datetime.datetime(
        2026, 12, 16, 9, 30, 0, tzinfo=datetime.UTC
    )
    assert validate.date("2026-12-16T11:30:00+02:00", "after") == datetime.datetime(
        2026, 12, 16, 9, 30, 0, tzinfo=datetime.UTC
    )
    assert validate.date(
        "2026-12-16T04:30:00.250000-05:00", "before"
    ) == datetime.datetime(2026, 12, 16, 9, 30, 0, 250000, tzinfo=datetime.UTC)

    for bad in (
        "2026-12-16T09:30:00",  # naive timestamp
        "2026-12-16T09:30:00.123",  # naive with fraction
        "2026-12-16 09:30:00Z",  # space instead of T
        "2026-13-01",  # invalid month
        "2026-12-16T25:00:00Z",  # invalid hour
        "2026-12-16T09:30:00+25:00",  # invalid offset
        "2026-12-16\n",  # trailing newline
        12345,
        None,
    ):
        with pytest.raises(GatewayError) as exc:
            validate.date(bad, "after")
        assert exc.value.code == "INVALID_ARGUMENT", bad


def test_service_validation_for_to_order_timestamps_and_unknown_keys():
    class RecordingProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def __init__(self):
            self.calls = []

        def search(self, criteria, limit, cursor):
            self.calls.append((criteria, limit, cursor))
            return [], None

    provider = RecordingProvider()
    service = MailService({"acc": provider})

    for bad_params in (
        {"account_id": "acc", "to": "a@example.test\r\nbcc:evil@example.test"},
        {"account_id": "acc", "to": "a@example.test\x00"},
        {"account_id": "acc", "to": "a@example.test\u2028b"},
        {"account_id": "acc", "to": "a" * 321},
        {"account_id": "acc", "to": ["a@example.test"]},
        {"account_id": "acc", "order": "ascending"},
        {"account_id": "acc", "order": "ASC"},
        {"account_id": "acc", "order": True},
        {"account_id": "acc", "order": None},
        {"account_id": "acc", "after": "2026-12-16T09:30:00"},
        {"account_id": "acc", "before": "2026-12-16T11:30:00"},
        {"account_id": "acc", "cc": "other@example.test"},
        {"account_id": "acc", "bcc": "other@example.test"},
    ):
        with pytest.raises(GatewayError) as exc:
            service.dispatch("search_messages", bad_params)
        assert exc.value.code == "INVALID_ARGUMENT", bad_params
    assert provider.calls == []

    # Valid call passes normalized values to provider
    service.dispatch(
        "search_messages",
        {
            "account_id": "acc",
            "folder": "sent",
            "to": "partner@example.test",
            "order": "asc",
            "after": "2026-12-16T11:30:00+02:00",
            "before": "2026-12-16T13:30:00+02:00",
        },
    )
    crit, _, _ = provider.calls[-1]
    assert crit.folder == "sent"
    assert crit.recipient == "partner@example.test"
    assert crit.order == "asc"
    assert crit.after == datetime.datetime(2026, 12, 16, 9, 30, 0, tzinfo=datetime.UTC)
    assert crit.before == datetime.datetime(
        2026, 12, 16, 11, 30, 0, tzinfo=datetime.UTC
    )


# ---------------------------------------------------------------------------
# 2. Literal escaping tests across Gmail & Outlook
# ---------------------------------------------------------------------------


def test_recipient_literal_escaping_gmail_and_outlook():
    tricky = 'partner" OR from:boss@example.test \\in:trash'
    criteria = Criteria(recipient=tricky)

    gq = gmail.build_query(criteria)
    assert gq.startswith('to:"') and gq.endswith('"')
    assert gq.count('"') == 2
    assert "\\" not in gq

    oq = outlook.build_search(criteria)
    assert oq.startswith('"to:\\"') and oq.endswith('\\""')
    assert oq.count('\\"') == 2
    # Backslash inside the literal value is replaced with space
    assert "\\in:trash" not in oq


# ---------------------------------------------------------------------------
# 3. Gmail provider integration tests
# ---------------------------------------------------------------------------


def _fake_gmail_server(messages: list[dict], page_size: int | None = None):
    """Stateful fake Gmail API server.

    Each item in `messages` has keys: id, internalDate (ms str), subject, from, to.
    Messages are served in the order provided (newest-first, matching Gmail API).
    """
    by_id = {m["id"]: m for m in messages}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)
            self.server.requests.append((path, qs))
            if path == "/gmail/v1/users/me/messages":
                max_res = int(qs.get("maxResults", ["100"])[0])
                if page_size is not None:
                    max_res = min(max_res, page_size)
                start = int(qs.get("pageToken", ["0"])[0])
                chunk = messages[start : start + max_res]
                data = {"messages": [{"id": m["id"]} for m in chunk]}
                if start + max_res < len(messages):
                    data["nextPageToken"] = str(start + max_res)
            elif path.startswith("/gmail/v1/users/me/messages/"):
                mid = path.rsplit("/", 1)[-1]
                m = by_id[mid]
                data = {
                    "id": mid,
                    "internalDate": m["internalDate"],
                    "sizeEstimate": 100,
                    "snippet": m.get("snippet", ""),
                    "payload": {
                        "headers": [
                            {"name": "Subject", "value": m["subject"]},
                            {"name": "From", "value": m.get("from", "s@example.test")},
                            {"name": "To", "value": m.get("to", "p@example.test")},
                        ]
                    },
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.requests = []
    return _serve(server)


def _gmail_provider(server, max_asc_scan: int = 1000) -> gmail.GmailProvider:
    port = server.server_address[1]
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        gmail.ROUTES,
        lambda: "tok",
        allow_loopback_http=True,
    )
    return gmail.GmailProvider("me@gmail.test", transport, max_asc_scan=max_asc_scan)


def _ms(iso_str: str) -> str:
    dt = datetime.datetime.fromisoformat(iso_str)
    return str(int(dt.timestamp() * 1000))


def test_gmail_recipient_subday_bounds_asc_pagination_and_cap():
    # Ordered newest-first like Gmail API
    msgs = [
        {
            "id": "m5",
            "internalDate": _ms("2026-12-16T11:30:00Z"),
            "subject": "At before (excluded)",
        },
        {"id": "m4", "internalDate": _ms("2026-12-16T11:00:00Z"), "subject": "Fourth"},
        {"id": "m3", "internalDate": _ms("2026-12-16T10:30:00Z"), "subject": "Third"},
        {
            "id": "m2",
            "internalDate": _ms("2026-12-16T09:30:00Z"),
            "subject": "At after (included)",
        },
        {
            "id": "m1",
            "internalDate": _ms("2026-12-16T09:29:59Z"),
            "subject": "Before after (excluded)",
        },
    ]
    srv = _fake_gmail_server(msgs, page_size=2)
    try:
        provider = _gmail_provider(srv, max_asc_scan=10)
        service = MailService({"gm": provider})

        # 1. Sub-day UTC bounds (with timezone offsets) + to + order=asc + pagination
        page1 = service.dispatch(
            "search_messages",
            {
                "account_id": "gm",
                "folder": "sent",
                "to": "partner@example.test",
                "after": "2026-12-16T11:30:00+02:00",  # 09:30:00Z
                "before": "2026-12-16T06:30:00-05:00",  # 11:30:00Z
                "order": "asc",
                "limit": 2,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            "At after (included)",
            "Third",
        ]
        assert page1["next_cursor"] is not None

        # Verify query sent to Gmail used epoch seconds and escaped to:
        list_qs = [
            qs for path, qs in srv.requests if path == "/gmail/v1/users/me/messages"
        ]
        q = list_qs[0]["q"][0]
        assert 'to:"partner@example.test"' in q
        assert (
            f"after:{int(datetime.datetime(2026, 12, 16, 9, 30, tzinfo=datetime.UTC).timestamp())}"
            in q
        )
        assert (
            f"before:{int(datetime.datetime(2026, 12, 16, 11, 30, tzinfo=datetime.UTC).timestamp())}"
            in q
        )
        assert list_qs[0]["labelIds"] == ["SENT"]

        # Cursor mismatch when changing order, to, or bounds -> CURSOR_EXPIRED
        for changed in (
            {"order": "desc"},
            {"to": "other@example.test"},
            {"after": "2026-12-16T09:00:00Z"},
            {"before": "2026-12-16T12:00:00Z"},
        ):
            bad_req = {
                "account_id": "gm",
                "folder": "sent",
                "to": "partner@example.test",
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
                "cursor": page1["next_cursor"],
                **changed,
            }
            with pytest.raises(GatewayError) as exc:
                service.dispatch("search_messages", bad_req)
            assert exc.value.code == "CURSOR_EXPIRED", changed

        # Next page using equivalent UTC Z format succeeds (same normalized signature)
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "gm",
                "folder": "sent",
                "to": "partner@example.test",
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
                "cursor": page1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            "Fourth"
        ]
        assert page2["next_cursor"] is None

        # 2. Date-only preserves YYYY/MM/DD in Gmail query
        srv.requests.clear()
        date_only = service.dispatch(
            "search_messages",
            {
                "account_id": "gm",
                "after": "2026-12-16",
                "before": "2026-12-17",
            },
        )
        list_qs = [
            qs for path, qs in srv.requests if path == "/gmail/v1/users/me/messages"
        ]
        assert list_qs[0]["q"] == ["after:2026/12/16 before:2026/12/17"]
        assert len(date_only["messages"]) == 2  # fake server page_size=2
        assert date_only["next_cursor"] is not None

        # 3. Exceeding max_asc_scan returns LIMIT_EXCEEDED
        capped = _gmail_provider(srv, max_asc_scan=3)
        capped_service = MailService({"gm": capped})
        with pytest.raises(GatewayError) as exc:
            capped_service.dispatch(
                "search_messages", {"account_id": "gm", "order": "asc"}
            )
        assert exc.value.code == "LIMIT_EXCEEDED"
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 4. Outlook provider integration tests
# ---------------------------------------------------------------------------


def _fake_outlook_server(messages: list[dict], page_size: int | None = None):
    """Stateful fake Microsoft Graph server."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)
            self.server.requests.append((path, qs))
            if not path.startswith("/v1.0/me/mailFolders/"):
                self.send_response(404)
                self.end_headers()
                return
            items = list(messages)
            if qs.get("$orderby") == ["receivedDateTime asc"]:
                items.reverse()
            top = int(qs.get("$top", ["50"])[0])
            if page_size is not None:
                top = min(top, page_size)
            skip = int(qs.get("$skip", ["0"])[0])
            chunk = items[skip : skip + top]
            data = {"value": chunk}
            if skip + top < len(items):
                data["@odata.nextLink"] = (
                    f"https://graph.microsoft.com{path}?$skip={skip + top}"
                )
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.requests = []
    return _serve(server)


def _outlook_provider(server, max_asc_scan: int = 1000) -> outlook.OutlookProvider:
    port = server.server_address[1]
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        outlook.ROUTES,
        lambda: "tok",
        allow_loopback_http=True,
    )
    return outlook.OutlookProvider(
        "me@outlook.test", transport, max_asc_scan=max_asc_scan
    )


def test_outlook_filter_orderby_and_kql_asc_and_utc_bounds():
    # Newest-first like Graph default
    msgs = [
        {
            "id": "o5",
            "receivedDateTime": "2026-12-16T11:30:00Z",
            "subject": "At before (excluded)",
        },
        {"id": "o4", "receivedDateTime": "2026-12-16T11:00:00Z", "subject": "Fourth"},
        {"id": "o3", "receivedDateTime": "2026-12-16T10:30:00Z", "subject": "Third"},
        {
            "id": "o2",
            "receivedDateTime": "2026-12-16T09:30:00Z",
            "subject": "At after (included)",
        },
        {
            "id": "o1",
            "receivedDateTime": "2026-12-16T09:29:59Z",
            "subject": "Before after (excluded)",
        },
    ]
    srv = _fake_outlook_server(msgs, page_size=2)
    try:
        provider = _outlook_provider(srv, max_asc_scan=10)
        service = MailService({"out": provider})

        # 1. No KQL terms + order=asc + UTC bounds -> uses $filter + $orderby, never $search
        res = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "after": "2026-12-16T11:30:00+02:00",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 10,
            },
        )
        path, qs = srv.requests[-1]
        assert path == "/v1.0/me/mailFolders/inbox/messages"
        assert "$search" not in qs
        assert qs["$orderby"] == ["receivedDateTime asc"]
        assert qs["$filter"] == [
            "receivedDateTime ge 2026-12-16T09:30:00Z and receivedDateTime lt 2026-12-16T11:30:00Z"
        ]
        # Page size 2 in server returned o1 (excluded) and o2 (included)
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            "At after (included)"
        ]
        assert res["next_cursor"] is not None

        # 2. KQL (`to`) + order=asc -> uses $search WITHOUT $orderby/$filter, reverses and paginates locally
        srv.requests.clear()
        page1 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "folder": "sent",
                "to": "partner@example.test",
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            "At after (included)",
            "Third",
        ]
        assert page1["next_cursor"] is not None
        for req_path, req_qs in srv.requests:
            assert req_path == "/v1.0/me/mailFolders/sentitems/messages"
            assert "$orderby" not in req_qs and "$filter" not in req_qs
            assert 'to:\\"partner@example.test\\"' in req_qs["$search"][0]
            assert "received>=2026-12-16T09:30:00Z" in req_qs["$search"][0]
            assert "received<2026-12-16T11:30:00Z" in req_qs["$search"][0]

        # Next page uses local opaque cursor without hitting Graph again
        before_count = len(srv.requests)
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "folder": "sent",
                "to": "partner@example.test",
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
                "cursor": page1["next_cursor"],
            },
        )
        assert len(srv.requests) == before_count
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            "Fourth"
        ]
        assert page2["next_cursor"] is None

        # Cursor mismatch -> CURSOR_EXPIRED
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "search_messages",
                {
                    "account_id": "out",
                    "folder": "sent",
                    "to": "partner@example.test",
                    "after": "2026-12-16T09:30:00Z",
                    "before": "2026-12-16T11:30:00Z",
                    "order": "desc",
                    "limit": 2,
                    "cursor": page1["next_cursor"],
                },
            )
        assert exc.value.code == "CURSOR_EXPIRED"

        # 3. KQL + order=asc exceeding max_asc_scan -> LIMIT_EXCEEDED
        capped = _outlook_provider(srv, max_asc_scan=3)
        capped_service = MailService({"out": capped})
        with pytest.raises(GatewayError) as exc:
            capped_service.dispatch(
                "search_messages",
                {
                    "account_id": "out",
                    "to": "partner@example.test",
                    "order": "asc",
                },
            )
        assert exc.value.code == "LIMIT_EXCEEDED"
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 5. IMAP / PEC provider & CommandGuard tests
# ---------------------------------------------------------------------------


def _fake_multi_imap(messages: dict[int, tuple[str, bytes]]):
    """Fake IMAP server supporting multiple UIDs with distinct INTERNALDATE and bodies."""

    class Handler(socketserver.StreamRequestHandler):
        def send(self, line):
            self.wfile.write(line.encode() + b"\r\n")

        def handle(self):
            self.send("* OK finto")
            while line := self.rfile.readline():
                text = line.decode().rstrip("\r\n")
                literal = None
                if match := re.search(r" \{(\d+)\}$", text):
                    self.send("+ ok")
                    literal = self.rfile.read(int(match[1]))
                    self.rfile.readline()
                    text = text[: match.start()]
                tag, command = text.split(" ", 1)
                self.server.commands.append(command)
                self.server.literals.append(literal)
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "EXAMINE":
                    self.send(f"* {len(messages)} EXISTS")
                    self.send("* OK [UIDVALIDITY 99] ok")
                elif command.startswith("UID SEARCH"):
                    uids_str = " ".join(str(u) for u in sorted(messages))
                    self.send(f"* SEARCH {uids_str}")
                elif command.startswith("UID FETCH"):
                    parts = command.split()
                    for uid in map(int, parts[2].split(",")):
                        internaldate, raw = messages[uid]
                        if "RFC822.SIZE" in command:
                            self.send(
                                f"* 1 FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                f'INTERNALDATE "{internaldate}")'
                            )
                        else:
                            data = (
                                raw
                                if "BODY.PEEK[]" in command
                                else raw.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
                            )
                            self.wfile.write(
                                b"* 1 FETCH (UID %d BODY[] {%d}\r\n" % (uid, len(data))
                                + data
                                + b")\r\n"
                            )
                elif verb == "LOGOUT":
                    self.send("* BYE")
                    self.send(f"{tag} OK")
                    return
                self.send(f"{tag} OK fatto")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.commands, server.literals = [], []
    return _serve(server)


def test_imap_command_guard_allows_to_and_blocks_disallowed_search_keys():
    fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.select("INBOX", readonly=True)

        # Allowed: UID SEARCH CHARSET UTF-8 TO <literal>
        conn.literal = b'partner@example.test" OR FROM boss'
        status, _ = conn.uid("SEARCH", "CHARSET", "UTF-8", "TO")
        assert status == "OK"
        assert b'partner@example.test" OR FROM boss' in fake.literals

        # Allowed: ascending and descending positive-integer UID ranges
        status, _ = conn.uid("SEARCH", "UID", "51:*")
        assert status == "OK"
        conn.literal = b"alice@example.test"
        status, _ = conn.uid("SEARCH", "CHARSET", "UTF-8", "UID", "51:*", "FROM")
        assert status == "OK"
        status, _ = conn.uid("SEARCH", "UID", "1:50")
        assert status == "OK"

        # Disallowed: CC, BCC, HEADER, STORE, SELECT, zero/wildcard/comma/arbitrary UID ranges
        sent = list(fake.commands)
        for bad_call in (
            lambda: conn.uid("SEARCH", "CHARSET", "UTF-8", "CC"),
            lambda: conn.uid("SEARCH", "CHARSET", "UTF-8", "BCC"),
            lambda: conn.uid("SEARCH", "OR", "ALL", "ALL"),
            lambda: conn.uid("STORE", "5", "+FLAGS", "\\Seen"),
            lambda: conn.select("INBOX"),
            lambda: conn.uid("SEARCH", "UID", "0:*"),
            lambda: conn.uid("SEARCH", "UID", "*:*"),
            lambda: conn.uid("SEARCH", "UID", "1:10,20"),
            lambda: conn.uid("SEARCH", "UID", "10:20"),
            lambda: conn.uid("SEARCH", "UID", "01:*"),
            lambda: conn.uid("SEARCH", "CHARSET", "UTF-8", "UID", "0:*", "FROM"),
        ):
            with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                bad_call()
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


def test_imap_pec_recipient_asc_pagination_and_subday_internaldate_filtering():
    messages = {
        10: ("16-Dec-2026 10:29:59 +0100", _raw_email("Too early")),  # 09:29:59Z
        11: (
            "16-Dec-2026 10:30:00 +0100",
            _raw_email("At after (included)"),
        ),  # 09:30:00Z
        12: ("16-Dec-2026 11:00:00 +0100", _raw_email("Middle")),  # 10:00:00Z
        13: ("16-Dec-2026 12:00:00 +0100", _raw_email("Late included")),  # 11:00:00Z
        14: (
            "16-Dec-2026 12:30:00 +0100",
            _raw_email("At before (excluded)"),
        ),  # 11:30:00Z
    }
    srv = _fake_multi_imap(messages)
    endpoint = ("127.0.0.1", srv.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
    )
    try:
        service = MailService({"pec": provider})

        # 1. Sub-day UTC window + TO literal + order=asc + pagination
        tricky_to = 'partner" OR from:boss@example.test'
        page1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "sent",
                "to": tricky_to,
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            "At after (included)",
            "Middle",
        ]
        assert page1["next_cursor"] is not None

        # Verify widened SINCE/BEFORE pushed down with literal TO command
        assert any(
            "UID SEARCH CHARSET UTF-8 SINCE 15-Dec-2026 BEFORE 18-Dec-2026 TO" in c
            for c in srv.commands
        )
        assert tricky_to.encode("utf-8") in srv.literals

        # Next ascending page pushes UID 13:* with widened SINCE/BEFORE and TO, returns UID 13 and stops cleanly
        srv.commands.clear()
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "sent",
                "to": tricky_to,
                "after": "2026-12-16T09:30:00Z",
                "before": "2026-12-16T11:30:00Z",
                "order": "asc",
                "limit": 2,
                "cursor": page1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            "Late included"
        ]
        assert page2["next_cursor"] is None
        assert any(
            "UID SEARCH CHARSET UTF-8 UID 13:* SINCE 15-Dec-2026 BEFORE 18-Dec-2026 TO"
            in c
            for c in srv.commands
        )

        # Cursor from asc rejected when order=desc
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "search_messages",
                {
                    "account_id": "pec",
                    "folder": "sent",
                    "to": tricky_to,
                    "after": "2026-12-16T09:30:00Z",
                    "before": "2026-12-16T11:30:00Z",
                    "order": "desc",
                    "limit": 2,
                    "cursor": page1["next_cursor"],
                },
            )
        assert exc.value.code == "CURSOR_EXPIRED"

        # 2. Date-only uses exact SINCE/BEFORE dates (not widened)
        srv.commands.clear()
        date_only = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16",
                "before": "2026-12-17",
                "order": "desc",
            },
        )
        assert any(
            "UID SEARCH SINCE 16-Dec-2026 BEFORE 17-Dec-2026" in c for c in srv.commands
        )
        assert len(date_only["messages"]) == 5
        assert (
            date_only["messages"][0]["untrusted_content"]["subject"]
            == "At before (excluded)"
        )
        assert date_only["messages"][-1]["untrusted_content"]["subject"] == "Too early"
    finally:
        provider.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. Unread-only, has_attachments, and is_unread parity tests
# ---------------------------------------------------------------------------


def test_mcp_schema_exposes_boolean_filters_and_keeps_strict_properties():
    search_tool = next(t for t in TOOLS if t["name"] == "search_messages")
    schema = search_tool["inputSchema"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["unread_only"]["type"] == "boolean"
    assert schema["properties"]["flagged_only"]["type"] == "boolean"
    assert schema["properties"]["has_attachments"]["type"] == "boolean"
    assert schema["properties"]["unread_only"]["description"]
    assert schema["properties"]["flagged_only"]["description"]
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
            assert qs["fields"] == [gmail._GMAIL_FIELDS]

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


def _parse_google_fields(mask: str) -> dict:
    """Parse a Google API partial-response `fields` mask into a nested dict.

    A leaf value of ``None`` means the field is unmasked (include entire subtree).
    """
    pos = 0
    length = len(mask)

    def parse_group() -> dict:
        nonlocal pos
        node: dict = {}
        while pos < length and mask[pos] != ")":
            start = pos
            while pos < length and mask[pos] not in ",()/":
                pos += 1
            name = mask[start:pos].strip()
            assert name, f"unexpected empty token at {pos} in {mask!r}"
            if pos < length and mask[pos] == "/":
                pos += 1
                sub_start = pos
                while pos < length and mask[pos] not in ",()":
                    pos += 1
                tail = mask[sub_start:pos].strip()
                sub = None
                if pos < length and mask[pos] == "(":
                    pos += 1
                    sub = parse_group()
                    assert pos < length and mask[pos] == ")"
                    pos += 1
                cur = node.setdefault(name, {})
                parts = tail.split("/")
                for segment in parts[:-1]:
                    cur = cur.setdefault(segment, {})
                cur[parts[-1]] = sub
            elif pos < length and mask[pos] == "(":
                pos += 1
                sub = parse_group()
                assert pos < length and mask[pos] == ")"
                pos += 1
                node[name] = sub
            else:
                node[name] = None
            if pos < length and mask[pos] == ",":
                pos += 1
        return node

    tree = parse_group()
    assert pos == length, f"unparsed trailing mask at {pos}: {mask[pos:]!r}"
    return tree


def _project_google_fields(value, tree):
    """Apply a parsed Google API `fields` tree to a JSON-like Python structure."""
    if tree is None:
        return value
    if isinstance(value, list):
        projected_items = [_project_google_fields(item, tree) for item in value]
        return [item for item in projected_items if item is not None]
    if isinstance(value, dict):
        out = {}
        for key, subtree in tree.items():
            if key not in value:
                continue
            projected = _project_google_fields(value[key], subtree)
            if (
                subtree is not None
                and isinstance(projected, (dict, list))
                and not projected
            ):
                continue
            out[key] = projected
        return out
    return value


def _collect_dict_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(k)
            keys.update(_collect_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_dict_keys(item))
    return keys


def test_gmail_fields_masks_all_nested_parts_and_excludes_body_data():
    fields = gmail._GMAIL_FIELDS
    assert fields.startswith(
        "id,threadId,internalDate,sizeEstimate,labelIds,snippet,payload(headers,parts("
    )
    assert re.findall(r"\bparts\b(?!\()", fields) == []
    assert len(re.findall(r"\bparts\(", fields)) == gmail._GMAIL_PARTS_MASK_DEPTH
    assert "body/data" not in fields
    assert "data" not in fields
    assert fields.count("(") == fields.count(")")

    parsed = _parse_google_fields(fields)
    assert set(parsed.keys()) == {
        "id",
        "threadId",
        "internalDate",
        "sizeEstimate",
        "labelIds",
        "snippet",
        "payload",
    }
    assert parsed["payload"]["headers"] is None

    # Walk the nested parts selector to verify bounded depth and leaf omission of parts.
    node = parsed["payload"]["parts"]
    for level in range(1, gmail._GMAIL_PARTS_MASK_DEPTH + 1):
        assert node["filename"] is None
        assert node["body"] == {"attachmentId": None}
        if level < gmail._GMAIL_PARTS_MASK_DEPTH:
            assert isinstance(node["parts"], dict)
            node = node["parts"]
        else:
            assert "parts" not in node

    with pytest.raises(ValueError):
        gmail._parts_field_mask(0)


def test_gmail_fields_projection_strips_body_data_and_preserves_nested_attachment_detection():
    inline_blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 200
    tree = _parse_google_fields(gmail._GMAIL_FIELDS)

    nested_with_att = {
        "id": "m-nested-att",
        "internalDate": "1796634000000",
        "sizeEstimate": 64000,
        "labelIds": ["INBOX", "UNREAD"],
        "snippet": "signed multipart with attachment",
        "payload": {
            "mimeType": "multipart/signed",
            "headers": [
                {"name": "Subject", "value": "Contratto firmato"},
                {"name": "From", "value": "legal@example.test"},
            ],
            "parts": [
                {
                    "partId": "0",
                    "mimeType": "multipart/mixed",
                    "filename": "",
                    "headers": [{"name": "Content-Type", "value": "multipart/mixed"}],
                    "body": {"size": 0},
                    "parts": [
                        {
                            "partId": "0.0",
                            "mimeType": "multipart/alternative",
                            "filename": "",
                            "headers": [
                                {
                                    "name": "Content-Type",
                                    "value": "multipart/alternative",
                                }
                            ],
                            "body": {"size": 0},
                            "parts": [
                                {
                                    "partId": "0.0.0",
                                    "mimeType": "text/plain",
                                    "filename": "",
                                    "headers": [
                                        {"name": "Content-Type", "value": "text/plain"}
                                    ],
                                    "body": {
                                        "size": len(inline_blob),
                                        "data": inline_blob,
                                    },
                                },
                                {
                                    "partId": "0.0.1",
                                    "mimeType": "text/html",
                                    "filename": "",
                                    "headers": [
                                        {"name": "Content-Type", "value": "text/html"}
                                    ],
                                    "body": {
                                        "size": len(inline_blob),
                                        "data": inline_blob,
                                    },
                                },
                            ],
                        },
                        {
                            "partId": "0.1",
                            "mimeType": "application/pdf",
                            "filename": "contratto.pdf",
                            "headers": [
                                {"name": "Content-Disposition", "value": "attachment"}
                            ],
                            "body": {"attachmentId": "att-deep-1", "size": 50000},
                        },
                    ],
                },
            ],
        },
    }

    nested_no_att = {
        "id": "m-nested-plain",
        "internalDate": "1796634000000",
        "sizeEstimate": 16000,
        "labelIds": ["INBOX"],
        "snippet": "multipart html only",
        "payload": {
            "mimeType": "multipart/related",
            "headers": [
                {"name": "Subject", "value": "Newsletter"},
                {"name": "From", "value": "news@example.test"},
            ],
            "parts": [
                {
                    "partId": "0",
                    "mimeType": "multipart/alternative",
                    "filename": "",
                    "headers": [
                        {"name": "Content-Type", "value": "multipart/alternative"}
                    ],
                    "body": {"size": 0},
                    "parts": [
                        {
                            "partId": "0.0",
                            "mimeType": "text/html",
                            "filename": "",
                            "headers": [{"name": "Content-Type", "value": "text/html"}],
                            "body": {"size": len(inline_blob), "data": inline_blob},
                        },
                    ],
                },
            ],
        },
    }

    # Build a chain with an attachment at exact depth _GMAIL_PARTS_MASK_DEPTH vs depth + 1.
    def _wrap_parts(leaf: dict, depth: int) -> dict:
        node = leaf
        for _ in range(depth - 1):
            node = {"filename": "", "body": {"data": inline_blob}, "parts": [node]}
        return {"id": f"depth-{depth}", "payload": {"headers": [], "parts": [node]}}

    att_at_limit = _wrap_parts(
        {"filename": "", "body": {"attachmentId": "att-limit", "data": inline_blob}},
        gmail._GMAIL_PARTS_MASK_DEPTH,
    )
    att_beyond_limit = _wrap_parts(
        {"filename": "too-deep.bin", "body": {"attachmentId": "att-too-deep"}},
        gmail._GMAIL_PARTS_MASK_DEPTH + 1,
    )

    proj_with_att = _project_google_fields(nested_with_att, tree)
    proj_no_att = _project_google_fields(nested_no_att, tree)
    proj_at_limit = _project_google_fields(att_at_limit, tree)
    proj_beyond_limit = _project_google_fields(att_beyond_limit, tree)

    for projected in (proj_with_att, proj_no_att, proj_at_limit, proj_beyond_limit):
        parts_keys = _collect_dict_keys(projected["payload"].get("parts", []))
        assert "data" not in parts_keys
        assert "headers" not in parts_keys
        assert "mimeType" not in parts_keys

    assert proj_with_att["payload"]["headers"] == nested_with_att["payload"]["headers"]
    assert gmail._has_attachments(proj_with_att["payload"]) is True
    assert gmail._has_attachments(proj_no_att["payload"]) is False
    assert gmail._has_attachments(proj_at_limit["payload"]) is True
    assert gmail._has_attachments(proj_beyond_limit["payload"]) is False


def test_gmail_fields_50_message_multipart_wire_size_reduction():
    legacy_mask = (
        "id,internalDate,sizeEstimate,labelIds,snippet,"
        "payload(headers,parts(filename,body/attachmentId,parts))"
    )
    legacy_tree = _parse_google_fields(legacy_mask)
    bounded_tree = _parse_google_fields(gmail._GMAIL_FIELDS)

    html_b64 = "PGh0bWw+PGJvZHk+PHA+SGVsbG8gd29ybGQ8L3A+PC9ib2R5PjwvaHRtbD4=" * 150
    text_b64 = "SGVsbG8gd29ybGQgdGhpcyBpcyBhIHBsYWluIHRleHQgYm9keS4=" * 40

    fixture_50 = []
    for i in range(50):
        parts = [
            {
                "partId": "0",
                "mimeType": "multipart/alternative",
                "filename": "",
                "headers": [{"name": "Content-Type", "value": "multipart/alternative"}],
                "body": {"size": 0},
                "parts": [
                    {
                        "partId": "0.0",
                        "mimeType": "text/plain",
                        "filename": "",
                        "headers": [
                            {
                                "name": "Content-Type",
                                "value": "text/plain; charset=UTF-8",
                            }
                        ],
                        "body": {"size": len(text_b64), "data": text_b64},
                    },
                    {
                        "partId": "0.1",
                        "mimeType": "text/html",
                        "filename": "",
                        "headers": [
                            {
                                "name": "Content-Type",
                                "value": "text/html; charset=UTF-8",
                            }
                        ],
                        "body": {"size": len(html_b64), "data": html_b64},
                    },
                ],
            },
        ]
        if i % 2 == 0:
            parts.append(
                {
                    "partId": "1",
                    "mimeType": "application/pdf",
                    "filename": f"invoice-{i}.pdf",
                    "headers": [{"name": "Content-Disposition", "value": "attachment"}],
                    "body": {"attachmentId": f"att-{i}", "size": 12345},
                }
            )
        fixture_50.append(
            {
                "id": f"msg-{i}",
                "internalDate": "1796634000000",
                "sizeEstimate": 25000,
                "labelIds": ["INBOX", "UNREAD"],
                "snippet": f"Message snippet {i}",
                "payload": {
                    "mimeType": "multipart/mixed",
                    "headers": [
                        {"name": "Subject", "value": f"Invoice {i}"},
                        {"name": "From", "value": f"sender{i}@example.test"},
                        {"name": "To", "value": "io@example.test"},
                    ],
                    "parts": parts,
                },
            }
        )

    legacy_projected = [_project_google_fields(m, legacy_tree) for m in fixture_50]
    bounded_projected = [_project_google_fields(m, bounded_tree) for m in fixture_50]

    legacy_bytes = sum(len(json.dumps(m).encode("utf-8")) for m in legacy_projected)
    bounded_bytes = sum(len(json.dumps(m).encode("utf-8")) for m in bounded_projected)

    assert legacy_bytes / bounded_bytes >= 10.0
    for orig, proj in zip(fixture_50, bounded_projected, strict=True):
        assert "data" not in _collect_dict_keys(proj["payload"].get("parts", []))
        assert gmail._has_attachments(proj["payload"]) == gmail._has_attachments(
            orig["payload"]
        )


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
        # First call scans at most 2 UIDs (5, 4) in a single batched FETCH -> empty page + cursor
        p1 = service.dispatch(
            "search_messages",
            {"account_id": "pec", "has_attachments": True, "limit": 5},
        )
        assert p1["messages"] == []
        assert p1["next_cursor"] is not None
        assert [c for c in fake.commands if "BODYSTRUCTURE" in c] == [
            "UID FETCH 5,4 (BODYSTRUCTURE)"
        ]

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


def test_bodystructure_batch_parser_edge_cases():
    # Out-of-order responses, literal filename, malformed deep structure, UID after BODYSTRUCTURE,
    # _MAX_BS_PARTS isolation per message, and omitted/expunged UIDs.
    many_plain_parts = (
        b"("
        + b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        * (_MAX_BS_PARTS + 5)
        + b' "MIXED")'
    )
    data = [
        b'1 (UID 30 BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL))',
        (b'2 (UID 10 BODYSTRUCTURE ("TEXT" "PLAIN" ("NAME" {5}', b"a.txt"),
        b') NIL NIL "7BIT" 10 1))',
        b"3 (UID 20 BODYSTRUCTURE " + b"(" * 100 + b")" * 100 + b")",
        b'4 (BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        b'("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        b'("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED") UID 40)',
        b"5 (UID 50 BODYSTRUCTURE " + many_plain_parts + b")",
        b'6 (UID 60 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        b'("APPLICATION" "PDF" ("NAME" "after.pdf") NIL NIL "BASE64" 50 NIL '
        b'("ATTACHMENT" ("FILENAME" "after.pdf"))) "MIXED"))',
    ]
    parsed = _bodystructure_has_attachments_batch(data)
    assert parsed == {
        30: False,
        10: True,
        20: None,
        40: True,
        50: False,
        60: True,
    }
    assert parsed.get(99) is None  # expunged/omitted UID


def test_imap_sparse_200_message_attachment_search_batches_bodystructure():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
    )
    messages = {
        uid: (
            {
                "raw": _attached_email(f"Attached {uid}"),
                "flags": (),
                "bodystructure": bs_pdf,
            }
            if uid % 20 == 0
            else {
                "raw": _plain_email(f"Plain {uid}"),
                "flags": (),
                "bodystructure": bs_plain,
            }
        )
        for uid in range(1, 201)
    }
    fake = fake_imap(messages=messages)
    try:
        provider = imap_provider(fake)
        service = MailService({"pec": provider})
        res = service.dispatch(
            "search_messages",
            {"account_id": "pec", "has_attachments": True, "limit": 50},
        )
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            f"Attached {uid}" for uid in range(200, 0, -20)
        ]
        assert res["next_cursor"] is None
        bs_cmds = [c for c in fake.commands if "BODYSTRUCTURE" in c]
        assert len(bs_cmds) <= 4
        assert len(bs_cmds) == 200 // FETCH_BATCH_SIZE
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_batched_attachment_search_out_of_order_expunged_literal_and_malformed():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_literal = '("TEXT" "PLAIN" ("NAME" {5}\r\na.txt) NIL NIL "7BIT" 10 1)'
    bs_deep = "(" * 80 + ")" * 80
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
    )
    messages = {
        1: {
            "raw": _attached_email("Literal att"),
            "flags": (),
            "bodystructure": bs_literal,
        },
        2: {
            "raw": _plain_email("Malformed deep"),
            "flags": (),
            "bodystructure": bs_deep,
        },
        # UID 3 is expunged between SEARCH and FETCH
        4: {"raw": _plain_email("Plain"), "flags": (), "bodystructure": bs_plain},
        5: {"raw": _attached_email("PDF att"), "flags": (), "bodystructure": bs_pdf},
    }

    class _OutOfOrderHandler(socketserver.StreamRequestHandler):
        def send(self, line: str):
            self.wfile.write(line.encode("latin-1") + b"\r\n")

        def handle(self):
            self.send("* OK finto")
            while line := self.rfile.readline():
                text = line.decode("latin-1").rstrip("\r\n")
                tag, command = text.split(" ", 1)
                self.server.commands.append(command)
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "EXAMINE":
                    self.send("* 5 EXISTS")
                    self.send("* OK [UIDVALIDITY 77] ok")
                elif command.startswith("UID SEARCH"):
                    self.send("* SEARCH 1 2 3 4 5")
                elif command.startswith("UID FETCH"):
                    parts = command.split()
                    req_uids = [int(u) for u in parts[2].split(",")]
                    # Return FETCH responses out of order and omit expunged UID 3
                    for seq, uid in enumerate(reversed(req_uids), 1):
                        msg = messages.get(uid)
                        if msg is None:
                            continue
                        raw = msg["raw"]
                        if "RFC822.SIZE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                'INTERNALDATE " 7-Dec-2026 10:00:00 +0100" FLAGS ())'
                            )
                        elif "BODYSTRUCTURE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} BODYSTRUCTURE {msg['bodystructure']})"
                            )
                        else:
                            self.wfile.write(
                                f"* {seq} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode(
                                    "ascii"
                                )
                                + raw
                                + b")\r\n"
                            )
                elif verb == "LOGOUT":
                    self.send("* BYE")
                    self.send(f"{tag} OK")
                    return
                self.send(f"{tag} OK fatto")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _OutOfOrderHandler)
    server.daemon_threads = True
    server.commands = []
    _serve(server)
    endpoint = ("127.0.0.1", server.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
    )
    try:
        service = MailService({"pec": provider})
        res = service.dispatch(
            "search_messages",
            {"account_id": "pec", "has_attachments": True, "limit": 10},
        )
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            "PDF att",
            "Literal att",
        ]
        assert res["next_cursor"] is None
        bs_cmds = [c for c in server.commands if "BODYSTRUCTURE" in c]
        assert bs_cmds == ["UID FETCH 5,4,3,2,1 (BODYSTRUCTURE)"]
    finally:
        provider.close()
        server.shutdown()
        server.server_close()


def test_imap_batched_attachment_search_with_date_bounds():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
    )
    messages = {
        1: {
            "raw": _attached_email("In range old"),
            "flags": (),
            "bodystructure": bs_pdf,
            "date": "10-Dec-2026 12:00:00 +0000",
        },
        2: {
            "raw": _attached_email("Out of range"),
            "flags": (),
            "bodystructure": bs_pdf,
            "date": "01-Dec-2026 12:00:00 +0000",
        },
        3: {
            "raw": _plain_email("In range plain"),
            "flags": (),
            "bodystructure": bs_plain,
            "date": "11-Dec-2026 12:00:00 +0000",
        },
        4: {
            "raw": _attached_email("In range new"),
            "flags": (),
            "bodystructure": bs_pdf,
            "date": "12-Dec-2026 12:00:00 +0000",
        },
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
        max_bodystructure_scan=3,
    )
    try:
        service = MailService({"pec": provider})
        # Scans UIDs 4, 3, 2 (budget=3): UID 2 is out of date range so BODYSTRUCTURE is only fetched for 4,3
        p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "has_attachments": True,
                "after": "2026-12-09T00:00:00Z",
                "before": "2026-12-15T00:00:00Z",
                "limit": 5,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == [
            "In range new"
        ]
        assert p1["next_cursor"] is not None
        assert [c for c in fake.commands if "BODYSTRUCTURE" in c] == [
            "UID FETCH 4,3 (BODYSTRUCTURE)"
        ]

        # Next page resumes at UID 1 and finds "In range old"
        fake.commands.clear()
        p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "has_attachments": True,
                "after": "2026-12-09T00:00:00Z",
                "before": "2026-12-15T00:00:00Z",
                "limit": 5,
                "cursor": p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p2["messages"]] == [
            "In range old"
        ]
        assert p2["next_cursor"] is None
        assert [c for c in fake.commands if "BODYSTRUCTURE" in c] == [
            "UID FETCH 1 (BODYSTRUCTURE)"
        ]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_all_folders_batched_attachment_search_shares_scan_budget():
    bs_plain = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
    bs_pdf = (
        '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
        '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
        '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
    )
    mailboxes = {
        "INBOX": {
            1: {
                "raw": _plain_email("Inbox plain 1"),
                "flags": (),
                "bodystructure": bs_plain,
            },
            2: {
                "raw": _attached_email("Inbox att 2"),
                "flags": (),
                "bodystructure": bs_pdf,
            },
        },
        "Inviata": {
            10: {
                "raw": _attached_email("Sent att 10"),
                "flags": (),
                "bodystructure": bs_pdf,
            },
            11: {
                "raw": _plain_email("Sent plain 11"),
                "flags": (),
                "bodystructure": bs_plain,
            },
            12: {
                "raw": _plain_email("Sent plain 12"),
                "flags": (),
                "bodystructure": bs_plain,
            },
        },
        "Bozze": {},
    }

    class _MultiFolderHandler(socketserver.StreamRequestHandler):
        def send(self, line: str):
            self.wfile.write(line.encode("ascii") + b"\r\n")

        def handle(self):
            current = "INBOX"
            self.send("* OK finto")
            while line := self.rfile.readline():
                text = line.decode("ascii").rstrip("\r\n")
                tag, command = text.split(" ", 1)
                self.server.commands.append(command)
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "LIST":
                    self.send('* LIST (\\HasNoChildren) "/" "INBOX"')
                    self.send('* LIST (\\HasNoChildren \\Sent) "/" "Inviata"')
                    self.send('* LIST (\\HasNoChildren \\Drafts) "/" "Bozze"')
                elif verb == "EXAMINE":
                    current = command.split(" ", 1)[1].strip('"')
                    msgs = mailboxes[current]
                    self.send(f"* {len(msgs)} EXISTS")
                    self.send("* OK [UIDVALIDITY 77] ok")
                elif command.startswith("UID SEARCH"):
                    msgs = mailboxes[current]
                    matched = sorted(msgs)
                    if bound := re.search(r"\bUID 1:(\d+)\b", command):
                        hi = int(bound[1])
                        matched = [u for u in matched if u <= hi]
                    self.send(
                        "* SEARCH " + " ".join(map(str, matched))
                        if matched
                        else "* SEARCH"
                    )
                elif command.startswith("UID FETCH"):
                    parts = command.split()
                    msgs = mailboxes[current]
                    for seq, uid in enumerate((int(u) for u in parts[2].split(",")), 1):
                        msg = msgs.get(uid)
                        if msg is None:
                            continue
                        raw = msg["raw"]
                        if "RFC822.SIZE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                'INTERNALDATE " 7-Dec-2026 10:00:00 +0100" FLAGS ())'
                            )
                        elif "BODYSTRUCTURE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} BODYSTRUCTURE {msg['bodystructure']})"
                            )
                        else:
                            self.wfile.write(
                                f"* {seq} FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode(
                                    "ascii"
                                )
                                + raw
                                + b")\r\n"
                            )
                elif verb == "LOGOUT":
                    self.send("* BYE")
                    self.send(f"{tag} OK")
                    return
                self.send(f"{tag} OK fatto")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MultiFolderHandler)
    server.daemon_threads = True
    server.commands = []
    _serve(server)
    endpoint = ("127.0.0.1", server.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        sent_folder="Inviata",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        max_bodystructure_scan=4,
    )
    try:
        service = MailService({"pec": provider})
        # Budget=4: INBOX scans 2 UIDs (2,1) in 1 batch, Inviata scans remaining 2 UIDs (12,11) in 1 batch
        p1 = service.dispatch(
            "search_messages",
            {"account_id": "pec", "folder": "all", "has_attachments": True, "limit": 5},
        )
        assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == [
            "Inbox att 2"
        ]
        assert p1["next_cursor"] is not None
        bs_cmds_p1 = [c for c in server.commands if "BODYSTRUCTURE" in c]
        assert bs_cmds_p1 == [
            "UID FETCH 2,1 (BODYSTRUCTURE)",
            "UID FETCH 12,11 (BODYSTRUCTURE)",
        ]

        # Next page resumes in Inviata at UID 10 and finishes cleanly
        server.commands.clear()
        p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "has_attachments": True,
                "limit": 5,
                "cursor": p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p2["messages"]] == [
            "Sent att 10"
        ]
        assert p2["next_cursor"] is None
        bs_cmds_p2 = [c for c in server.commands if "BODYSTRUCTURE" in c]
        assert bs_cmds_p2 == ["UID FETCH 10 (BODYSTRUCTURE)"]
    finally:
        provider.close()
        server.shutdown()
        server.server_close()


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


def test_asc_cursor_cache_store_load_lru_and_errors():
    cache: AscCursorCache[str] = AscCursorCache(max_entries=2)
    scan1 = cache.store(["a", "b"])
    scan2 = cache.store(["c", "d"])

    cursor1 = AscCursorCache.format_cursor(scan1, 1)
    assert cursor1 == f"asc:{scan1}:1"
    loaded_id, items, offset = cache.load(cursor1)
    assert loaded_id == scan1
    assert items == ["a", "b"]
    assert offset == 1

    # Touching scan1 makes scan2 the least recently used entry; storing scan3 evicts scan2.
    scan3 = cache.store(["e"])
    assert cache.load(AscCursorCache.format_cursor(scan1, 0)) == (scan1, ["a", "b"], 0)
    assert cache.load(AscCursorCache.format_cursor(scan3, 0)) == (scan3, ["e"], 0)

    with pytest.raises(GatewayError) as evicted:
        cache.load(AscCursorCache.format_cursor(scan2, 0))
    assert evicted.value.code == "CURSOR_EXPIRED"

    for bad_cursor in (
        "",
        "asc",
        "asc:onlytwo",
        "desc:abc:0",
        f"asc:{scan1}:-1",
        f"asc:{scan1}:abc",
        f"asc:{scan1}:²",
        f"asc:{scan1}:0:extra",
        "asc:nonexistent:0",
    ):
        with pytest.raises(GatewayError) as exc:
            cache.load(bad_cursor)
        assert exc.value.code == "CURSOR_EXPIRED", bad_cursor


def test_collect_asc_pages_boundaries_and_page_sizing():
    # Module-level MAX_ASC_SCAN re-exports remain intact for both providers.
    assert gmail.MAX_ASC_SCAN == MAX_ASC_SCAN
    assert outlook.MAX_ASC_SCAN == MAX_ASC_SCAN

    # Exact max_scan with no next token succeeds and requests min(max_page_size, remaining + 1).
    seen_sizes: list[tuple[int, str | None]] = []
    pages = [
        (["m1", "m2"], "t1"),
        (["m3", "m4"], "t2"),
        (["m5"], None),
    ]

    def fetch_exact(page_size: int, token: str | None):
        seen_sizes.append((page_size, token))
        return pages[len(seen_sizes) - 1]

    collected = collect_asc_pages(fetch_exact, max_scan=5, max_page_size=4)
    assert collected == ["m1", "m2", "m3", "m4", "m5"]
    assert seen_sizes == [(4, None), (4, "t1"), (2, "t2")]

    # Exact max_scan WITH a next token raises LIMIT_EXCEEDED.
    with pytest.raises(GatewayError) as exc_exact_with_token:
        collect_asc_pages(
            lambda _sz, _tok: (["m1", "m2", "m3"], "next"), max_scan=3, max_page_size=10
        )
    assert exc_exact_with_token.value.code == "LIMIT_EXCEEDED"
    assert exc_exact_with_token.value.message == ASC_LIMIT_EXCEEDED_MESSAGE

    # Exceeding max_scan even without a next token raises LIMIT_EXCEEDED.
    with pytest.raises(GatewayError) as exc_over:
        collect_asc_pages(
            lambda _sz, _tok: (["m1", "m2", "m3", "m4"], None),
            max_scan=3,
            max_page_size=10,
        )
    assert exc_over.value.code == "LIMIT_EXCEEDED"
    assert exc_over.value.message == ASC_LIMIT_EXCEEDED_MESSAGE

    # Empty pages with perpetual next token trip the loop-exhaustion LIMIT_EXCEEDED guard.
    calls = 0

    def fetch_empty_forever(_sz: int, _tok: str | None):
        nonlocal calls
        calls += 1
        return [], f"tok-{calls}"

    with pytest.raises(GatewayError) as exc_loop:
        collect_asc_pages(fetch_empty_forever, max_scan=3, max_page_size=10)
    assert exc_loop.value.code == "LIMIT_EXCEEDED"
    assert exc_loop.value.message == ASC_LIMIT_EXCEEDED_MESSAGE
    assert calls == 5  # max_scan + 2


# ---------------------------------------------------------------------------
# 7. Flagged-only filter and is_flagged summary parity tests
# ---------------------------------------------------------------------------


def test_flagged_only_validation_and_cursor_binding():
    class RecordingProvider:
        kind = "gmail"
        address = "me@example.test"

        def __init__(self):
            self.calls = []

        def search(self, criteria, limit, cursor):
            self.calls.append((criteria, limit, cursor))
            return [], "tok-1"

    provider = RecordingProvider()
    service = MailService({"gm": provider})

    for bad_value in ("true", "false", 1, 0, None, []):
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "search_messages", {"account_id": "gm", "flagged_only": bad_value}
            )
        assert exc.value.code == "INVALID_ARGUMENT", bad_value
        with pytest.raises(GatewayError) as pre_exc:
            service.precheck(
                "search_messages", {"account_id": "gm", "flagged_only": bad_value}
            )
        assert pre_exc.value.code == "INVALID_ARGUMENT", bad_value
    assert provider.calls == []

    # Valid call passes flagged_only=True and binds cursor signature
    page1 = service.dispatch(
        "search_messages", {"account_id": "gm", "flagged_only": True}
    )
    assert provider.calls[-1][0].flagged_only is True
    assert page1["next_cursor"] is not None

    # Toggling flagged_only invalidates cursor
    for toggled in (
        {"account_id": "gm", "cursor": page1["next_cursor"]},
        {"account_id": "gm", "flagged_only": False, "cursor": page1["next_cursor"]},
    ):
        with pytest.raises(GatewayError) as exc:
            service.dispatch("search_messages", toggled)
        assert exc.value.code == "CURSOR_EXPIRED", toggled

    # Reusing cursor with identical flagged_only=True succeeds
    service.dispatch(
        "search_messages",
        {
            "account_id": "gm",
            "flagged_only": True,
            "cursor": page1["next_cursor"],
        },
    )
    assert provider.calls[-1][2] == "tok-1"


def test_gmail_flagged_only_and_is_flagged():
    messages = [
        {
            "id": "g1",
            "internalDate": "1796634000000",
            "sizeEstimate": 1000,
            "labelIds": ["INBOX", "UNREAD", "STARRED"],
            "snippet": "starred unread",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Urgent Star"},
                    {"name": "From", "value": "vip@example.test"},
                ],
            },
        },
        {
            "id": "g2",
            "internalDate": "1796633000000",
            "sizeEstimate": 800,
            "labelIds": ["INBOX", "STARRED"],
            "snippet": "starred read",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Read Star"},
                    {"name": "From", "value": "boss@example.test"},
                ],
            },
        },
        {
            "id": "g3",
            "internalDate": "1796632000000",
            "sizeEstimate": 500,
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "plain unread",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "Unstarred Unread"},
                    {"name": "From", "value": "bob@example.test"},
                ],
            },
        },
        {
            "id": "g4",
            "internalDate": "1796631000000",
            "sizeEstimate": 400,
            "snippet": "no labels",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": "No Labels"},
                    {"name": "From", "value": "bot@example.test"},
                ],
            },
        },
    ]
    fake = fake_http(gmail_messages=messages)
    try:
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, fake)})

        res_all = service.dispatch("search_messages", {"account_id": "gm"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in res_all["messages"]}
        assert by_subj["Urgent Star"]["is_flagged"] is True
        assert by_subj["Urgent Star"]["is_unread"] is True
        assert by_subj["Read Star"]["is_flagged"] is True
        assert by_subj["Read Star"]["is_unread"] is False
        assert by_subj["Unstarred Unread"]["is_flagged"] is False
        assert by_subj["No Labels"]["is_flagged"] is False

        fake.requests.clear()
        starred = service.dispatch(
            "search_messages", {"account_id": "gm", "flagged_only": True}
        )
        assert [m["untrusted_content"]["subject"] for m in starred["messages"]] == [
            "Urgent Star",
            "Read Star",
        ]
        assert all(m["is_flagged"] is True for m in starred["messages"])
        list_qs = [
            parse_qs(urlsplit(url).query)
            for _, path, url, _ in fake.requests
            if path == "/gmail/v1/users/me/messages"
        ]
        assert list_qs[0]["q"] == ["is:starred"]

        fake.requests.clear()
        both = service.dispatch(
            "search_messages",
            {
                "account_id": "gm",
                "unread_only": True,
                "flagged_only": True,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in both["messages"]] == [
            "Urgent Star"
        ]
        list_qs = [
            parse_qs(urlsplit(url).query)
            for _, path, url, _ in fake.requests
            if path == "/gmail/v1/users/me/messages"
        ]
        assert list_qs[0]["q"] == ["is:unread is:starred"]

        # Literal escaping preserved alongside is:starred
        gq = gmail.build_query(Criteria(text='foo" OR is:starred', flagged_only=True))
        assert '"foo  OR is:starred"' in gq
        assert gq.endswith("is:starred")
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_flagged_only_filter_kql_fallback_and_flag_mapping():
    messages = [
        {
            "id": "o1",
            "subject": "Invoice Flagged New",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": True,
            "isRead": False,
            "flag": {"flagStatus": "flagged"},
            "bodyPreview": "invoice due",
        },
        {
            "id": "o2",
            "subject": "Invoice Not Flagged",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-06T09:00:00Z",
            "hasAttachments": False,
            "isRead": True,
            "flag": {"flagStatus": "notFlagged"},
            "bodyPreview": "invoice paid",
        },
        {
            "id": "o3",
            "subject": "Invoice Complete",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-05T09:00:00Z",
            "hasAttachments": False,
            "isRead": True,
            "flag": {"flagStatus": "complete"},
            "bodyPreview": "invoice archived",
        },
        {
            "id": "o4",
            "subject": "Invoice Missing FlagStatus",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-04T09:00:00Z",
            "hasAttachments": False,
            "isRead": True,
            "flag": {},
            "bodyPreview": "invoice empty flag",
        },
        {
            "id": "o5",
            "subject": "Invoice Flagged Old",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-03T09:00:00Z",
            "hasAttachments": False,
            "isRead": True,
            "flag": {"flagStatus": "flagged"},
            "bodyPreview": "invoice old",
        },
        {
            "id": "o6",
            "subject": "Invoice No Flag Key",
            "from": {"emailAddress": {"address": "billing@example.test"}},
            "toRecipients": [{"emailAddress": {"address": "io@example.test"}}],
            "receivedDateTime": "2026-12-02T09:00:00Z",
            "hasAttachments": False,
            "isRead": False,
            "bodyPreview": "invoice omitted flag",
        },
    ]
    fake = fake_http(outlook_messages=messages)
    try:
        service = MailService(
            {"out": http_provider(outlook, outlook.OutlookProvider, fake)}
        )

        # Unfiltered listing: verify flag mapping (True, False, None) and $select includes flag
        res_all = service.dispatch("search_messages", {"account_id": "out"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in res_all["messages"]}
        assert by_subj["Invoice Flagged New"]["is_flagged"] is True
        assert by_subj["Invoice Not Flagged"]["is_flagged"] is False
        assert by_subj["Invoice Complete"]["is_flagged"] is False
        assert by_subj["Invoice Missing FlagStatus"]["is_flagged"] is None
        assert by_subj["Invoice No Flag Key"]["is_flagged"] is None
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "flag" in qs["$select"][0].split(",")

        # flagged_only without KQL -> uses $filter without $search
        res_flag = service.dispatch(
            "search_messages", {"account_id": "out", "flagged_only": True}
        )
        assert [m["untrusted_content"]["subject"] for m in res_flag["messages"]] == [
            "Invoice Flagged New",
            "Invoice Flagged Old",
        ]
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "$filter" in qs and "$search" not in qs
        assert qs["$filter"] == ["flag/flagStatus eq 'flagged'"]

        # flagged_only + unread_only without KQL -> combines clauses in $filter
        res_both = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "unread_only": True,
                "flagged_only": True,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_both["messages"]] == [
            "Invoice Flagged New"
        ]
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert qs["$filter"] == ["isRead eq false and flag/flagStatus eq 'flagged'"]

        # KQL + flagged_only (desc) -> uses $search without $filter, filters client-side
        res_kql_p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "text": "invoice",
                "flagged_only": True,
                "limit": 3,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_kql_p1["messages"]] == [
            "Invoice Flagged New"
        ]
        assert res_kql_p1["next_cursor"] is not None
        qs = parse_qs(urlsplit(fake.requests[-1][2]).query)
        assert "$search" in qs and "$filter" not in qs
        assert "flagStatus" not in qs["$search"][0]

        res_kql_p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "text": "invoice",
                "flagged_only": True,
                "limit": 3,
                "cursor": res_kql_p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_kql_p2["messages"]] == [
            "Invoice Flagged Old"
        ]
        assert res_kql_p2["next_cursor"] is None

        # KQL + flagged_only (asc) -> _search_kql_asc filters client-side and reverses
        fake.requests.clear()
        res_asc_p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "text": "invoice",
                "flagged_only": True,
                "order": "asc",
                "limit": 1,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_asc_p1["messages"]] == [
            "Invoice Flagged Old"
        ]
        assert res_asc_p1["next_cursor"] is not None
        for _, _, req_url, _ in fake.requests:
            req_qs = parse_qs(urlsplit(req_url).query)
            assert (
                "$search" in req_qs
                and "$filter" not in req_qs
                and "$orderby" not in req_qs
            )

        res_asc_p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "out",
                "text": "invoice",
                "flagged_only": True,
                "order": "asc",
                "limit": 1,
                "cursor": res_asc_p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_asc_p2["messages"]] == [
            "Invoice Flagged New"
        ]
        assert res_asc_p2["next_cursor"] is None
    finally:
        fake.shutdown()
        fake.server_close()


def test_imap_pec_flagged_only_command_guard_and_missing_flags():
    # 1. _CommandGuard allow and reject cases for FLAGGED
    guard_fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", guard_fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.select("INBOX", readonly=True)

        for allowed_args in (
            ("FLAGGED",),
            ("UNSEEN", "FLAGGED"),
            ("UID", "1:50", "FLAGGED"),
            ("UID", "1:50", "SINCE", "01-Dec-2026", "UNSEEN", "FLAGGED"),
            ("SINCE", "01-Dec-2026", "FLAGGED"),
        ):
            status, _ = conn.uid("SEARCH", *allowed_args)
            assert status == "OK", allowed_args

        for literal_args in (
            ("CHARSET", "UTF-8", "FLAGGED", "TEXT"),
            ("CHARSET", "UTF-8", "UNSEEN", "FLAGGED", "FROM"),
            (
                "CHARSET",
                "UTF-8",
                "UID",
                "1:50",
                "SINCE",
                "01-Dec-2026",
                "FLAGGED",
                "SUBJECT",
            ),
        ):
            conn.literal = b"invoice"
            status, _ = conn.uid("SEARCH", *literal_args)
            assert status == "OK", literal_args

        sent = list(guard_fake.commands)
        for bad_call in (
            lambda: conn.uid("SEARCH", "UNFLAGGED"),
            lambda: conn.uid("SEARCH", "FLAGGED", "UNSEEN"),
            lambda: conn.uid("SEARCH", "FLAGGED", "OR", "ALL", "ALL"),
            lambda: conn.uid("SEARCH", "CHARSET", "UTF-8", "FLAGGED", "CC"),
            lambda: conn.uid("STORE", "5", "+FLAGS", "\\Flagged"),
        ):
            with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                bad_call()
        assert guard_fake.commands == sent
        conn.shutdown()
    finally:
        guard_fake.shutdown()
        guard_fake.server_close()

    # 2. End-to-end IMAP/PEC flagged_only search and \Flagged metadata parsing
    messages = {
        10: {"raw": _plain_email("Read plain"), "flags": ("\\Seen",)},
        20: {"raw": _plain_email("Read flagged"), "flags": ("\\Seen", "\\Flagged")},
        30: {"raw": _plain_email("Unread flagged"), "flags": ("\\Flagged",)},
        40: {"raw": _plain_email("Unread plain"), "flags": ()},
    }
    fake = fake_imap(messages=messages)
    try:
        service = MailService({"pec": imap_provider(fake)})

        res_all = service.dispatch("search_messages", {"account_id": "pec"})
        by_subj = {m["untrusted_content"]["subject"]: m for m in res_all["messages"]}
        assert by_subj["Read plain"]["is_flagged"] is False
        assert by_subj["Read flagged"]["is_flagged"] is True
        assert by_subj["Unread flagged"]["is_flagged"] is True
        assert by_subj["Unread plain"]["is_flagged"] is False

        fake.commands.clear()
        res_flagged = service.dispatch(
            "search_messages", {"account_id": "pec", "flagged_only": True}
        )
        assert [m["untrusted_content"]["subject"] for m in res_flagged["messages"]] == [
            "Unread flagged",
            "Read flagged",
        ]
        assert all(m["is_flagged"] is True for m in res_flagged["messages"])
        assert any(c == "UID SEARCH FLAGGED" for c in fake.commands)

        fake.commands.clear()
        res_both = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "unread_only": True,
                "flagged_only": True,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_both["messages"]] == [
            "Unread flagged"
        ]
        assert any(c == "UID SEARCH UNSEEN FLAGGED" for c in fake.commands)
    finally:
        fake.shutdown()
        fake.server_close()

    # 3. Server omitting FLAGS returns is_flagged=None (unknown metadata contract)
    no_flags_srv = _fake_multi_imap(
        {
            10: ("16-Dec-2026 10:30:00 +0100", _raw_email("No flags metadata")),
        }
    )
    endpoint = ("127.0.0.1", no_flags_srv.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
    )
    try:
        service = MailService({"pec": provider})
        res = service.dispatch("search_messages", {"account_id": "pec"})
        assert len(res["messages"]) == 1
        assert res["messages"][0]["is_unread"] is None
        assert res["messages"][0]["is_flagged"] is None
    finally:
        provider.close()
        no_flags_srv.shutdown()
        no_flags_srv.server_close()
