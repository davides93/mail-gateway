"""Tests for the bounded `read_messages` batch MCP tool across Gmail, Outlook, and IMAP PEC."""

import base64
import hashlib
import json
import re
import socketserver
import subprocess
import sys
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

from mailgw import config
from mailgw.errors import GatewayError
from mailgw.gate import DEFAULT_MODES, Gate
from mailgw.history import History
from mailgw.providers import gmail as gmail_mod
from mailgw.providers import outlook as outlook_mod
from mailgw.providers.base import MAX_MESSAGE_BYTES, Fetched, Summary
from mailgw.providers.gmail import GmailProvider
from mailgw.providers.http import HttpTransport
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
from mailgw.providers.outlook import OutlookProvider
from mailgw.service import (
    ALL_TOOLS,
    BATCH_DEADLINE_SECONDS,
    MAX_LISTED_ATTACHMENTS,
    MailService,
)
from mailgw_proxy import attachments as attachments_mod
from mailgw_proxy.attachments import AttachmentStore
from mailgw_proxy.mcp import McpProxy


def _make_email(
    sender: str,
    subject: str,
    body: str,
    *,
    to: str = "me@example.test",
    cc: str = "",
    date: str = "Mon, 07 Dec 2026 10:00:00 +0100",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    msg["Subject"] = subject
    msg["Date"] = date
    msg.set_content(body)
    return msg.as_bytes()


def _make_pec_email(
    envelope_from: str, inner_from: str, inner_subject: str, inner_body: str
) -> bytes:
    inner = _make_email(inner_from, inner_subject, inner_body)
    outer = EmailMessage()
    outer["From"] = envelope_from
    outer["To"] = "me@pec.test"
    outer["Subject"] = "POSTA CERTIFICATA: " + inner_subject
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("Busta PEC")
    outer.add_attachment(
        inner, maintype="message", subtype="rfc822", filename="postacert.eml"
    )
    return outer.as_bytes()


def _serve(server):
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    return server


class _MultiHttpHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status, body, kind="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        self.server.requests.append((self.command, path, self.path))

        # Gmail routes
        if path == "/gmail/v1/users/me/messages":
            ids = [{"id": k} for k in self.server.gmail_messages]
            return self._reply(200, json.dumps({"messages": ids}).encode())
        if path.startswith("/gmail/v1/users/me/messages/"):
            mid = path.split("/")[-1]
            if mid not in self.server.gmail_messages:
                return self._reply(404, b"{}")
            entry = self.server.gmail_messages[mid]
            if isinstance(entry, int):
                return self._reply(entry, b"{}")
            if "format=raw" in self.path:
                data = {
                    "raw": base64.urlsafe_b64encode(entry).decode().rstrip("="),
                    "internalDate": "1796634000000",
                    "threadId": f"t-{mid}",
                }
                return self._reply(200, json.dumps(data).encode())
            data = {
                "payload": {
                    "headers": [
                        {"name": "Subject", "value": f"Sub {mid}"},
                        {"name": "From", "value": f"{mid}@example.test"},
                    ]
                }
            }
            return self._reply(200, json.dumps(data).encode())

        # Outlook routes
        if path == "/v1.0/me/mailFolders/inbox/messages":
            vals = [
                {
                    "id": k,
                    "subject": f"Sub {k}",
                    "from": {"emailAddress": {"address": f"{k}@example.test"}},
                }
                for k in self.server.outlook_messages
            ]
            return self._reply(200, json.dumps({"value": vals}).encode())
        if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
            mid = path[len("/v1.0/me/messages/") : -len("/$value")]
            entry = self.server.outlook_messages.get(mid)
            if entry is None:
                return self._reply(404, b"{}")
            if isinstance(entry, int):
                return self._reply(entry, b"{}")
            return self._reply(200, entry, "message/rfc822")
        if path.startswith("/v1.0/me/messages/"):
            mid = path[len("/v1.0/me/messages/") :]
            entry = self.server.outlook_messages.get(mid)
            if entry is None:
                return self._reply(404, b"{}")
            if isinstance(entry, int):
                return self._reply(entry, b"{}")
            return self._reply(
                200, json.dumps({"receivedDateTime": "2026-12-07T09:00:00Z"}).encode()
            )

        return self._reply(404, b"{}")


def _multi_http(gmail_messages=None, outlook_messages=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MultiHttpHandler)
    server.daemon_threads = True
    server.requests = []
    server.gmail_messages = dict(gmail_messages or {})
    server.outlook_messages = dict(outlook_messages or {})
    return _serve(server)


class _MultiImapHandler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        self.send("* OK multi-imap")
        current_folder = "INBOX"
        while line := self.rfile.readline():
            text = line.decode().rstrip("\r\n")
            if match := re.search(r" \{(\d+)\}$", text):
                self.send("+ ok")
                self.rfile.read(int(match[1]))
                self.rfile.readline()
                text = text[: match.start()]
            tag, command = text.split(" ", 1)
            self.server.commands.append(command)
            verb = command.split()[0]
            if verb == "CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1")
            elif verb == "EXAMINE":
                current_folder = command.split(" ", 1)[1].strip('"')
                folder_msgs = self.server.folders.get(current_folder, {})
                self.send(f"* {len(folder_msgs)} EXISTS")
                self.send("* OK [UIDVALIDITY 77] ok")
            elif command.startswith("UID SEARCH"):
                uids = sorted(self.server.folders.get(current_folder, {}).keys())
                self.send("* SEARCH " + " ".join(str(u) for u in uids))
            elif command.startswith("UID FETCH"):
                folder_msgs = self.server.folders.get(current_folder, {})
                for seq, uid in enumerate(
                    (int(u) for u in command.split()[2].split(",")), 1
                ):
                    if uid in folder_msgs:
                        raw = folder_msgs[uid]
                        if isinstance(raw, int):
                            # Simulate oversized RFC822.SIZE without allocating huge bytes
                            if "RFC822.SIZE" in command:
                                self.send(
                                    f"* {seq} FETCH (UID {uid} RFC822.SIZE {raw} "
                                    'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                                )
                        elif "RFC822.SIZE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                            )
                        else:
                            data = (
                                raw
                                if "BODY.PEEK[]" in command
                                else raw.split(b"\n\n")[0] + b"\n\n"
                            )
                            self.wfile.write(
                                (
                                    f"* {seq} FETCH (UID {uid} BODY[] {{{len(data)}}}\r\n"
                                ).encode()
                                + data
                                + b")\r\n"
                            )
            elif verb == "LOGOUT":
                self.send("* BYE")
                self.send(f"{tag} OK")
                return
            self.send(f"{tag} OK done")


def _multi_imap(folders: dict[str, dict[int, bytes | int]]):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MultiImapHandler)
    server.daemon_threads = True
    server.folders = folders
    server.commands = []
    return _serve(server)


class _DirectClient:
    def __init__(self, service: MailService):
        self._service = service

    def call(self, op: str, params: dict):
        return self._service.dispatch(op, params)


def test_mcp_tools_list_exposes_read_messages_schema():
    service = MailService({})
    proxy = McpProxy(_DirectClient(service), None)
    resp = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {t["name"]: t for t in resp["result"]["tools"]}
    assert "read_messages" in tools
    tool = tools["read_messages"]
    assert tool["annotations"]["readOnlyHint"] is True
    assert tool["annotations"]["destructiveHint"] is False
    schema = tool["inputSchema"]
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["message_ids"]
    props = schema["properties"]
    assert set(props) == {"account_id", "message_ids", "max_chars", "max_total_chars"}
    assert props["message_ids"]["type"] == "array"
    assert props["message_ids"]["minItems"] == 1
    assert props["message_ids"]["maxItems"] == 10
    assert props["message_ids"]["uniqueItems"] is True
    assert props["max_chars"]["minimum"] == 1 and props["max_chars"]["maximum"] == 20000
    assert (
        props["max_total_chars"]["minimum"] == 1
        and props["max_total_chars"]["maximum"] == 20000
    )
    desc_lower = tool["description"].lower()
    assert "attachment" in desc_lower
    assert "reply_to" in desc_lower
    assert "link" in desc_lower
    save_att_props = tools["save_attachment"]["inputSchema"]["properties"]
    assert "read_messages" in save_att_props["attachment_id"]["description"]

    # Disabled read_messages is hidden from tools/list
    service.set_enabled_tools(["list_accounts", "read_message"])
    resp2 = proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert [t["name"] for t in resp2["result"]["tools"]] == [
        "list_accounts",
        "read_message",
    ]


@pytest.mark.parametrize(
    "bad_params",
    [
        {"account_id": "g", "message_ids": []},
        {"account_id": "g", "message_ids": [f"m_{i}" for i in range(11)]},
        {"account_id": "g", "message_ids": ["m_1", "m_1"]},
        {"account_id": "g", "message_ids": "m_1"},
        {"account_id": "g", "message_ids": ["../bad"]},
        {"account_id": "g", "message_ids": [123]},
        {"account_id": "g", "message_ids": ["m_1"], "unknown": 1},
        {"account_id": "g", "message_ids": ["m_1"], "offset": 0},
        {"account_id": "g", "message_ids": ["m_1"], "max_chars": 0},
        {"account_id": "g", "message_ids": ["m_1"], "max_chars": 20001},
        {"account_id": "g", "message_ids": ["m_1"], "max_chars": True},
        {"account_id": "g", "message_ids": ["m_1"], "max_total_chars": 0},
        {"account_id": "g", "message_ids": ["m_1"], "max_total_chars": 20001},
    ],
)
def test_validation_rejects_bad_inputs_before_provider(bad_params):
    calls = []

    class RecordingProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def fetch(self, native_id):
            calls.append(native_id)
            raise AssertionError("provider should not be called")

    service = MailService({"g": RecordingProvider()})
    with pytest.raises(GatewayError) as exc:
        service.dispatch("read_messages", bad_params)
    assert exc.value.code == "INVALID_ARGUMENT"
    assert calls == []


def test_read_messages_across_fake_gmail_outlook_and_imap_pec():
    gmail_msgs = {
        f"gm{i}": _make_email(f"s{i}@example.test", f"Gmail {i}", f"Body gmail {i}")
        for i in range(1, 4)
    }
    outlook_msgs = {
        f"ol{i}": _make_email(f"o{i}@example.test", f"Outlook {i}", f"Body outlook {i}")
        for i in range(1, 4)
    }
    http_srv = _multi_http(gmail_msgs, outlook_msgs)
    imap_srv = _multi_imap(
        {
            "INBOX": {
                10: _make_pec_email(
                    "posta-certificata@pec.test",
                    "alice@pec.test",
                    "PEC 10",
                    "Corpo PEC 10",
                ),
                11: _make_pec_email(
                    "posta-certificata@pec.test",
                    "bob@pec.test",
                    "PEC 11",
                    "Corpo PEC 11",
                ),
            },
            "Sent": {
                20: _make_email("me@pec.test", "Sent 20", "Corpo Sent 20"),
            },
        }
    )
    p_provider = None
    try:
        host, port = http_srv.server_address
        g_provider = GmailProvider(
            "me@gmail.test",
            HttpTransport(
                f"http://{host}:{port}",
                frozenset({(host, port)}),
                gmail_mod.ROUTES,
                lambda: "tok",
                allow_loopback_http=True,
            ),
        )
        o_provider = OutlookProvider(
            "me@outlook.test",
            HttpTransport(
                f"http://{host}:{port}",
                frozenset({(host, port)}),
                outlook_mod.ROUTES,
                lambda: "tok",
                allow_loopback_http=True,
            ),
        )
        ihost, iport = imap_srv.server_address
        p_provider = ImapPecProvider(
            "me@pec.test",
            ihost,
            iport,
            "Bozze",
            lambda: "pw",
            allowed_endpoints={(ihost, iport)},
            connect=GuardedIMAP4,
        )
        service = MailService(
            {"gmail": g_provider, "outlook": o_provider, "pec": p_provider}
        )

        # Gmail batch
        g_ids = [
            m["message_id"]
            for m in service.dispatch("search_messages", {"account_id": "gmail"})[
                "messages"
            ]
        ]
        g_res = service.dispatch(
            "read_messages", {"account_id": "gmail", "message_ids": g_ids}
        )
        assert (
            g_res["requested_count"] == 3
            and g_res["retrieved_count"] == 3
            and g_res["failed_count"] == 0
        )
        assert [m["message_id"] for m in g_res["messages"]] == g_ids
        assert [m["untrusted_content"]["subject"] for m in g_res["messages"]] == [
            "Gmail 1",
            "Gmail 2",
            "Gmail 3",
        ]
        assert all(
            m["ok"] is True and m["untrusted_content"]["source"] == "email"
            for m in g_res["messages"]
        )

        # Outlook batch
        o_ids = [
            m["message_id"]
            for m in service.dispatch("search_messages", {"account_id": "outlook"})[
                "messages"
            ]
        ]
        o_res = service.dispatch(
            "read_messages", {"account_id": "outlook", "message_ids": o_ids}
        )
        assert (
            o_res["requested_count"] == 3
            and o_res["retrieved_count"] == 3
            and o_res["failed_count"] == 0
        )
        assert [m["untrusted_content"]["subject"] for m in o_res["messages"]] == [
            "Outlook 1",
            "Outlook 2",
            "Outlook 3",
        ]

        # IMAP PEC batch across two folders: verify exactly 1 EXAMINE per folder per batch
        inbox_ids = [
            m["message_id"]
            for m in service.dispatch(
                "search_messages", {"account_id": "pec", "folder": "inbox"}
            )["messages"]
        ]
        sent_ids = [
            m["message_id"]
            for m in service.dispatch(
                "search_messages", {"account_id": "pec", "folder": "sent"}
            )["messages"]
        ]
        imap_srv.commands.clear()
        p_ids = inbox_ids + sent_ids
        p_res = service.dispatch(
            "read_messages", {"account_id": "pec", "message_ids": p_ids}
        )
        assert (
            p_res["requested_count"] == 3
            and p_res["retrieved_count"] == 3
            and p_res["failed_count"] == 0
        )
        assert [m["message_id"] for m in p_res["messages"]] == p_ids
        # PEC inner message fields
        assert p_res["messages"][0]["body_source"] == "pec_inner"
        assert (
            p_res["messages"][0]["untrusted_content"]["envelope_from"]
            == "posta-certificata@pec.test"
        )
        assert p_res["messages"][2]["body_source"] == "message"
        assert "envelope_from" not in p_res["messages"][2]["untrusted_content"]
        # Exactly one EXAMINE for INBOX and one EXAMINE for Sent during the batch
        examines = [cmd for cmd in imap_srv.commands if cmd.startswith("EXAMINE ")]
        assert examines == ["EXAMINE INBOX", "EXAMINE Sent"]
    finally:
        if p_provider is not None:
            p_provider.close()
        http_srv.shutdown()
        imap_srv.shutdown()


def test_partial_failure_isolation_and_auth_or_account_immediate_fail():
    raw_ok = _make_email("ok@example.test", "OK", "Valid body")
    raw_big = b"From: a@b.test\r\nSubject: big\r\n\r\n" + (
        b"x" * (MAX_MESSAGE_BYTES + 10)
    )

    class PartialProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(
                    "n1",
                    "2026-12-07T10:00:00Z",
                    10,
                    False,
                    "OK",
                    "ok@example.test",
                    [],
                    "",
                ),
                Summary(
                    "n_missing",
                    "2026-12-07T10:00:00Z",
                    10,
                    False,
                    "M",
                    "m@example.test",
                    [],
                    "",
                ),
                Summary(
                    "n_big",
                    "2026-12-07T10:00:00Z",
                    10,
                    False,
                    "B",
                    "b@example.test",
                    [],
                    "",
                ),
                Summary(
                    "n_down",
                    "2026-12-07T10:00:00Z",
                    10,
                    False,
                    "D",
                    "d@example.test",
                    [],
                    "",
                ),
                Summary(
                    "n_auth",
                    "2026-12-07T10:00:00Z",
                    10,
                    False,
                    "A",
                    "a@example.test",
                    [],
                    "",
                ),
            ], None

        def fetch(self, native_id):
            if native_id == "n1":
                return Fetched(raw_ok, "2026-12-07T10:00:00Z")
            if native_id == "n_missing":
                raise GatewayError("NOT_FOUND")
            if native_id == "n_big":
                return Fetched(raw_big, "2026-12-07T10:00:00Z")
            if native_id == "n_down":
                raise GatewayError(
                    "PROVIDER_UNAVAILABLE", "secret provider detail should not leak"
                )
            if native_id == "n_auth":
                raise GatewayError("AUTH_REQUIRED")
            raise AssertionError(native_id)

    service = MailService({"g": PartialProvider()})
    found = service.dispatch("search_messages", {"account_id": "g"})["messages"]
    id_ok, id_missing, id_big, id_down, id_auth = [m["message_id"] for m in found]

    # Unknown handle + missing + oversized + provider unavailable alongside valid item
    res = service.dispatch(
        "read_messages",
        {
            "account_id": "g",
            "message_ids": [id_ok, id_missing, id_big, id_down, "m_nonexistent_handle"],
        },
    )
    assert res["requested_count"] == 5
    assert res["retrieved_count"] == 1
    assert res["failed_count"] == 4
    items = res["messages"]
    assert items[0]["ok"] is True and items[0]["message_id"] == id_ok
    assert items[1] == {
        "ok": False,
        "message_id": id_missing,
        "error": GatewayError("NOT_FOUND").as_dict(),
    }
    assert items[2] == {
        "ok": False,
        "message_id": id_big,
        "error": GatewayError("LIMIT_EXCEEDED").as_dict(),
    }
    assert items[3] == {
        "ok": False,
        "message_id": id_down,
        "error": GatewayError("PROVIDER_UNAVAILABLE").as_dict(),
    }
    assert "secret provider detail" not in items[3]["error"]["message"]
    assert items[4] == {
        "ok": False,
        "message_id": "m_nonexistent_handle",
        "error": GatewayError("NOT_FOUND").as_dict(),
    }

    # UNKNOWN_ACCOUNT fails immediately
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_messages", {"account_id": "nope", "message_ids": [id_ok]}
        )
    assert exc.value.code == "UNKNOWN_ACCOUNT"

    # AUTH_REQUIRED fails the whole call immediately
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_messages", {"account_id": "g", "message_ids": [id_ok, id_auth]}
        )
    assert exc.value.code == "AUTH_REQUIRED"
    accounts = service.list_accounts()["accounts"]
    assert accounts[0]["status"] == "needs_reauth"


def test_max_total_chars_budget_and_read_message_pagination():
    bodies = {
        "n1": "A" * 50,
        "n2": "B" * 50,
        "n3": "C" * 50,
    }

    class BodyProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(k, "2026-12-07T10:00:00Z", 50, False, k, "a@b.test", [], "")
                for k in bodies
            ], None

        def fetch(self, native_id):
            return Fetched(
                _make_email("a@b.test", native_id, bodies[native_id]),
                "2026-12-07T10:00:00Z",
            )

    service = MailService({"g": BodyProvider()})
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]

    res = service.dispatch(
        "read_messages",
        {
            "account_id": "g",
            "message_ids": ids,
            "max_chars": 40,
            "max_total_chars": 60,
        },
    )
    m1, m2, m3 = res["messages"]
    assert m1["untrusted_content"]["body_text"] == "A" * 40
    assert m1["truncated"] is True and m1["next_offset"] == 40
    assert m2["untrusted_content"]["body_text"] == "B" * 20
    assert m2["truncated"] is True and m2["next_offset"] == 20
    assert m3["untrusted_content"]["body_text"] == ""
    assert m3["truncated"] is True and m3["next_offset"] == 0
    total_returned = sum(
        len(m["untrusted_content"]["body_text"]) for m in res["messages"]
    )
    assert total_returned <= 60

    # Caller can paginate m3 from next_offset=0 using single-message read_message
    page = service.dispatch(
        "read_message",
        {
            "account_id": "g",
            "message_id": ids[2],
            "offset": m3["next_offset"],
            "max_chars": 100,
        },
    )
    assert page["untrusted_content"]["body_text"].strip() == "C" * 50
    assert page["truncated"] is False and page["next_offset"] is None


def test_weighted_fetch_rate_limit_in_service_and_gate(tmp_path):
    now = [100.0]

    class StubProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(f"n{i}", None, 10, False, f"S{i}", "a@b.test", [], "")
                for i in range(10)
            ], None

        def fetch(self, native_id):
            return Fetched(_make_email("a@b.test", native_id, "hi"), None)

    service = MailService({"g": StubProvider()}, monotonic=lambda: now[0])
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]

    # Gate per-requester fetch limit: 60 fetches/min -> 6 batches of 10 succeed, 7th raises RATE_LIMITED
    history = History(str(tmp_path / "history.sqlite3"))
    gate = Gate(
        service, lambda: (b"", b""), history, state_dir=None, monotonic=lambda: now[0]
    )
    for _ in range(6):
        res = gate.dispatch(
            "read_messages", {"account_id": "g", "message_ids": ids}, requester="bot-a"
        )
        assert res["retrieved_count"] == 10
    with pytest.raises(GatewayError) as exc:
        gate.dispatch(
            "read_messages",
            {"account_id": "g", "message_ids": ids[:1]},
            requester="bot-a",
        )
    assert exc.value.code == "RATE_LIMITED"

    # Another requester can still use up to the 120/min global cap (60 more fetches)
    for _ in range(6):
        res = gate.dispatch(
            "read_messages", {"account_id": "g", "message_ids": ids}, requester="bot-b"
        )
        assert res["retrieved_count"] == 10
    # 3rd requester hits the 120/min global fetch cap
    with pytest.raises(GatewayError) as exc:
        gate.dispatch(
            "read_messages",
            {"account_id": "g", "message_ids": ids[:1]},
            requester="bot-c",
        )
    assert exc.value.code == "RATE_LIMITED"

    # After 60 seconds, window resets
    now[0] += 61.0
    res = gate.dispatch(
        "read_messages", {"account_id": "g", "message_ids": ids[:2]}, requester="bot-a"
    )
    assert res["retrieved_count"] == 2


def test_45_second_batch_deadline_returns_partial_results():
    now = [0.0]

    class SlowProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(f"n{i}", None, 10, False, f"S{i}", "a@b.test", [], "")
                for i in range(4)
            ], None

        def fetch(self, native_id):
            now[0] += 20.0  # 3rd item hits 40s, 4th item sees 60s >= 45s deadline
            return Fetched(
                _make_email("a@b.test", native_id, f"body {native_id}"), None
            )

    service = MailService({"g": SlowProvider()}, monotonic=lambda: now[0])
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]
    now[0] = 100.0
    res = service.dispatch("read_messages", {"account_id": "g", "message_ids": ids})
    assert BATCH_DEADLINE_SECONDS == 45.0
    assert res["requested_count"] == 4
    assert res["retrieved_count"] == 3
    assert res["failed_count"] == 1
    assert all(item["ok"] is True for item in res["messages"][:3])
    assert res["messages"][3]["ok"] is False
    assert res["messages"][3]["error"]["code"] == "PROVIDER_UNAVAILABLE"


def test_modes_json_backward_compatibility_and_precheck_ask_mode(tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    # Existing modes.json without read_messages key
    old_modes = {t: "free" for t in ALL_TOOLS if t != "read_messages"}
    modes_file = state_dir / "modes.json"
    modes_file.write_text(json.dumps({"modes": old_modes}), encoding="utf-8")
    modes_file.chmod(0o600)

    class SimpleProvider:
        kind = "gmail"
        address = "owner@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary("n1", None, 10, False, "First", "alice@example.test", [], ""),
                Summary("n2", None, 10, False, "Second", "bob@example.test", [], ""),
            ], None

        def fetch(self, native_id):
            if native_id == "n1":
                return Fetched(
                    _make_email("alice@example.test", "First", "Hello 1"), None
                )
            return Fetched(_make_email("bob@example.test", "Second", "Hello 2"), None)

    service = MailService({"g": SimpleProvider()})
    history = History(str(tmp_path / "history.sqlite3"))
    gate = Gate(
        service,
        lambda: (b"", b""),
        history,
        ceiling=lambda: service.enabled,
        state_dir=str(state_dir),
    )
    assert DEFAULT_MODES["read_messages"] == "free"
    assert gate.modes()["read_messages"] == "free"

    # Respect enabled_tools ceiling
    service.set_enabled_tools(["list_accounts", "read_message"])
    assert gate.modes()["read_messages"] == "off"
    service.set_enabled_tools(None)

    # Precheck returns account_address and per-message sender & subject list
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]
    ctx = service.precheck("read_messages", {"account_id": "g", "message_ids": ids})
    assert ctx["account_address"] == "owner@example.test"
    assert ctx["messages"] == [
        {"message_id": ids[0], "from": "alice@example.test", "subject": "First"},
        {"message_id": ids[1], "from": "bob@example.test", "subject": "Second"},
    ]


def test_set_tools_script_accepts_read_messages(tmp_path):
    script = Path(__file__).resolve().parents[1] / "deploy" / "set-tools.sh"
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "config.json").write_text(
        json.dumps({"socket_path": "/x", "allowed_uids": [501], "accounts": {}})
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "MAILGW_TEST_ROOT": str(tmp_path),
        "MAILGW_TEST_PY": sys.executable,
    }
    done = subprocess.run(
        ["/bin/bash", str(script), "set", "list_accounts,read_messages"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    cfg = json.loads((tmp_path / "etc" / "config.json").read_text())
    assert cfg["enabled_tools"] == ["list_accounts", "read_messages"]
    assert config.build(cfg).enabled_tools == {"list_accounts", "read_messages"}


def test_imap_pec_fetch_many_isolates_not_found_and_limit_exceeded_in_one_examine():
    imap_srv = _multi_imap(
        {
            "INBOX": {
                1: _make_email("a@pec.test", "Small 1", "Body 1"),
                2: MAX_MESSAGE_BYTES + 100,  # oversized RFC822.SIZE
                3: _make_email("b@pec.test", "Small 3", "Body 3"),
            },
        }
    )
    p_provider = None
    try:
        ihost, iport = imap_srv.server_address
        p_provider = ImapPecProvider(
            "me@pec.test",
            ihost,
            iport,
            "Bozze",
            lambda: "pw",
            allowed_endpoints={(ihost, iport)},
            connect=GuardedIMAP4,
        )
        service = MailService({"pec": p_provider})
        m1 = service._handles.issue("m", "pec", "INBOX:77:1")
        m_big = service._handles.issue("m", "pec", "INBOX:77:2")
        m_missing = service._handles.issue("m", "pec", "INBOX:77:999")
        m3 = service._handles.issue("m", "pec", "INBOX:77:3")
        imap_srv.commands.clear()
        res = service.dispatch(
            "read_messages",
            {
                "account_id": "pec",
                "message_ids": [m1, m_big, m_missing, m3],
            },
        )
        assert res["requested_count"] == 4
        assert res["retrieved_count"] == 2
        assert res["failed_count"] == 2
        assert res["messages"][0]["ok"] is True
        assert (
            res["messages"][1]["ok"] is False
            and res["messages"][1]["error"]["code"] == "LIMIT_EXCEEDED"
        )
        assert (
            res["messages"][2]["ok"] is False
            and res["messages"][2]["error"]["code"] == "NOT_FOUND"
        )
        assert res["messages"][3]["ok"] is True
        examines = [cmd for cmd in imap_srv.commands if cmd.startswith("EXAMINE ")]
        assert examines == ["EXAMINE INBOX"]
    finally:
        if p_provider is not None:
            p_provider.close()
        imap_srv.shutdown()


def _make_rich_email_message(
    sender: str,
    subject: str,
    *,
    reply_to: str,
    html_body: str,
    attachments: list[tuple[str, str, str, bytes]],
    to: str = "me@example.test",
    cc: str = "team@example.test",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Cc"] = cc
    msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg.set_content(html_body, subtype="html")
    for filename, maintype, subtype, data in attachments:
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return msg


def _make_rich_email(
    sender: str,
    subject: str,
    *,
    reply_to: str,
    html_body: str,
    attachments: list[tuple[str, str, str, bytes]],
    to: str = "me@example.test",
    cc: str = "team@example.test",
) -> bytes:
    return _make_rich_email_message(
        sender,
        subject,
        reply_to=reply_to,
        html_body=html_body,
        attachments=attachments,
        to=to,
        cc=cc,
    ).as_bytes()


def _make_rich_pec_email(
    envelope_from: str,
    inner_from: str,
    inner_subject: str,
    *,
    reply_to: str,
    html_body: str,
    attachments: list[tuple[str, str, str, bytes]],
) -> bytes:
    inner = _make_rich_email_message(
        inner_from,
        inner_subject,
        reply_to=reply_to,
        html_body=html_body,
        attachments=attachments,
        to="me@pec.test",
    )
    outer = EmailMessage()
    outer["From"] = envelope_from
    outer["To"] = "me@pec.test"
    outer["Subject"] = "POSTA CERTIFICATA: " + inner_subject
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("Busta PEC")
    outer.add_attachment(inner, filename="postacert.eml")
    return outer.as_bytes()


def test_read_messages_parity_with_read_message_across_providers(tmp_path, monkeypatch):
    monkeypatch.setattr(attachments_mod, "_quarantine", lambda fd: None)

    gmail_pdf = b"%PDF-1.4 gmail-invoice"
    outlook_pdf = b"%PDF-1.4 outlook-invoice"
    pec_pdf = b"%PDF-1.4 pec-atto"

    gmail_msgs = {
        "gm1": _make_rich_email(
            "billing@gmail.test",
            "Fattura Gmail",
            reply_to="support@gmail.test",
            html_body='<p>Apri <a href="https://example.test/gmail">portale Gmail</a></p>',
            attachments=[("fattura-gmail.pdf", "application", "pdf", gmail_pdf)],
        ),
    }
    outlook_msgs = {
        "ol1": _make_rich_email(
            "billing@outlook.test",
            "Fattura Outlook",
            reply_to="support@outlook.test",
            html_body='<p>Apri <a href="https://example.test/outlook">portale Outlook</a></p>',
            attachments=[("fattura-outlook.pdf", "application", "pdf", outlook_pdf)],
        ),
    }
    http_srv = _multi_http(gmail_msgs, outlook_msgs)
    imap_srv = _multi_imap(
        {
            "INBOX": {
                10: _make_rich_pec_email(
                    "posta-certificata@pec.test",
                    "mittente@pec.test",
                    "Atto PEC",
                    reply_to="risposta@pec.test",
                    html_body='<p>Consulta <a href="https://example.test/pec">portale PEC</a></p>',
                    attachments=[("atto-pec.pdf", "application", "pdf", pec_pdf)],
                ),
            },
        }
    )
    p_provider = None
    try:
        host, port = http_srv.server_address
        g_provider = GmailProvider(
            "me@gmail.test",
            HttpTransport(
                f"http://{host}:{port}",
                frozenset({(host, port)}),
                gmail_mod.ROUTES,
                lambda: "tok",
                allow_loopback_http=True,
            ),
        )
        o_provider = OutlookProvider(
            "me@outlook.test",
            HttpTransport(
                f"http://{host}:{port}",
                frozenset({(host, port)}),
                outlook_mod.ROUTES,
                lambda: "tok",
                allow_loopback_http=True,
            ),
        )
        ihost, iport = imap_srv.server_address
        p_provider = ImapPecProvider(
            "me@pec.test",
            ihost,
            iport,
            "Bozze",
            lambda: "pw",
            allowed_endpoints={(ihost, iport)},
            connect=GuardedIMAP4,
        )
        service = MailService(
            {"gmail": g_provider, "outlook": o_provider, "pec": p_provider}
        )

        store = AttachmentStore(str(tmp_path), 1024 * 1024)
        proxy = McpProxy(_DirectClient(service), store)

        cases = [
            (
                "gmail",
                "support@gmail.test",
                "https://example.test/gmail",
                "fattura-gmail.pdf",
                gmail_pdf,
                "message",
            ),
            (
                "outlook",
                "support@outlook.test",
                "https://example.test/outlook",
                "fattura-outlook.pdf",
                outlook_pdf,
                "message",
            ),
            (
                "pec",
                "risposta@pec.test",
                "https://example.test/pec",
                "atto-pec.pdf",
                pec_pdf,
                "pec_inner",
            ),
        ]
        for (
            account,
            expected_reply_to,
            expected_url,
            expected_filename,
            expected_bytes,
            expected_source,
        ) in cases:
            ids = [
                m["message_id"]
                for m in service.dispatch("search_messages", {"account_id": account})[
                    "messages"
                ]
            ]
            batch_res = service.dispatch(
                "read_messages", {"account_id": account, "message_ids": ids}
            )
            assert batch_res["retrieved_count"] == 1 and batch_res["failed_count"] == 0
            batch_item = batch_res["messages"][0]
            assert batch_item["ok"] is True

            # Direct fetch_attachment and save_attachment handoff using batch-issued attachment_id
            # BEFORE calling read_message or list_attachments.
            target_att = next(
                a
                for a in batch_item["attachments"]
                if a["untrusted_content"]["filename"] == expected_filename
            )
            expected_sha = hashlib.sha256(expected_bytes).hexdigest()
            fetched = service.dispatch(
                "fetch_attachment",
                {
                    "account_id": account,
                    "message_id": ids[0],
                    "attachment_id": target_att["attachment_id"],
                },
            )
            assert base64.b64decode(fetched["data_base64"]) == expected_bytes
            assert fetched["sha256"] == expected_sha

            saved = proxy.call_tool(
                "save_attachment",
                {
                    "account_id": account,
                    "message_id": ids[0],
                    "attachment_id": target_att["attachment_id"],
                },
            )
            assert saved["sha256"] == expected_sha
            assert (tmp_path / saved["relative_path"]).read_bytes() == expected_bytes

            # Exact key and value parity with single read_message
            single_item = service.dispatch(
                "read_message", {"account_id": account, "message_id": ids[0]}
            )
            batch_without_ok = {k: v for k, v in batch_item.items() if k != "ok"}
            assert set(batch_without_ok) == set(single_item)
            assert set(batch_without_ok["untrusted_content"]) == set(
                single_item["untrusted_content"]
            )
            assert batch_without_ok == single_item

            # Explicit field checks
            assert batch_item["body_source"] == expected_source
            assert batch_item["attachments_truncated"] is False
            uc = batch_item["untrusted_content"]
            assert uc["reply_to"] == [expected_reply_to]
            assert any(link["url"] == expected_url for link in uc["links"])
            assert not {"reply_to", "links"} & set(batch_item)
            if expected_source == "pec_inner":
                assert uc["envelope_from"] == "posta-certificata@pec.test"
            else:
                assert "envelope_from" not in uc
    finally:
        if p_provider is not None:
            p_provider.close()
        http_srv.shutdown()
        imap_srv.shutdown()


def test_read_messages_preserves_metadata_under_body_and_attachment_truncation():
    many_attachments = [
        (f"doc-{i}.bin", "application", "octet-stream", b"x")
        for i in range(MAX_LISTED_ATTACHMENTS + 3)
    ]
    raw_first = _make_rich_email(
        "first@example.test",
        "First",
        reply_to="reply1@example.test",
        html_body="<p>"
        + ("A" * 60)
        + ' <a href="https://example.test/first">uno</a></p>',
        attachments=[("first.txt", "text", "plain", b"hello")],
    )
    raw_second = _make_rich_email(
        "second@example.test",
        "Second",
        reply_to="reply2@example.test",
        html_body="<p>"
        + ("B" * 60)
        + ' <a href="https://example.test/second">due</a></p>',
        attachments=many_attachments,
    )

    class RichProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(
                    "n1",
                    "2026-12-07T10:00:00Z",
                    len(raw_first),
                    True,
                    "First",
                    "first@example.test",
                    [],
                    "",
                ),
                Summary(
                    "n2",
                    "2026-12-07T10:01:00Z",
                    len(raw_second),
                    True,
                    "Second",
                    "second@example.test",
                    [],
                    "",
                ),
            ], None

        def fetch(self, native_id):
            raw = raw_first if native_id == "n1" else raw_second
            return Fetched(raw, "2026-12-07T10:00:00Z")

    service = MailService({"g": RichProvider()})
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]

    # Exhaust max_total_chars on the first message so the second gets body_text=""
    res = service.dispatch(
        "read_messages",
        {
            "account_id": "g",
            "message_ids": ids,
            "max_chars": 40,
            "max_total_chars": 40,
        },
    )
    m1, m2 = res["messages"]

    # First message: body truncated, attachments NOT truncated
    assert m1["truncated"] is True and m1["next_offset"] == 40
    assert m1["attachments_truncated"] is False
    assert len(m1["attachments"]) == 1
    assert m1["untrusted_content"]["reply_to"] == ["reply1@example.test"]
    assert m1["untrusted_content"]["links"] == [
        {"text": "uno", "url": "https://example.test/first"}
    ]

    # Second message: body truncated to empty string, still preserves reply_to, links, and 50 capped attachments
    assert m2["truncated"] is True and m2["next_offset"] == 0
    assert m2["untrusted_content"]["body_text"] == ""
    assert m2["attachments_truncated"] is True
    assert len(m2["attachments"]) == MAX_LISTED_ATTACHMENTS
    assert m2["untrusted_content"]["reply_to"] == ["reply2@example.test"]
    assert m2["untrusted_content"]["links"] == [
        {"text": "due", "url": "https://example.test/second"}
    ]

    # With large budget: body NOT truncated, attachments STILL truncated (independent flags)
    res_full = service.dispatch(
        "read_messages",
        {
            "account_id": "g",
            "message_ids": [ids[1]],
            "max_chars": 2000,
            "max_total_chars": 2000,
        },
    )
    m2_full = res_full["messages"][0]
    assert m2_full["truncated"] is False and m2_full["next_offset"] is None
    assert m2_full["attachments_truncated"] is True
    assert len(m2_full["attachments"]) == MAX_LISTED_ATTACHMENTS


def test_read_messages_metadata_parity_attachments_truncation_and_save_handle():
    msg1 = EmailMessage()
    msg1["From"] = "Notifier <noreply@example.test>"
    msg1["Reply-To"] = "Supporto <support@example.test>"
    msg1["To"] = "me@example.test"
    msg1["Subject"] = "Fattura 1"
    msg1["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg1.set_content("A" * 40)
    msg1.add_alternative(
        '<html><body><p>A</p><a href="https://portal.example.test/doc/1">Apri</a>'
        '<a href="javascript:alert(1)">Bad</a></body></html>',
        subtype="html",
    )
    msg1.add_attachment(
        b"pdf-bytes-1", maintype="application", subtype="pdf", filename="fattura.pdf"
    )
    msg1.add_attachment(
        b"X" * 50, maintype="application", subtype="octet-stream", filename="grosso.bin"
    )

    msg2 = EmailMessage()
    msg2["From"] = "bulk@example.test"
    msg2["To"] = "me@example.test"
    msg2["Subject"] = "Molti allegati"
    msg2.set_content("B" * 40)
    for i in range(MAX_LISTED_ATTACHMENTS + 5):
        msg2.add_attachment(
            f"f{i}".encode(), maintype="text", subtype="plain", filename=f"a{i}.txt"
        )

    msg3 = EmailMessage()
    msg3["From"] = "later@example.test"
    msg3["Reply-To"] = "billing@example.test"
    msg3["To"] = "me@example.test"
    msg3["Subject"] = "Dopo budget"
    msg3.set_content("C" * 40)
    msg3.add_alternative(
        '<html><body><a href="https://portal.example.test/doc/3">Dettagli</a></body></html>',
        subtype="html",
    )
    msg3.add_attachment(
        b"note-bytes-3", maintype="text", subtype="plain", filename="nota.txt"
    )

    raw_by_id = {"n1": msg1.as_bytes(), "n2": msg2.as_bytes(), "n3": msg3.as_bytes()}

    class RichProvider:
        kind = "gmail"
        address = "me@example.test"
        supports_reply = True

        def search(self, criteria, limit, cursor):
            return [
                Summary(
                    k, "2026-12-07T10:00:00Z", len(v), True, k, "a@example.test", [], ""
                )
                for k, v in raw_by_id.items()
            ], None

        def fetch(self, native_id):
            return Fetched(raw_by_id[native_id], "2026-12-07T10:00:00Z")

    service = MailService({"g": RichProvider()}, max_attachment_bytes=20)
    ids = [
        m["message_id"]
        for m in service.dispatch("search_messages", {"account_id": "g"})["messages"]
    ]

    # 1. Full metadata parity with read_message + attachment truncation
    batch = service.dispatch("read_messages", {"account_id": "g", "message_ids": ids})
    single = service.dispatch("read_message", {"account_id": "g", "message_id": ids[0]})
    m1, m2, _m3 = batch["messages"]

    m1_without_ok = {k: v for k, v in m1.items() if k != "ok"}
    assert set(m1_without_ok) == set(single)
    assert m1_without_ok["attachments_truncated"] is False
    assert len(m1_without_ok["attachments"]) == 2
    assert m1_without_ok["attachments"][0]["downloadable"] is True
    assert m1_without_ok["attachments"][0]["size_bytes"] == len(b"pdf-bytes-1")
    assert (
        m1_without_ok["attachments"][0]["untrusted_content"]["filename"]
        == "fattura.pdf"
    )
    assert m1_without_ok["attachments"][1]["downloadable"] is False
    assert m1_without_ok["untrusted_content"]["reply_to"] == [
        "Supporto <support@example.test>"
    ]
    assert m1_without_ok["untrusted_content"]["links"] == [
        {"text": "Apri", "url": "https://portal.example.test/doc/1"},
    ]
    assert m1_without_ok["untrusted_content"] == single["untrusted_content"]

    assert m2["attachments_truncated"] is True
    assert len(m2["attachments"]) == MAX_LISTED_ATTACHMENTS

    # 2. Attachment handle from read_messages resolves via save_attachment (McpProxy -> fetch_attachment)
    saved = []

    class RecordingStore:
        def validate_root(self) -> None:
            pass

        def save(self, filename: str, data: bytes) -> str:
            saved.append((filename, data))
            return f"mail-attachments/test-{filename}"

    proxy = McpProxy(_DirectClient(service), RecordingStore())
    save_res = proxy.call_tool(
        "save_attachment",
        {
            "account_id": "g",
            "message_id": ids[0],
            "attachment_id": m1["attachments"][0]["attachment_id"],
        },
    )
    assert save_res["relative_path"] == "mail-attachments/test-fattura.pdf"
    assert save_res["size_bytes"] == len(b"pdf-bytes-1")
    assert saved == [("fattura.pdf", b"pdf-bytes-1")]

    # 3. Exhausting max_total_chars mid-batch preserves attachments, reply_to, and links on later items
    tight = service.dispatch(
        "read_messages",
        {
            "account_id": "g",
            "message_ids": ids,
            "max_chars": 30,
            "max_total_chars": 50,
        },
    )
    tm1, tm2, tm3 = tight["messages"]
    assert tm1["untrusted_content"]["body_text"] == "A" * 30
    assert tm2["untrusted_content"]["body_text"] == "B" * 20
    assert tm3["untrusted_content"]["body_text"] == ""
    assert tm3["truncated"] is True and tm3["next_offset"] == 0
    assert tm3["attachments_truncated"] is False
    assert len(tm3["attachments"]) == 1
    assert tm3["attachments"][0]["untrusted_content"]["filename"] == "nota.txt"
    assert tm3["untrusted_content"]["reply_to"] == ["billing@example.test"]
    assert tm3["untrusted_content"]["links"] == [
        {"text": "Dettagli", "url": "https://portal.example.test/doc/3"},
    ]


def _make_providers(http_srv, *, max_connections: int = 4):
    host, port = http_srv.server_address
    g_provider = GmailProvider(
        "me@gmail.test",
        HttpTransport(
            f"http://{host}:{port}",
            frozenset({(host, port)}),
            gmail_mod.ROUTES,
            lambda: "tok",
            allow_loopback_http=True,
            max_connections=max_connections,
        ),
    )
    o_provider = OutlookProvider(
        "me@outlook.test",
        HttpTransport(
            f"http://{host}:{port}",
            frozenset({(host, port)}),
            outlook_mod.ROUTES,
            lambda: "tok",
            allow_loopback_http=True,
            max_connections=max_connections,
        ),
    )
    return g_provider, o_provider


@pytest.mark.parametrize("provider_kind", ["gmail", "outlook"])
def test_gmail_and_outlook_fetch_many_used_by_dispatch_and_precheck_and_deduplicates(
    monkeypatch,
    provider_kind,
):
    gmail_msgs = {
        f"gm{i}": _make_email(f"g{i}@example.test", f"Gmail {i}", f"Body {i}")
        for i in range(1, 4)
    }
    outlook_msgs = {
        f"ol{i}": _make_email(f"o{i}@example.test", f"Outlook {i}", f"Body {i}")
        for i in range(1, 4)
    }
    http_srv = _multi_http(gmail_msgs, outlook_msgs)
    g_provider, o_provider = _make_providers(http_srv)
    try:
        provider = g_provider if provider_kind == "gmail" else o_provider
        service = MailService({provider_kind: provider})
        ids = [
            m["message_id"]
            for m in service.dispatch("search_messages", {"account_id": provider_kind})[
                "messages"
            ]
        ]

        fetch_many_calls = []
        orig_fetch_many = provider.fetch_many

        def spy_fetch_many(native_ids, deadline=None, clock=None):
            fetch_many_calls.append(list(native_ids))
            return orig_fetch_many(native_ids, deadline=deadline, clock=clock)

        monkeypatch.setattr(provider, "fetch_many", spy_fetch_many)

        # Dispatch uses fetch_many and preserves caller order (reversed)
        reversed_ids = list(reversed(ids))
        res = service.dispatch(
            "read_messages",
            {
                "account_id": provider_kind,
                "message_ids": reversed_ids,
            },
        )
        assert len(fetch_many_calls) == 1
        assert [m["message_id"] for m in res["messages"]] == reversed_ids
        expected_prefix = "Gmail" if provider_kind == "gmail" else "Outlook"
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            f"{expected_prefix} 3",
            f"{expected_prefix} 2",
            f"{expected_prefix} 1",
        ]

        # Precheck riusa la cache dei messaggi: nessuna seconda lettura
        ctx = service.precheck(
            "read_messages",
            {
                "account_id": provider_kind,
                "message_ids": reversed_ids,
            },
        )
        assert len(fetch_many_calls) == 1
        assert [m["message_id"] for m in ctx["messages"]] == reversed_ids
        assert [m["subject"] for m in ctx["messages"]] == [
            f"{expected_prefix} 3",
            f"{expected_prefix} 2",
            f"{expected_prefix} 1",
        ]

        # Direct fetch_many deduplicates repeated native_ids before scheduling HTTP GETs
        http_srv.requests.clear()
        nid = "gm1" if provider_kind == "gmail" else "ol1"
        dedup_res = orig_fetch_many([nid, nid, nid])
        assert list(dedup_res.keys()) == [nid]
        assert isinstance(dedup_res[nid], Fetched)
        expected_gets = 1 if provider_kind == "gmail" else 2
        assert len(http_srv.requests) == expected_gets
    finally:
        g_provider.close()
        o_provider.close()
        http_srv.shutdown()


@pytest.mark.parametrize("provider_kind", ["gmail", "outlook"])
def test_gmail_and_outlook_fetch_many_error_semantics(monkeypatch, provider_kind):
    small_limit = 64
    monkeypatch.setattr("mailgw.providers.gmail.MAX_MESSAGE_BYTES", small_limit)
    monkeypatch.setattr("mailgw.providers.outlook.MAX_MESSAGE_BYTES", small_limit)
    monkeypatch.setattr("mailgw.service.MAX_MESSAGE_BYTES", small_limit)

    raw_ok = b"From: a@b.test\r\nSubject: OK\r\n\r\nhi"
    raw_big = b"From: a@b.test\r\nSubject: Big\r\n\r\n" + (b"x" * (small_limit + 20))
    assert len(raw_ok) <= small_limit < len(raw_big)

    entries = {
        "m_ok": raw_ok,
        "m_missing": 404,
        "m_big": raw_big,
        "m_down": 503,
        "m_auth": 401,
        "m_rate": 429,
    }
    http_srv = _multi_http(
        gmail_messages=entries if provider_kind == "gmail" else None,
        outlook_messages=entries if provider_kind == "outlook" else None,
    )
    g_provider, o_provider = _make_providers(http_srv)
    try:
        provider = g_provider if provider_kind == "gmail" else o_provider
        service = MailService({provider_kind: provider})
        handles = {k: service._handles.issue("m", provider_kind, k) for k in entries}

        # Per-item errors are isolated while valid item succeeds in caller order
        res = service.dispatch(
            "read_messages",
            {
                "account_id": provider_kind,
                "message_ids": [
                    handles["m_ok"],
                    handles["m_missing"],
                    handles["m_big"],
                    handles["m_down"],
                ],
            },
        )
        assert res["requested_count"] == 4
        assert res["retrieved_count"] == 1
        assert res["failed_count"] == 3
        assert res["messages"][0]["ok"] is True
        assert (
            res["messages"][1]["ok"] is False
            and res["messages"][1]["error"]["code"] == "NOT_FOUND"
        )
        assert (
            res["messages"][2]["ok"] is False
            and res["messages"][2]["error"]["code"] == "LIMIT_EXCEEDED"
        )
        assert (
            res["messages"][3]["ok"] is False
            and res["messages"][3]["error"]["code"] == "PROVIDER_UNAVAILABLE"
        )

        # RATE_LIMITED aborts the batch
        with pytest.raises(GatewayError) as rate_exc:
            service.dispatch(
                "read_messages",
                {
                    "account_id": provider_kind,
                    "message_ids": [handles["m_ok"], handles["m_rate"]],
                },
            )
        assert rate_exc.value.code == "RATE_LIMITED"

        # AUTH_REQUIRED aborts the batch and marks account needs_reauth
        with pytest.raises(GatewayError) as auth_exc:
            service.dispatch(
                "read_messages",
                {
                    "account_id": provider_kind,
                    "message_ids": [handles["m_ok"], handles["m_auth"]],
                },
            )
        assert auth_exc.value.code == "AUTH_REQUIRED"
        assert service.list_accounts()["accounts"][0]["status"] == "needs_reauth"
    finally:
        g_provider.close()
        o_provider.close()
        http_srv.shutdown()


@pytest.mark.parametrize("provider_kind", ["gmail", "outlook"])
def test_gmail_and_outlook_fetch_many_deadline_expiry(provider_kind):
    fast_body = _make_email("fast@example.test", "Fast", "Fast body")
    slow_body = _make_email("slow@example.test", "Slow", "Slow body")
    release_slow = threading.Event()

    class _DeadlineHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, status, body, kind="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = unquote(urlsplit(self.path).path)
            self.server.requests.append(path)
            if "slow" in path:
                release_slow.wait(timeout=3.0)
            if path.startswith("/gmail/v1/users/me/messages/"):
                mid = path.split("/")[-1]
                raw = slow_body if mid == "slow" else fast_body
                data = {
                    "raw": base64.urlsafe_b64encode(raw).decode().rstrip("="),
                    "internalDate": "1796634000000",
                    "threadId": f"t-{mid}",
                }
                return self._reply(200, json.dumps(data).encode())
            if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
                mid = path[len("/v1.0/me/messages/") : -len("/$value")]
                return self._reply(
                    200, slow_body if mid == "slow" else fast_body, "message/rfc822"
                )
            if path.startswith("/v1.0/me/messages/"):
                return self._reply(
                    200,
                    json.dumps({"receivedDateTime": "2026-12-07T09:00:00Z"}).encode(),
                )
            return self._reply(404, b"{}")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _DeadlineHandler)
    server.daemon_threads = True
    server.requests = []
    _serve(server)
    g_provider, o_provider = _make_providers(server)
    try:
        provider = g_provider if provider_kind == "gmail" else o_provider

        # Pre-expired deadline skips all HTTP requests immediately
        expired = provider.fetch_many(
            ["fast", "slow"], deadline=100.0, clock=lambda: 100.0
        )
        assert server.requests == []
        assert all(
            isinstance(v, GatewayError) and v.code == "PROVIDER_UNAVAILABLE"
            for v in expired.values()
        )

        # Mid-batch deadline returns completed fast item and PROVIDER_UNAVAILABLE for slow item promptly
        t0 = time.monotonic()
        partial = provider.fetch_many(
            ["fast", "slow"], deadline=t0 + 0.15, clock=time.monotonic
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0
        assert isinstance(partial["fast"], Fetched)
        assert isinstance(partial["slow"], GatewayError)
        assert partial["slow"].code == "PROVIDER_UNAVAILABLE"
    finally:
        release_slow.set()
        g_provider.close()
        o_provider.close()
        server.shutdown()


@pytest.mark.parametrize("provider_kind", ["gmail", "outlook"])
def test_gmail_and_outlook_fetch_many_concurrency_regression(provider_kind):
    """Fails deterministically if Gmail or Outlook reverts to serial execution (max_concurrent == 1)."""
    msgs = {
        f"m{i}": _make_email(f"s{i}@example.test", f"Sub {i}", f"Body {i}")
        for i in range(1, 7)
    }
    barrier = threading.Barrier(2, timeout=3.0)
    barrier_passed = threading.Event()
    counter_lock = threading.Lock()
    state = {"active": 0, "max_concurrent": 0}

    class _ConcurrentHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _reply(self, status, body, kind="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = unquote(urlsplit(self.path).path)
            with counter_lock:
                state["active"] += 1
                if state["active"] > state["max_concurrent"]:
                    state["max_concurrent"] = state["active"]
            try:
                if not barrier_passed.is_set():
                    try:
                        barrier.wait()
                        barrier_passed.set()
                    except threading.BrokenBarrierError:
                        pass
                time.sleep(0.02)
                if path.startswith("/gmail/v1/users/me/messages/"):
                    mid = path.split("/")[-1]
                    data = {
                        "raw": base64.urlsafe_b64encode(msgs[mid]).decode().rstrip("="),
                        "internalDate": "1796634000000",
                        "threadId": f"t-{mid}",
                    }
                    return self._reply(200, json.dumps(data).encode())
                if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
                    mid = path[len("/v1.0/me/messages/") : -len("/$value")]
                    return self._reply(200, msgs[mid], "message/rfc822")
                if path.startswith("/v1.0/me/messages/"):
                    return self._reply(
                        200,
                        json.dumps(
                            {"receivedDateTime": "2026-12-07T09:00:00Z"}
                        ).encode(),
                    )
                return self._reply(404, b"{}")
            finally:
                with counter_lock:
                    state["active"] -= 1

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ConcurrentHandler)
    server.daemon_threads = True
    _serve(server)
    pool_limit = 4
    g_provider, o_provider = _make_providers(server, max_connections=pool_limit)
    try:
        provider = g_provider if provider_kind == "gmail" else o_provider
        service = MailService({provider_kind: provider})
        ids = [service._handles.issue("m", provider_kind, f"m{i}") for i in range(1, 7)]
        res = service.dispatch(
            "read_messages", {"account_id": provider_kind, "message_ids": ids}
        )
        assert res["requested_count"] == 6
        assert res["retrieved_count"] == 6
        assert res["failed_count"] == 0
        assert [m["message_id"] for m in res["messages"]] == ids
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            f"Sub {i}" for i in range(1, 7)
        ]
        assert barrier_passed.is_set(), (
            f"{provider_kind} did not execute batch requests concurrently"
        )
        assert state["max_concurrent"] >= 2
        assert state["max_concurrent"] <= pool_limit
    finally:
        g_provider.close()
        o_provider.close()
        server.shutdown()


def test_imap_pec_fetch_many_partial_cache_hit_skips_cached_messages_and_folders():
    imap_srv = _multi_imap(
        {
            "INBOX": {
                10: _make_pec_email(
                    "posta-certificata@pec.test",
                    "alice@pec.test",
                    "PEC 10",
                    "Corpo PEC 10",
                ),
                11: _make_pec_email(
                    "posta-certificata@pec.test",
                    "bob@pec.test",
                    "PEC 11",
                    "Corpo PEC 11",
                ),
            },
            "Sent": {
                20: _make_email("me@pec.test", "Sent 20", "Corpo Sent 20"),
            },
        }
    )
    p_provider = None
    try:
        ihost, iport = imap_srv.server_address
        p_provider = ImapPecProvider(
            "me@pec.test",
            ihost,
            iport,
            "Bozze",
            lambda: "pw",
            allowed_endpoints={(ihost, iport)},
            connect=GuardedIMAP4,
        )
        service = MailService({"pec": p_provider})
        inbox_ids = [
            m["message_id"]
            for m in service.dispatch(
                "search_messages", {"account_id": "pec", "folder": "inbox"}
            )["messages"]
        ]
        sent_ids = [
            m["message_id"]
            for m in service.dispatch(
                "search_messages", {"account_id": "pec", "folder": "sent"}
            )["messages"]
        ]

        # Pre-riscalda i due messaggi INBOX via read_messages
        first = service.dispatch(
            "read_messages", {"account_id": "pec", "message_ids": inbox_ids}
        )
        assert first["retrieved_count"] == 2

        # Secondo read_messages su INBOX + Sent: INBOX è tutto in cache, quindi solo Sent viene esaminata
        imap_srv.commands.clear()
        mixed = service.dispatch(
            "read_messages", {"account_id": "pec", "message_ids": inbox_ids + sent_ids}
        )
        assert mixed["retrieved_count"] == 3 and mixed["failed_count"] == 0
        assert mixed["messages"][0]["body_source"] == "pec_inner"
        assert mixed["messages"][2]["untrusted_content"]["subject"] == "Sent 20"
        examines = [cmd for cmd in imap_srv.commands if cmd.startswith("EXAMINE ")]
        assert examines == ["EXAMINE Sent"]

        # Terzo read_messages su tutti e tre: 100% cache hit, zero comandi IMAP
        imap_srv.commands.clear()
        cached_all = service.dispatch(
            "read_messages", {"account_id": "pec", "message_ids": inbox_ids + sent_ids}
        )
        assert cached_all["retrieved_count"] == 3 and cached_all["failed_count"] == 0
        assert imap_srv.commands == []
    finally:
        if p_provider is not None:
            p_provider.close()
        imap_srv.shutdown()
