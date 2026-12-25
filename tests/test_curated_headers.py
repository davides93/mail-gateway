"""Tests for curated auth_headers and triage_headers in untrusted_content."""

import base64
import json
import logging
import re
import socketserver
import threading
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

import pytest

from mailgw import mime
from mailgw.cache import MessageCache, MessageMeta, estimate_size
from mailgw.errors import GatewayError
from mailgw.providers import gmail as gmail_mod
from mailgw.providers import outlook as outlook_mod
from mailgw.providers.base import Fetched, Summary
from mailgw.providers.gmail import GmailProvider
from mailgw.providers.http import HttpTransport
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
from mailgw.providers.outlook import OutlookProvider
from mailgw.service import SCHEMA, MailService
from mailgw_proxy.mcp import TOOLS, McpProxy


def _make_email(
    sender: str,
    subject: str,
    body: str,
    *,
    headers: list[tuple[str, str]] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "me@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    for name, value in headers or []:
        msg.add_header(name, value)
    msg.set_content(body)
    return msg.as_bytes()


def _make_pec_email(
    *,
    envelope_from: str,
    inner_from: str,
    inner_subject: str,
    inner_body: str,
    outer_headers: list[tuple[str, str]] | None = None,
    inner_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    inner = EmailMessage()
    inner["From"] = inner_from
    inner["To"] = "me@example.test"
    inner["Subject"] = inner_subject
    inner["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    for name, value in inner_headers or []:
        inner.add_header(name, value)
    inner.set_content(inner_body)
    outer = EmailMessage()
    outer["From"] = envelope_from
    outer["To"] = "me@pec.test"
    outer["Subject"] = "POSTA CERTIFICATA: " + inner_subject
    outer["X-Trasporto"] = "posta-certificata"
    for name, value in outer_headers or []:
        outer.add_header(name, value)
    outer.set_content("Busta PEC")
    outer.add_attachment(inner, filename="postacert.eml")
    return outer.as_bytes()


class _CanaryHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        self.server.requests.append(self.path)
        self.send_response(200)
        self.end_headers()


def _start_canary():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CanaryHandler)
    server.daemon_threads = True
    server.requests = []
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    return server


def test_parse_extracts_curated_auth_and_triage_headers_in_order():
    raw = (
        b"From: billing@example.test\r\n"
        b"To: me@example.test\r\n"
        b"Subject: Monthly Invoice\r\n"
        b"Authentication-Results: mx1.example.test; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"authentication-results: mx2.example.test; arc=pass\r\n"
        b"Received: from internal.example.test by mx.example.test\r\n"
        b"X-Custom-Secret: should-not-appear\r\n"
        b"In-Reply-To: <parent@example.test>\r\n"
        b"References: <root@example.test>\r\n"
        b"list-unsubscribe: <https://lists.example.test/unsub>, <mailto:unsub@example.test>\r\n"
        b"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        b"LIST-ID: Weekly Digest <digest.lists.example.test>\r\n"
        b"Auto-Submitted: auto-generated\r\n"
        b"Precedence: bulk\r\n"
        b"\r\n"
        b"Hello world.\r\n"
    )
    parsed = mime.parse(raw)
    assert parsed.auth_headers == [
        "mx1.example.test; spf=pass; dkim=pass; dmarc=pass",
        "mx2.example.test; arc=pass",
    ]
    assert parsed.triage_headers == {
        "list_unsubscribe": "<https://lists.example.test/unsub>, <mailto:unsub@example.test>",
        "list_unsubscribe_post": "List-Unsubscribe=One-Click",
        "list_id": "Weekly Digest <digest.lists.example.test>",
        "auto_submitted": "auto-generated",
        "precedence": "bulk",
    }

    # Absent triage headers are omitted from the dict
    minimal = mime.parse(b"From: a@example.test\r\nPrecedence: list\r\n\r\nhi\r\n")
    assert minimal.auth_headers == []
    assert minimal.triage_headers == {"precedence": "list"}


def test_hostile_headers_are_sanitized_and_never_fetched():
    canary = _start_canary()
    try:
        canary_url = f"http://127.0.0.1:{canary.server_address[1]}/unsub"
        raw = (
            b"From: attacker@example.test\r\n"
            b"Subject: Hostile\r\n"
            + (
                "Authentication-Results: mx.example.test;\r\n"
                "\tspf=pass\x00\x07\x1b \u202edkim=fail\u202c \u200bdmarc=none\ufeff\r\n"
                f"List-Unsubscribe: <{canary_url}>\r\n"
                "\t\u2066\u200c<mailto:u@example.test>\u200d\r\n"
                "Auto-Submitted: auto-\x08replied\r\n"
                "\r\nBody.\r\n"
            ).encode()
        )
        parsed = mime.parse(raw)
        assert parsed.auth_headers == ["mx.example.test; spf=pass dkim=fail dmarc=none"]
        assert parsed.triage_headers == {
            "list_unsubscribe": f"<{canary_url}> <mailto:u@example.test>",
            "auto_submitted": "auto-replied",
        }
        serialized = json.dumps(
            {"auth": parsed.auth_headers, "triage": parsed.triage_headers},
            ensure_ascii=False,
        )
        for forbidden in (
            "\x00",
            "\x07",
            "\x08",
            "\x1b",
            "\r",
            "\n",
            "\u202e",
            "\u202c",
            "\u2066",
            "\u200b",
            "\u200c",
            "\u200d",
            "\ufeff",
        ):
            assert forbidden not in serialized
        assert canary.requests == []
    finally:
        canary.shutdown()
        canary.server_close()


def test_caps_on_auth_count_per_value_length_and_2500_total_budget():
    # More than 5 Authentication-Results headers + oversized values
    lines = [b"From: sender@example.test\r\n", b"Subject: Caps\r\n"]
    for i in range(8):
        val = f"mx{i}.example.test; " + (chr(ord("a") + i) * 700)
        lines.append(f"Authentication-Results: {val}\r\n".encode("ascii"))
    lines.append(
        f"List-Unsubscribe: <https://example.test/{'u' * 600}>\r\n".encode("ascii")
    )
    lines.append(f"List-Id: {'l' * 600}\r\n".encode("ascii"))
    lines.append(b"\r\nBody\r\n")

    parsed = mime.parse(b"".join(lines))
    assert len(parsed.auth_headers) == 5
    assert [h[:4] for h in parsed.auth_headers] == [
        "mx0.",
        "mx1.",
        "mx2.",
        "mx3.",
        "mx4.",
    ]
    assert all(len(h) == 500 for h in parsed.auth_headers)
    # 5 * 500 == 2500 already exhausts aggregate budget, so triage_headers are deterministically omitted
    assert parsed.triage_headers == {}
    total = sum(len(h) for h in parsed.auth_headers) + sum(
        len(v) for v in parsed.triage_headers.values()
    )
    assert total == 2500

    # Partial budget spillover into triage_headers: 4 * 500 = 2000 auth + 500 triage remaining
    lines2 = [b"From: sender@example.test\r\n"]
    for i in range(4):
        lines2.append(
            f"Authentication-Results: {chr(ord('A') + i) * 600}\r\n".encode("ascii")
        )
    lines2.append(f"List-Unsubscribe: {'U' * 400}\r\n".encode("ascii"))
    lines2.append(f"List-Unsubscribe-Post: {'P' * 300}\r\n".encode("ascii"))
    lines2.append(b"Precedence: bulk\r\n")
    lines2.append(b"\r\nBody\r\n")

    parsed2 = mime.parse(b"".join(lines2))
    assert len(parsed2.auth_headers) == 4
    assert all(len(h) == 500 for h in parsed2.auth_headers)
    assert list(parsed2.triage_headers.keys()) == [
        "list_unsubscribe",
        "list_unsubscribe_post",
    ]
    assert len(parsed2.triage_headers["list_unsubscribe"]) == 400
    assert len(parsed2.triage_headers["list_unsubscribe_post"]) == 100
    assert "precedence" not in parsed2.triage_headers
    total2 = sum(len(h) for h in parsed2.auth_headers) + sum(
        len(v) for v in parsed2.triage_headers.values()
    )
    assert total2 == 2500


def test_unreadable_message_extracts_curated_headers_from_first_64k():
    nested = "".join(
        f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n'
        for i in range(3000)
    )
    raw = (
        "Subject: Malformed\n"
        "From: sender@example.test\n"
        "Authentication-Results: mx.example.test; spf=softfail\r\n"
        "\t\u202edkim=none\n"
        "List-Unsubscribe: <mailto:unsub@example.test>\n"
        "Precedence: bulk\n" + nested + "payload"
    ).encode("utf-8")
    parsed = mime.parse(raw)
    assert parsed.body == mime.UNREADABLE
    assert parsed.auth_headers == ["mx.example.test; spf=softfail dkim=none"]
    assert parsed.triage_headers == {
        "list_unsubscribe": "<mailto:unsub@example.test>",
        "precedence": "bulk",
    }


def test_pec_unwrap_preserves_outer_auth_and_inner_triage_headers():
    # Even if inner has huge Authentication-Results (which would fill 2500 chars on its own),
    # PEC unwrap replaces them with outer.auth_headers and preserves inner.triage_headers.
    inner_auth = [
        ("Authentication-Results", f"inner{i}.test; " + ("x" * 500)) for i in range(5)
    ]
    raw = _make_pec_email(
        envelope_from="posta-certificata@pec.test",
        inner_from="mittente@pec.example.test",
        inner_subject="Avviso",
        inner_body="Contenuto certificato.",
        outer_headers=[
            ("Authentication-Results", "pec-mx.example.test; spf=pass; dkim=pass"),
            ("Precedence", "outer-should-not-win"),
        ],
        inner_headers=[
            *inner_auth,
            ("List-Id", "Avvisi <avvisi.pec.example.test>"),
            ("Auto-Submitted", "auto-generated"),
        ],
    )
    parsed = mime.parse(raw, pec=True)
    assert parsed.body_source == "pec_inner"
    assert parsed.envelope_from == "posta-certificata@pec.test"
    assert parsed.auth_headers == ["pec-mx.example.test; spf=pass; dkim=pass"]
    assert parsed.triage_headers == {
        "list_id": "Avvisi <avvisi.pec.example.test>",
        "auto_submitted": "auto-generated",
    }

    # Without pec=True, outer headers remain untouched
    not_pec = mime.parse(raw, pec=False)
    assert not_pec.body_source == "message"
    assert not_pec.auth_headers == ["pec-mx.example.test; spf=pass; dkim=pass"]
    assert not_pec.triage_headers == {"precedence": "outer-should-not-win"}


def test_cache_estimate_size_counts_utf8_bytes_of_curated_headers():
    meta = MessageMeta(received_at="2026-12-07T10:00:00Z")
    base_msg = mime.ParsedMessage(subject="Sub", sender="a@example.test", body="hello")
    base_size = estimate_size(meta, base_msg)

    rich_msg = mime.ParsedMessage(
        subject="Sub",
        sender="a@example.test",
        body="hello",
        auth_headers=["mx.example.test; spf=pass", "caf\u00e9"],
        triage_headers={
            "list_unsubscribe": "<https://example.test/u>",
            "precedence": "bulk",
        },
    )
    expected_delta = (
        len(b"mx.example.test; spf=pass")
        + len("caf\u00e9".encode("utf-8"))
        + len(b"list_unsubscribe")
        + len(b"<https://example.test/u>")
        + len(b"precedence")
        + len(b"bulk")
    )
    assert estimate_size(meta, rich_msg) == base_size + expected_delta

    # MessageCache refuses to store an entry whose header bytes push it over max_bytes
    cache = MessageCache(max_bytes=base_size + expected_delta - 1, ttl_seconds=60.0)
    cache.get_or_load(("g", "m1"), lambda: (meta, rich_msg))
    assert len(cache) == 0
    assert cache.current_bytes == 0

    cache_fit = MessageCache(max_bytes=base_size + expected_delta, ttl_seconds=60.0)
    cache_fit.get_or_load(("g", "m1"), lambda: (meta, rich_msg))
    assert len(cache_fit) == 1
    assert cache_fit.current_bytes == base_size + expected_delta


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
        if path == "/gmail/v1/users/me/messages":
            ids = [{"id": k} for k in self.server.gmail_messages]
            return self._reply(200, json.dumps({"messages": ids}).encode())
        if path.startswith("/gmail/v1/users/me/messages/"):
            mid = path.split("/")[-1]
            entry = self.server.gmail_messages[mid]
            if "format=raw" in self.path:
                data = {
                    "raw": base64.urlsafe_b64encode(entry).decode().rstrip("="),
                    "internalDate": "1796634000000",
                    "threadId": f"t-{mid}",
                }
                return self._reply(200, json.dumps(data).encode())
            return self._reply(200, json.dumps({"payload": {"headers": []}}).encode())
        if path == "/v1.0/me/mailFolders/inbox/messages":
            vals = [
                {
                    "id": k,
                    "subject": k,
                    "from": {"emailAddress": {"address": "a@example.test"}},
                }
                for k in self.server.outlook_messages
            ]
            return self._reply(200, json.dumps({"value": vals}).encode())
        if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
            mid = path[len("/v1.0/me/messages/") : -len("/$value")]
            return self._reply(200, self.server.outlook_messages[mid], "message/rfc822")
        if path.startswith("/v1.0/me/messages/"):
            return self._reply(
                200, json.dumps({"receivedDateTime": "2026-12-07T09:00:00Z"}).encode()
            )
        return self._reply(404, b"{}")


class _MultiImapHandler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        self.send("* OK multi-imap")
        while line := self.rfile.readline():
            text = line.decode().rstrip("\r\n")
            if match := re.search(r" \{(\d+)\}$", text):
                self.send("+ ok")
                self.rfile.read(int(match[1]))
                self.rfile.readline()
                text = text[: match.start()]
            tag, command = text.split(" ", 1)
            verb = command.split()[0]
            if verb == "CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1")
            elif verb == "EXAMINE":
                self.send(f"* {len(self.server.messages)} EXISTS")
                self.send("* OK [UIDVALIDITY 77] ok")
            elif command.startswith("UID SEARCH"):
                uids = sorted(self.server.messages.keys())
                self.send("* SEARCH " + " ".join(str(u) for u in uids))
            elif command.startswith("UID FETCH"):
                uid = int(command.split()[2])
                raw = self.server.messages[uid]
                if "RFC822.SIZE" in command:
                    self.send(
                        f"* 1 FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                        'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                    )
                else:
                    data = (
                        raw
                        if "BODY.PEEK[]" in command
                        else raw.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
                    )
                    self.wfile.write(
                        (f"* 1 FETCH (UID {uid} BODY[] {{{len(data)}}}\r\n").encode()
                        + data
                        + b")\r\n"
                    )
            elif verb == "LOGOUT":
                self.send("* BYE")
                self.send(f"{tag} OK")
                return
            self.send(f"{tag} OK done")


def test_read_message_and_read_messages_across_gmail_outlook_and_pec(caplog):
    caplog.set_level(logging.DEBUG, logger="mailgw")
    gmail_raw = _make_email(
        "news@example.test",
        "Newsletter",
        "Latest updates.",
        headers=[
            (
                "Authentication-Results",
                "mx.google.com; spf=pass; dkim=pass; dmarc=pass",
            ),
            ("List-Unsubscribe", "<https://news.example.test/unsub>"),
            ("List-Id", "News <news.example.test>"),
            ("Precedence", "bulk"),
        ],
    )
    outlook_raw = _make_email(
        "alerts@example.test",
        "Alert",
        "Automated alert.",
        headers=[
            ("Authentication-Results", "outlook.com; spf=fail; dmarc=fail"),
            ("Auto-Submitted", "auto-generated"),
        ],
    )
    pec_raw = _make_pec_email(
        envelope_from="posta-certificata@pec.test",
        inner_from="fatture@azienda.pec.test",
        inner_subject="Fattura 42",
        inner_body="In allegato.",
        outer_headers=[("Authentication-Results", "pec-gw.test; dkim=pass; spf=pass")],
        inner_headers=[("Auto-Submitted", "auto-generated"), ("Precedence", "bulk")],
    )

    http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MultiHttpHandler)
    http_srv.daemon_threads = True
    http_srv.gmail_messages = {"gm1": gmail_raw}
    http_srv.outlook_messages = {"ol1": outlook_raw}
    threading.Thread(
        target=http_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()

    imap_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MultiImapHandler)
    imap_srv.daemon_threads = True
    imap_srv.messages = {10: pec_raw}
    threading.Thread(
        target=imap_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()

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

        for account, expected_auth, expected_triage, expected_source in (
            (
                "gmail",
                ["mx.google.com; spf=pass; dkim=pass; dmarc=pass"],
                {
                    "list_unsubscribe": "<https://news.example.test/unsub>",
                    "list_id": "News <news.example.test>",
                    "precedence": "bulk",
                },
                "message",
            ),
            (
                "outlook",
                ["outlook.com; spf=fail; dmarc=fail"],
                {"auto_submitted": "auto-generated"},
                "message",
            ),
            (
                "pec",
                ["pec-gw.test; dkim=pass; spf=pass"],
                {"auto_submitted": "auto-generated", "precedence": "bulk"},
                "pec_inner",
            ),
        ):
            mid = service.dispatch("search_messages", {"account_id": account})[
                "messages"
            ][0]["message_id"]

            single = service.dispatch(
                "read_message", {"account_id": account, "message_id": mid}
            )
            assert not {"auth_headers", "triage_headers"} & set(single)
            assert single["body_source"] == expected_source
            assert single["untrusted_content"]["auth_headers"] == expected_auth
            assert single["untrusted_content"]["triage_headers"] == expected_triage

            batch = service.dispatch(
                "read_messages", {"account_id": account, "message_ids": [mid]}
            )
            item = batch["messages"][0]
            assert item["ok"] is True
            assert not {"auth_headers", "triage_headers"} & set(item)
            assert item["body_source"] == expected_source
            assert item["untrusted_content"]["auth_headers"] == expected_auth
            assert item["untrusted_content"]["triage_headers"] == expected_triage

        # Curated header values must never leak into logs
        for secret_marker in (
            "mx.google.com",
            "news.example.test/unsub",
            "pec-gw.test",
        ):
            assert secret_marker not in caplog.text
    finally:
        if p_provider is not None:
            p_provider.close()
        http_srv.shutdown()
        http_srv.server_close()
        imap_srv.shutdown()
        imap_srv.server_close()


def test_schema_and_mcp_tools_unchanged_with_additional_properties_false():
    assert SCHEMA["read_message"] == (
        ("message_id",),
        ("account_id", "offset", "max_chars"),
    )
    assert SCHEMA["read_messages"] == (
        ("message_ids",),
        ("account_id", "max_chars", "max_total_chars"),
    )

    by_name = {t["name"]: t for t in TOOLS}
    assert by_name["read_message"]["inputSchema"]["additionalProperties"] is False
    assert set(by_name["read_message"]["inputSchema"]["properties"]) == {
        "account_id",
        "message_id",
        "offset",
        "max_chars",
    }
    assert by_name["read_messages"]["inputSchema"]["additionalProperties"] is False
    assert set(by_name["read_messages"]["inputSchema"]["properties"]) == {
        "account_id",
        "message_ids",
        "max_chars",
        "max_total_chars",
    }

    class StubProvider:
        kind = "gmail"
        address = "me@example.test"

        def search(self, criteria, limit, cursor):
            return [Summary("n1", None, 10, False, "S", "a@b.test", [], "")], None

        def fetch(self, native_id):
            return Fetched(_make_email("a@b.test", "S", "body"), None)

    service = MailService({"g": StubProvider()})

    class DirectClient:
        def call(self, op, params):
            return service.dispatch(op, params)

    proxy = McpProxy(DirectClient(), None)
    with pytest.raises(GatewayError) as exc:
        proxy.call_tool(
            "read_message",
            {"account_id": "g", "message_id": "m_1", "include_headers": ["Received"]},
        )
    assert exc.value.code == "INVALID_ARGUMENT"
