"""Tests for cross-provider folder counts, search totals/estimates, deadlines, and guards."""

import imaplib
import json
import re
import socketserver
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from conftest import http_provider
from mailgw.errors import GatewayError
from mailgw.providers import gmail, outlook
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
from mailgw.service import MailService
from mailgw_proxy.mcp import TOOLS


def _make_email(subject: str, attachment: tuple[str, bytes] | None = None) -> bytes:
    msg = EmailMessage()
    msg["From"] = "sender@example.test"
    msg["To"] = "me@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg.set_content("body")
    if attachment is not None:
        msg.add_attachment(
            attachment[1], maintype="application", subtype="pdf", filename=attachment[0]
        )
    return msg.as_bytes()


def _serve(server):
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    return server


# ---------------------------------------------------------------------------
# Fake HTTP server for Outlook & Gmail folder counts and search totals
# ---------------------------------------------------------------------------


class _CountsHttpHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        qs = parse_qs(parsed.query)
        self.server.requests.append((self.command, path, qs))

        # --- Gmail ---
        if path == "/gmail/v1/users/me/labels":
            return self._reply(
                200, json.dumps({"labels": self.server.gmail_labels}).encode()
            )
        if path.startswith("/gmail/v1/users/me/labels/"):
            lid = path[len("/gmail/v1/users/me/labels/") :]
            delay = self.server.gmail_label_delays.get(lid, 0.0)
            if delay > 0:
                time.sleep(delay)
            if lid in self.server.gmail_label_errors:
                return self._reply(self.server.gmail_label_errors[lid], b"{}")
            detail = self.server.gmail_label_details.get(lid)
            if detail is None:
                return self._reply(404, b"{}")
            return self._reply(200, json.dumps(detail).encode())
        if path == "/gmail/v1/users/me/messages":
            msgs = list(self.server.gmail_messages)
            limit = int(qs.get("maxResults", [20])[0])
            offset = int(qs.get("pageToken", ["0"])[0])
            page = msgs[offset : offset + limit]
            payload = {"messages": [{"id": m["id"]} for m in page]}
            if self.server.gmail_estimate is not None:
                payload["resultSizeEstimate"] = self.server.gmail_estimate
            if offset + limit < len(msgs):
                payload["nextPageToken"] = str(offset + limit)
            return self._reply(200, json.dumps(payload).encode())
        if path.startswith("/gmail/v1/users/me/messages/"):
            mid = path[len("/gmail/v1/users/me/messages/") :]
            match = next(
                (m for m in self.server.gmail_messages if m["id"] == mid), None
            )
            if match is None:
                return self._reply(404, b"{}")
            return self._reply(200, json.dumps(match).encode())

        # --- Outlook ---
        if path in (
            "/v1.0/me/mailFolders/deleteditems",
            "/v1.0/me/mailFolders/junkemail",
        ):
            # Graph risponde per nome riservato; una casella vera ha sempre entrambe le cartelle.
            name = path.rsplit("/", 1)[1]
            known = {
                f.get("wellKnownName"): f["id"] for f in self.server.outlook_folders
            }
            return self._reply(
                200, json.dumps({"id": known.get(name, "F_" + name)}).encode()
            )
        if path == "/v1.0/me/mailFolders":
            return self._reply(
                200, json.dumps({"value": self.server.outlook_folders}).encode()
            )
        if path.startswith("/v1.0/me/mailFolders/") and path.endswith("/childFolders"):
            pid = path[len("/v1.0/me/mailFolders/") : -len("/childFolders")]
            return self._reply(
                200,
                json.dumps(
                    {"value": self.server.outlook_children.get(pid, [])}
                ).encode(),
            )
        if (
            path.startswith("/v1.0/me/mailFolders/") and path.endswith("/messages")
        ) or path == "/v1.0/me/messages":
            if "$search" in qs and "$count" in qs:
                return self._reply(400, b'{"error":{"code":"SearchWithCount"}}')
            msgs = list(self.server.outlook_messages)
            top = int(qs.get("$top", [20])[0])
            skip = int(qs.get("$skip", ["0"])[0])
            page = msgs[skip : skip + top]
            payload = {"value": page}
            if qs.get("$count") == ["true"]:
                payload["@odata.count"] = len(msgs)
            if skip + top < len(msgs):
                payload["@odata.nextLink"] = (
                    f"https://graph.microsoft.com{path}?$skip={skip + top}"
                )
            return self._reply(200, json.dumps(payload).encode())

        return self._reply(404, b"{}")

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _handle


def _counts_http():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CountsHttpHandler)
    srv.daemon_threads = True
    srv.requests = []
    srv.gmail_labels = []
    srv.gmail_label_details = {}
    srv.gmail_label_delays = {}
    srv.gmail_label_errors = {}
    srv.gmail_messages = []
    srv.gmail_estimate = None
    srv.outlook_folders = []
    srv.outlook_children = {}
    srv.outlook_messages = []
    return _serve(srv)


# ---------------------------------------------------------------------------
# Fake IMAP server supporting LIST-STATUS, STATUS, failures, and timeouts
# ---------------------------------------------------------------------------


class _CountsImapHandler(socketserver.StreamRequestHandler):
    def send(self, line: str):
        self.wfile.write(line.encode("utf-8") + b"\r\n")

    def handle(self):
        self.send("* OK counts-imap")
        selected = None
        while line := self.rfile.readline():
            text = line.decode("utf-8").rstrip("\r\n")
            if match := re.search(r" \{(\d+)\}$", text):
                self.send("+ ok")
                self.rfile.read(int(match[1]))
                self.rfile.readline()
                text = text[: match.start()]
            tag, command = text.split(" ", 1)
            self.server.commands.append(command)
            verb = command.split()[0].upper()
            if verb == "CAPABILITY":
                caps = " ".join(self.server.capabilities)
                self.send(f"* CAPABILITY {caps}")
            elif verb == "LIST":
                want_status = "RETURN (STATUS (MESSAGES UNSEEN))" in command.upper()
                for name, list_line in self.server.list_lines:
                    self.send(f"* LIST {list_line}")
                    if want_status and name in self.server.status_counts:
                        unread, total = self.server.status_counts[name]
                        if self.server.reverse_status_keys:
                            self.send(
                                f'* STATUS "{name}" (UNSEEN {unread} MESSAGES {total})'
                            )
                        else:
                            self.send(
                                f'* STATUS "{name}" (MESSAGES {total} UNSEEN {unread})'
                            )
            elif verb == "STATUS":
                rest = command[len("STATUS ") :]
                mb_part = rest.rsplit(" (", 1)[0].strip()
                if len(mb_part) >= 2 and mb_part[0] == mb_part[-1] == '"':
                    mb_part = mb_part[1:-1]
                delay = self.server.status_delays.get(mb_part, 0.0)
                if delay > 0:
                    time.sleep(delay)
                if mb_part in self.server.status_errors:
                    self.send(f"{tag} NO status failed")
                    continue
                if mb_part in self.server.status_counts:
                    unread, total = self.server.status_counts[mb_part]
                    self.send(
                        f'* STATUS "{mb_part}" (MESSAGES {total} UNSEEN {unread})'
                    )
            elif verb == "EXAMINE":
                mb = command[len("EXAMINE ") :].strip()
                if len(mb) >= 2 and mb[0] == mb[-1] == '"':
                    mb = mb[1:-1]
                selected = mb
                box = self.server.mailboxes[mb]
                self.send(f"* {len(box['messages'])} EXISTS")
                self.send(f"* OK [UIDVALIDITY {box['validity']}] ok")
            elif command.startswith("UID SEARCH"):
                box = self.server.mailboxes[selected]
                uids = sorted(box["messages"])
                if bound := re.search(r"\bUID 1:(\d+)\b", command):
                    hi = int(bound[1])
                    uids = [u for u in uids if u <= hi]
                self.send(
                    "* SEARCH " + " ".join(str(u) for u in uids) if uids else "* SEARCH"
                )
            elif command.startswith("UID FETCH"):
                for uid in map(int, command.split()[2].split(",")):
                    entry = self.server.mailboxes[selected]["messages"][uid]
                    raw = entry["raw"]
                    if "RFC822.SIZE" in command:
                        self.send(
                            f"* 1 FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                            'INTERNALDATE " 7-Dec-2026 10:00:00 +0100" FLAGS ())'
                        )
                    elif "BODYSTRUCTURE" in command:
                        if entry.get("has_att"):
                            bs = (
                                '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
                                '("APPLICATION" "PDF" ("NAME" "a.pdf") NIL NIL "BASE64" 20 NIL '
                                '("ATTACHMENT" ("FILENAME" "a.pdf"))) "MIXED")'
                            )
                        else:
                            bs = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
                        self.send(f"* 1 FETCH (UID {uid} BODYSTRUCTURE {bs})")
                    else:
                        self.wfile.write(
                            b"* 1 FETCH (UID %d BODY[] {%d}\r\n" % (uid, len(raw))
                            + raw
                            + b")\r\n"
                        )
            elif verb == "LOGOUT":
                self.send("* BYE")
                self.send(f"{tag} OK bye")
                return
            self.send(f"{tag} OK done")


def _counts_imap(
    list_lines,
    mailboxes,
    *,
    capabilities=("IMAP4rev1",),
    status_counts=None,
    status_errors=(),
    status_delays=None,
    reverse_status_keys=False,
):
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _CountsImapHandler)
    srv.daemon_threads = True
    srv.list_lines = list_lines
    srv.mailboxes = mailboxes
    srv.capabilities = capabilities
    srv.status_counts = dict(status_counts or {})
    srv.status_errors = set(status_errors)
    srv.status_delays = dict(status_delays or {})
    srv.reverse_status_keys = reverse_status_keys
    srv.commands = []
    return _serve(srv)


def _imap_provider(fake, *, timeout=5, **kwargs):
    ep = ("127.0.0.1", fake.server_address[1])
    return ImapPecProvider(
        "io@pec.example.test",
        *ep,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({ep}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=timeout),
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1. Folder counts: Outlook, Gmail (parallel, failures, deadline), IMAP/PEC
# ---------------------------------------------------------------------------


def test_outlook_list_folders_returns_counts_and_null_when_missing():
    srv = _counts_http()
    try:
        srv.outlook_folders = [
            {
                "id": "F_INBOX",
                "displayName": "Inbox",
                "wellKnownName": "inbox",
                "childFolderCount": 1,
                "unreadItemCount": 0,
                "totalItemCount": 42,
            },
            {"id": "F_CUSTOM", "displayName": "NoCounts", "childFolderCount": 0},
        ]
        srv.outlook_children = {
            "F_INBOX": [
                {
                    "id": "F_SUB",
                    "displayName": "Sub",
                    "childFolderCount": 0,
                    "unreadItemCount": 3,
                    "totalItemCount": 7,
                },
            ]
        }
        service = MailService(
            {"out": http_provider(outlook, outlook.OutlookProvider, srv)}
        )
        listed = service.dispatch("list_folders", {"account_id": "out"})
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}

        assert by_name["Inbox"]["unread_count"] == 0
        assert by_name["Inbox"]["total_count"] == 42
        assert by_name["Sub"]["unread_count"] == 3
        assert by_name["Sub"]["total_count"] == 7
        assert by_name["NoCounts"]["unread_count"] is None
        assert by_name["NoCounts"]["total_count"] is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_gmail_list_folders_counts_partial_failure_and_deadline():
    srv = _counts_http()
    try:
        srv.gmail_labels = [
            {"id": "INBOX", "name": "INBOX", "type": "system"},
            {"id": "Label_ok", "name": "Invoices", "type": "user"},
            {"id": "Label_fail", "name": "Broken", "type": "user"},
            {"id": "Label_slow", "name": "Slow", "type": "user"},
        ]
        srv.gmail_label_details = {
            "INBOX": {"id": "INBOX", "messagesUnread": 0, "messagesTotal": 12},
            "Label_ok": {"id": "Label_ok", "messagesUnread": 4, "messagesTotal": 9},
            "Label_slow": {"id": "Label_slow", "messagesUnread": 2, "messagesTotal": 5},
        }
        srv.gmail_label_errors = {"Label_fail": 500}
        srv.gmail_label_delays = {"Label_slow": 1.5}

        provider = http_provider(gmail, gmail.GmailProvider, srv)
        provider._label_count_deadline = 0.25
        service = MailService({"gm": provider})

        started = time.monotonic()
        listed = service.dispatch("list_folders", {"account_id": "gm"})
        elapsed = time.monotonic() - started
        assert elapsed < 1.0  # bounded by deadline, did not wait for 1.5s slow label

        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert by_name["INBOX"]["unread_count"] == 0
        assert by_name["INBOX"]["total_count"] == 12
        assert by_name["Invoices"]["unread_count"] == 4
        assert by_name["Invoices"]["total_count"] == 9
        assert by_name["Broken"]["unread_count"] is None
        assert by_name["Broken"]["total_count"] is None
        assert by_name["Slow"]["unread_count"] is None
        assert by_name["Slow"]["total_count"] is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_imap_list_folders_uses_list_status_when_advertised():
    list_lines = [
        ("INBOX", '(\\HasNoChildren) "/" "INBOX"'),
        ("Sent Messages", '(\\HasNoChildren \\Sent) "/" "Sent Messages"'),
        ("Bozze", '(\\HasNoChildren \\Drafts) "/" "Bozze"'),
    ]
    fake = _counts_imap(
        list_lines,
        {},
        capabilities=("IMAP4rev1", "LIST-STATUS"),
        status_counts={"INBOX": (5, 20), "Sent Messages": (0, 8), "Bozze": (1, 1)},
        reverse_status_keys=True,
    )
    provider = _imap_provider(fake)
    try:
        service = MailService({"pec": provider})
        listed = service.dispatch("list_folders", {"account_id": "pec"})
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert by_name["INBOX"]["unread_count"] == 5
        assert by_name["INBOX"]["total_count"] == 20
        assert by_name["Sent Messages"]["unread_count"] == 0
        assert by_name["Sent Messages"]["total_count"] == 8
        assert by_name["Bozze"]["unread_count"] == 1
        assert by_name["Bozze"]["total_count"] == 1
        assert any("RETURN (STATUS (MESSAGES UNSEEN))" in cmd for cmd in fake.commands)
        assert not any(cmd.startswith("STATUS ") for cmd in fake.commands)
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_list_folders_status_fallback_error_and_deadline():
    list_lines = [
        ("INBOX", '(\\HasNoChildren) "/" "INBOX"'),
        ("Broken", '(\\HasNoChildren) "/" "Broken"'),
        ("Archive", '(\\HasNoChildren \\Archive) "/" "Archive"'),
    ]
    fake = _counts_imap(
        list_lines,
        {},
        capabilities=("IMAP4rev1",),
        status_counts={"INBOX": (2, 10), "Archive": (0, 3)},
        status_errors=("Broken",),
    )
    # Test 1: STATUS fallback with per-mailbox NO error -> Broken gets null, others get ints
    provider = _imap_provider(fake)
    try:
        service = MailService({"pec": provider})
        listed = service.dispatch("list_folders", {"account_id": "pec"})
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert by_name["INBOX"]["unread_count"] == 2
        assert by_name["INBOX"]["total_count"] == 10
        assert by_name["Broken"]["unread_count"] is None
        assert by_name["Broken"]["total_count"] is None
        assert by_name["Archive"]["unread_count"] == 0
        assert by_name["Archive"]["total_count"] == 3
    finally:
        provider.close()

    # Test 2: Deadline stops STATUS loop and leaves remaining folders as null
    ticks = iter([0.0, 0.0, 0.1, 20.0, 20.0, 20.0])
    fake.commands.clear()
    provider2 = _imap_provider(
        fake, clock=lambda: next(ticks, 20.0), status_deadline=1.0
    )
    try:
        service2 = MailService({"pec": provider2})
        listed2 = service2.dispatch("list_folders", {"account_id": "pec"})
        by_name2 = {
            f["untrusted_content"]["display_name"]: f for f in listed2["folders"]
        }
        assert by_name2["INBOX"]["unread_count"] == 2
        assert by_name2["INBOX"]["total_count"] == 10
        assert by_name2["Archive"]["unread_count"] is None
        assert by_name2["Archive"]["total_count"] is None
    finally:
        provider2.close()
        fake.shutdown()
        fake.server_close()


def test_imap_list_folders_status_timeout_returns_null_and_drops_conn():
    list_lines = [
        ("INBOX", '(\\HasNoChildren) "/" "INBOX"'),
        ("SlowBox", '(\\HasNoChildren) "/" "SlowBox"'),
        ("Archive", '(\\HasNoChildren \\Archive) "/" "Archive"'),
    ]
    fake = _counts_imap(
        list_lines,
        {},
        capabilities=("IMAP4rev1",),
        status_counts={"INBOX": (1, 4), "SlowBox": (2, 5), "Archive": (0, 2)},
        status_delays={"SlowBox": 1.0},
    )
    provider = _imap_provider(fake, timeout=0.2)
    try:
        service = MailService({"pec": provider})
        listed = service.dispatch("list_folders", {"account_id": "pec"})
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert by_name["INBOX"]["unread_count"] == 1
        assert by_name["INBOX"]["total_count"] == 4
        assert by_name["SlowBox"]["unread_count"] is None
        assert by_name["SlowBox"]["total_count"] is None
        assert by_name["Archive"]["unread_count"] is None
        assert by_name["Archive"]["total_count"] is None
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


# ---------------------------------------------------------------------------
# 2. Search totals & estimates: Outlook, Gmail, IMAP/PEC
# ---------------------------------------------------------------------------


def test_outlook_search_totals_single_folder_kql_and_all_mail():
    srv = _counts_http()
    try:
        srv.outlook_folders = [
            {
                "id": "F_INBOX",
                "displayName": "Inbox",
                "wellKnownName": "inbox",
                "childFolderCount": 0,
            },
            {
                "id": "F_DEL",
                "displayName": "Deleted Items",
                "wellKnownName": "deleteditems",
                "childFolderCount": 0,
            },
        ]
        srv.outlook_messages = [
            {
                "id": f"M{i}",
                "subject": f"Invoice {i}",
                "parentFolderId": "F_INBOX",
                "receivedDateTime": f"2026-12-0{i + 1}T10:00:00Z",
                "isRead": False,
                "hasAttachments": False,
                "from": {"emailAddress": {"address": "a@example.test"}},
            }
            for i in range(5)
        ]
        service = MailService(
            {"out": http_provider(outlook, outlook.OutlookProvider, srv)}
        )

        # Single-folder non-KQL paginated -> sends $count=true and returns exact total_count
        srv.requests.clear()
        res = service.dispatch("search_messages", {"account_id": "out", "limit": 2})
        assert len(res["messages"]) == 2
        assert res["next_cursor"] is not None
        assert res["total_count"] == 5
        assert res["total_estimate"] is None
        assert srv.requests[-1][2].get("$count") == ["true"]

        # KQL ($search) paginated -> omits $count=true, total_count is None
        srv.requests.clear()
        kql_paged = service.dispatch(
            "search_messages", {"account_id": "out", "text": "Invoice", "limit": 2}
        )
        assert kql_paged["next_cursor"] is not None
        assert kql_paged["total_count"] is None
        assert kql_paged["total_estimate"] is None
        assert "$count" not in srv.requests[-1][2]

        # KQL ($search) single-page exhausted -> exact total_count
        kql_all = service.dispatch(
            "search_messages", {"account_id": "out", "text": "Invoice", "limit": 10}
        )
        assert kql_all["next_cursor"] is None
        assert kql_all["total_count"] == 5
        assert kql_all["total_estimate"] is None

        # folder="all" paginated -> omits $count=true, total_count is None
        srv.requests.clear()
        all_paged = service.dispatch(
            "search_messages", {"account_id": "out", "folder": "all", "limit": 2}
        )
        assert all_paged["next_cursor"] is not None
        assert all_paged["total_count"] is None
        assert all_paged["total_estimate"] is None
        msg_reqs = [r for r in srv.requests if r[1] == "/v1.0/me/messages"]
        assert "$count" not in msg_reqs[-1][2]

        # folder="all" single-page exhausted (post-filtering Deleted Items) -> exact total_count
        srv.outlook_messages.append(
            {
                "id": "M_DEL",
                "subject": "Deleted",
                "parentFolderId": "F_DEL",
                "receivedDateTime": "2026-12-08T10:00:00Z",
                "isRead": True,
                "hasAttachments": False,
                "from": {"emailAddress": {"address": "a@example.test"}},
            }
        )
        all_done = service.dispatch(
            "search_messages", {"account_id": "out", "folder": "all", "limit": 10}
        )
        assert all_done["next_cursor"] is None
        assert all_done["total_count"] == 5
        assert all_done["total_estimate"] is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_gmail_search_estimate_and_single_page_exact_total():
    srv = _counts_http()
    try:
        srv.gmail_messages = [
            {
                "id": f"gm_{i}",
                "internalDate": "1796634000000",
                "sizeEstimate": 100,
                "labelIds": ["INBOX", "UNREAD"],
                "snippet": f"s{i}",
                "payload": {
                    "headers": [
                        {"name": "Subject", "value": f"Sub {i}"},
                        {"name": "From", "value": "a@example.test"},
                    ]
                },
            }
            for i in range(4)
        ]
        srv.gmail_estimate = 123
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, srv)})

        # Paginated -> total_count is None, total_estimate from resultSizeEstimate
        p1 = service.dispatch("search_messages", {"account_id": "gm", "limit": 2})
        assert p1["next_cursor"] is not None
        assert p1["total_count"] is None
        assert p1["total_estimate"] == 123

        # Page 2 (last page, cursor is not None) -> total_count remains None
        p2 = service.dispatch(
            "search_messages",
            {"account_id": "gm", "limit": 2, "cursor": p1["next_cursor"]},
        )
        assert p2["next_cursor"] is None
        assert p2["total_count"] is None
        assert p2["total_estimate"] == 123

        # Page 1 exhausted with no nextPageToken -> exact total_count + total_estimate
        one_page = service.dispatch(
            "search_messages", {"account_id": "gm", "limit": 10}
        )
        assert one_page["next_cursor"] is None
        assert one_page["total_count"] == 4
        assert one_page["total_estimate"] == 123
    finally:
        srv.shutdown()
        srv.server_close()


def test_imap_search_totals_single_folder_attachments_and_all_mail():
    list_lines = [
        ("INBOX", '(\\HasNoChildren) "/" "INBOX"'),
        ("Archive", '(\\HasNoChildren \\Archive) "/" "Archive"'),
    ]
    mailboxes = {
        "INBOX": {
            "validity": 10,
            "messages": {
                1: {"raw": _make_email("M1"), "has_att": False},
                2: {"raw": _make_email("M2"), "has_att": False},
                3: {"raw": _make_email("M3", ("a.pdf", b"%PDF")), "has_att": True},
                4: {"raw": _make_email("M4"), "has_att": False},
                5: {"raw": _make_email("M5", ("b.pdf", b"%PDF")), "has_att": True},
            },
        },
        "Archive": {
            "validity": 20,
            "messages": {
                10: {"raw": _make_email("A1"), "has_att": False},
                11: {"raw": _make_email("A2"), "has_att": False},
            },
        },
    }
    fake = _counts_imap(list_lines, mailboxes)
    provider = _imap_provider(fake, max_bodystructure_scan=2, max_all_workers=1)
    try:
        service = MailService({"pec": provider})

        # Single-folder without has_attachments, page 1 paginated -> exact total_count = 5
        p1 = service.dispatch("search_messages", {"account_id": "pec", "limit": 2})
        assert len(p1["messages"]) == 2
        assert p1["next_cursor"] is not None
        assert p1["total_count"] == 5
        assert p1["total_estimate"] is None

        # Page 2 -> total_count is None
        p2 = service.dispatch(
            "search_messages",
            {"account_id": "pec", "limit": 2, "cursor": p1["next_cursor"]},
        )
        assert p2["total_count"] is None

        # Single-folder with has_attachments hitting MAX_BODYSTRUCTURE_SCAN=2 -> total_count is None
        att_early = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "has_attachments": True,
                "limit": 5,
            },
        )
        assert att_early["next_cursor"] is not None
        assert att_early["total_count"] is None

        # folder="all" stopping early -> total_count is None and Archive is not examined
        fake.commands.clear()
        all_early = service.dispatch(
            "search_messages", {"account_id": "pec", "folder": "all", "limit": 2}
        )
        assert all_early["next_cursor"] is not None
        assert all_early["total_count"] is None
        assert not any("EXAMINE Archive" in cmd for cmd in fake.commands)

        # folder="all" exhausting all mailboxes on page 1 -> exact total_count = 7
        all_full = service.dispatch(
            "search_messages", {"account_id": "pec", "folder": "all", "limit": 20}
        )
        assert all_full["next_cursor"] is None
        assert all_full["total_count"] == 7
        assert all_full["total_estimate"] is None
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


# ---------------------------------------------------------------------------
# 3. Security guards: IMAP _CommandGuard & Gmail HttpTransport routes & MCP
# ---------------------------------------------------------------------------


def test_imap_command_guard_status_and_list_status_restrictions():
    fake = _counts_imap(
        [("INBOX", '(\\HasNoChildren) "/" "INBOX"')],
        {"INBOX": {"validity": 1, "messages": {}}},
        capabilities=("IMAP4rev1", "LIST-STATUS"),
        status_counts={"INBOX": (1, 2)},
    )
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")

        # Allowed: verified mailbox + exact (MESSAGES UNSEEN), and exact LIST-STATUS
        st, _ = conn.status("INBOX", "(MESSAGES UNSEEN)")
        assert st == "OK"
        st2, _ = conn._simple_command(
            "LIST", '""', "*", "RETURN", "(STATUS (MESSAGES UNSEEN))"
        )
        assert st2 == "OK"

        # Blocked: unverified mailbox, extra/different STATUS items, altered LIST-STATUS
        for action in (
            lambda c: c.status("Trash", "(MESSAGES UNSEEN)"),
            lambda c: c.status("INBOX", "(MESSAGES)"),
            lambda c: c.status("INBOX", "(UNSEEN)"),
            lambda c: c.status("INBOX", "(UNSEEN MESSAGES)"),
            lambda c: c.status("INBOX", "(MESSAGES UNSEEN RECENT)"),
            lambda c: c.status("INBOX", "(UIDNEXT)"),
            lambda c: c._simple_command(
                "LIST", '""', "*", "RETURN", "(STATUS (UIDNEXT))"
            ),
            lambda c: c._simple_command(
                "LIST", "INBOX", "*", "RETURN", "(STATUS (MESSAGES UNSEEN))"
            ),
        ):
            before = list(fake.commands)
            with pytest.raises((GatewayError, imaplib.IMAP4.error)) as caught:
                action(conn)
            if isinstance(caught.value, GatewayError):
                assert caught.value.code == "INTERNAL"
            assert fake.commands == before
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/gmail/v1/users/me/labels/Label_1"),
        ("PUT", "/gmail/v1/users/me/labels/Label_1"),
        ("PATCH", "/gmail/v1/users/me/labels/Label_1"),
        ("DELETE", "/gmail/v1/users/me/labels/Label_1"),
        ("GET", "/gmail/v1/users/me/labels/"),
        ("GET", "/gmail/v1/users/me/labels/..%2Fmessages"),
        ("GET", "/gmail/v1/users/me/labels/../messages"),
        ("GET", "/gmail/v1/users/me/labels/Label_1/messages"),
    ],
)
def test_gmail_http_guard_blocks_non_get_and_escaping_label_routes(method, path):
    srv = _counts_http()
    try:
        provider = http_provider(gmail, gmail.GmailProvider, srv)
        with pytest.raises(GatewayError) as caught:
            provider._http.request(method, path)
        assert caught.value.code == "INTERNAL"
        assert srv.requests == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_descriptions_document_counts_and_preserve_strict_schemas():
    by_name = {t["name"]: t for t in TOOLS}
    lf_desc = by_name["list_folders"]["description"]
    sm_desc = by_name["search_messages"]["description"]
    assert "unread_count" in lf_desc and "total_count" in lf_desc and "null" in lf_desc
    assert (
        "total_count" in sm_desc and "total_estimate" in sm_desc and "null" in sm_desc
    )
    assert by_name["list_folders"]["inputSchema"]["additionalProperties"] is False
    assert by_name["search_messages"]["inputSchema"]["additionalProperties"] is False
