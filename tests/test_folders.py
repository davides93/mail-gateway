"""Test suite for read-only list_folders, custom folder search, and all-mail search."""

import base64
import imaplib
import json
import os
import re
import socketserver
import threading
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from conftest import http_provider
from mailgw.errors import GatewayError
from mailgw.gate import DEFAULT_MODES, Gate
from mailgw.history import History
from mailgw.providers import gmail, outlook
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
from mailgw.sanitize import NOTICE
from mailgw.service import ALL_TOOLS, MailService
from mailgw_proxy.mcp import TOOLS, McpProxy


def _make_email(
    subject: str,
    sender: str = "mittente@example.test",
    body: str = "corpo",
    attachment: tuple[str, bytes] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "io@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = f"<{abs(hash(subject))}@example.test>"
    msg.set_content(body)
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
# Rich fake HTTP server for Gmail and Outlook folder + all-mail tests
# ---------------------------------------------------------------------------


class _RichHttpHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status, body, kind="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        qs = parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self.server.requests.append((self.command, path, qs, body))

        if self.command == "POST":
            return self._reply(201, b'{"id":"draft_ok"}')

        # --- Gmail endpoints ---
        if path == "/gmail/v1/users/me/labels":
            return self._reply(
                200, json.dumps({"labels": self.server.gmail_labels}).encode()
            )
        if path == "/gmail/v1/users/me/messages":
            label_ids = qs.get("labelIds")
            if label_ids:
                want = label_ids[0]
                ids = [
                    mid
                    for mid, m in self.server.gmail_messages.items()
                    if want in m["labels"]
                    and "TRASH" not in m["labels"]
                    and "SPAM" not in m["labels"]
                ]
            else:
                ids = [
                    mid
                    for mid, m in self.server.gmail_messages.items()
                    if "TRASH" not in m["labels"] and "SPAM" not in m["labels"]
                ]
            return self._reply(
                200, json.dumps({"messages": [{"id": i} for i in ids]}).encode()
            )
        if path.startswith("/gmail/v1/users/me/messages/"):
            mid = path.rsplit("/", 1)[-1]
            msg = self.server.gmail_messages.get(mid)
            if not msg:
                return self._reply(404, b"{}")
            if qs.get("format") == ["raw"]:
                data = {
                    "raw": base64.urlsafe_b64encode(msg["raw"]).decode().rstrip("="),
                    "internalDate": "1796634000000",
                    "threadId": f"th_{mid}",
                }
            else:
                data = {
                    "id": mid,
                    "internalDate": "1796634000000",
                    "sizeEstimate": len(msg["raw"]),
                    "snippet": msg["subject"],
                    "payload": {
                        "headers": [
                            {"name": "Subject", "value": msg["subject"]},
                            {"name": "From", "value": msg["sender"]},
                            {"name": "To", "value": "io@example.test"},
                        ]
                    },
                }
            return self._reply(200, json.dumps(data).encode())

        # --- Outlook endpoints ---
        if path in (
            "/v1.0/me/mailFolders/deleteditems",
            "/v1.0/me/mailFolders/junkemail",
        ):
            folder_id = "F_DEL" if path.endswith("deleteditems") else "F_JUNK"
            return self._reply(200, json.dumps({"id": folder_id}).encode())
        if path == "/v1.0/me/mailFolders":
            return self._reply(
                200, json.dumps({"value": self.server.outlook_folders}).encode()
            )
        if path.startswith("/v1.0/me/mailFolders/") and path.endswith("/childFolders"):
            parent_id = path[len("/v1.0/me/mailFolders/") : -len("/childFolders")]
            children = self.server.outlook_children.get(parent_id, [])
            return self._reply(200, json.dumps({"value": children}).encode())
        if path.startswith("/v1.0/me/mailFolders/") and path.endswith("/messages"):
            folder_id = path[len("/v1.0/me/mailFolders/") : -len("/messages")]
            items = [
                m
                for m in self.server.outlook_messages.values()
                if m["folder_match"](folder_id)
            ]
            return self._reply(
                200, json.dumps({"value": [m["meta"] for m in items]}).encode()
            )
        if path == "/v1.0/me/messages":
            items = [m["meta"] for m in self.server.outlook_messages.values()]
            return self._reply(200, json.dumps({"value": items}).encode())
        if path.startswith("/v1.0/me/messages/") and path.endswith("/$value"):
            mid = path[len("/v1.0/me/messages/") : -len("/$value")]
            msg = self.server.outlook_messages.get(mid)
            if not msg:
                return self._reply(404, b"{}")
            return self._reply(200, msg["raw"], "message/rfc822")
        if path.startswith("/v1.0/me/messages/"):
            mid = path[len("/v1.0/me/messages/") :]
            msg = self.server.outlook_messages.get(mid)
            if not msg:
                return self._reply(404, b"{}")
            return self._reply(
                200,
                json.dumps(
                    {"receivedDateTime": msg["meta"]["receivedDateTime"]}
                ).encode(),
            )

        return self._reply(404, b"{}")

    do_GET = do_POST = do_DELETE = do_PATCH = _handle


def _rich_http():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RichHttpHandler)
    server.daemon_threads = True
    server.requests = []
    server.gmail_labels = []
    server.gmail_messages = {}
    server.outlook_folders = []
    server.outlook_children = {}
    server.outlook_messages = {}
    return _serve(server)


# ---------------------------------------------------------------------------
# Rich fake IMAP server with multiple mailboxes, LIST flags, and UIDVALIDITY
# ---------------------------------------------------------------------------


class _RichImapHandler(socketserver.StreamRequestHandler):
    def send(self, line: str):
        self.wfile.write(line.encode("utf-8") + b"\r\n")

    def handle(self):
        self.send("* OK rich-imap")
        selected = None
        while line := self.rfile.readline():
            text = line.decode("utf-8").rstrip("\r\n")
            literal = None
            if match := re.search(r" \{(\d+)\}$", text):
                self.send("+ ok")
                literal = self.rfile.read(int(match[1]))
                self.rfile.readline()
                text = text[: match.start()]
            tag, command = text.split(" ", 1)
            self.server.commands.append(command)
            verb = command.split()[0]
            if verb == "CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1")
            elif verb == "LIST":
                for entry in self.server.list_lines:
                    self.send(f"* LIST {entry}")
            elif verb == "EXAMINE":
                mb = command[len("EXAMINE ") :].strip()
                if len(mb) >= 2 and mb[0] == mb[-1] == '"':
                    mb = mb[1:-1]
                if mb not in self.server.mailboxes:
                    self.send(f"{tag} NO unknown mailbox")
                    continue
                selected = mb
                box = self.server.mailboxes[mb]
                self.send(f"* {len(box['messages'])} EXISTS")
                self.send(f"* OK [UIDVALIDITY {box['validity']}] ok")
            elif command.startswith("UID SEARCH"):
                box = self.server.mailboxes[selected]
                uids = sorted(box["messages"].keys())
                if literal is not None:
                    needle = literal.decode("utf-8").lower()
                    uids = [
                        u
                        for u in uids
                        if needle
                        in box["messages"][u].decode("utf-8", "replace").lower()
                    ]
                self.send("* SEARCH " + " ".join(str(u) for u in uids))
            elif command.startswith("UID FETCH"):
                parts = command.split()
                for seq, uid in enumerate((int(u) for u in parts[2].split(",")), 1):
                    raw = self.server.mailboxes[selected]["messages"][uid]
                    if "RFC822.SIZE" in command:
                        self.send(
                            f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                            'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                        )
                    elif "BODYSTRUCTURE" in command:
                        if b"Content-Disposition: attachment" in raw:
                            bs = (
                                '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
                                '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
                                '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
                            )
                        else:
                            bs = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
                        self.send(f"* {seq} FETCH (UID {uid} BODYSTRUCTURE {bs})")
                    else:
                        data = (
                            raw
                            if "BODY.PEEK[]" in command
                            else raw.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
                        )
                        self.wfile.write(
                            b"* %d FETCH (UID %d BODY[] {%d}\r\n"
                            % (seq, uid, len(data))
                            + data
                            + b")\r\n"
                        )
            elif verb == "LOGOUT":
                self.send("* BYE")
                self.send(f"{tag} OK")
                return
            self.send(f"{tag} OK done")


def _rich_imap(list_lines: list[str], mailboxes: dict):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _RichImapHandler)
    server.daemon_threads = True
    server.list_lines = list_lines
    server.mailboxes = mailboxes
    server.commands = []
    return _serve(server)


def _imap_provider(fake, **kwargs):
    ep = ("127.0.0.1", fake.server_address[1])
    return ImapPecProvider(
        "io@pec.example.test",
        *ep,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({ep}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1. Gmail list_folders, all-mail search, and custom label search
# ---------------------------------------------------------------------------


def test_gmail_list_folders_all_mail_and_custom_label():
    srv = _rich_http()
    try:
        srv.gmail_labels = [
            {"id": "INBOX", "name": "INBOX", "type": "system"},
            {"id": "SENT", "name": "SENT", "type": "system"},
            {"id": "DRAFT", "name": "DRAFT", "type": "system"},
            {"id": "TRASH", "name": "TRASH", "type": "system"},
            {"id": "SPAM", "name": "SPAM", "type": "system"},
            {"id": "Label_1", "name": "Receipts", "type": "user"},
            {"id": "Label_2", "name": "Receipts/2026\u202e\nEvil", "type": "user"},
        ]
        srv.gmail_messages = {
            "m_inbox": {
                "labels": {"INBOX"},
                "subject": "Inbox msg",
                "sender": "a@example.test",
                "raw": _make_email("Inbox msg", attachment=("doc.pdf", b"%PDF-1")),
            },
            "m_archived": {
                "labels": set(),
                "subject": "Archived invoice",
                "sender": "billing@example.test",
                "raw": _make_email(
                    "Archived invoice", attachment=("inv.pdf", b"%PDF-2")
                ),
            },
            "m_receipt": {
                "labels": {"Label_1"},
                "subject": "Receipt 42",
                "sender": "shop@example.test",
                "raw": _make_email("Receipt 42", attachment=("rec.pdf", b"%PDF-3")),
            },
            "m_trash": {
                "labels": {"TRASH"},
                "subject": "Deleted secret",
                "sender": "x@example.test",
                "raw": _make_email("Deleted secret"),
            },
            "m_spam": {
                "labels": {"SPAM"},
                "subject": "Spam offer",
                "sender": "y@example.test",
                "raw": _make_email("Spam offer"),
            },
        }
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, srv)})

        listed = service.dispatch("list_folders", {"account_id": "gm"})
        assert listed["truncated"] is False
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert "TRASH" not in by_name and "SPAM" not in by_name
        assert by_name["INBOX"]["role"] == "inbox"
        assert by_name["SENT"]["role"] == "sent"
        assert by_name["DRAFT"]["role"] == "drafts"
        assert by_name["Receipts"]["role"] == "custom"
        assert by_name["Receipts"]["folder_id"].startswith("f_")
        assert by_name["Receipts"]["untrusted_content"]["source"] == "email"
        assert by_name["Receipts"]["untrusted_content"]["notice"] == NOTICE
        # Nested label sanitization & parent_folder_id
        nested = by_name["Receipts/2026 Evil"]
        assert "\u202e" not in nested["untrusted_content"]["display_name"]
        assert nested["parent_folder_id"] == by_name["Receipts"]["folder_id"]

        # folder="all" finds archived & labeled mail, omits labelIds, excludes TRASH/SPAM
        srv.requests.clear()
        all_res = service.dispatch(
            "search_messages", {"account_id": "gm", "folder": "all"}
        )
        subjects = {m["untrusted_content"]["subject"] for m in all_res["messages"]}
        assert subjects == {"Inbox msg", "Archived invoice", "Receipt 42"}
        list_req = next(
            r for r in srv.requests if r[1] == "/gmail/v1/users/me/messages"
        )
        assert "labelIds" not in list_req[2]

        # Custom folder_id search + read_message, list_attachments, fetch_attachment, create_draft
        receipt_fid = by_name["Receipts"]["folder_id"]
        custom_res = service.dispatch(
            "search_messages", {"account_id": "gm", "folder": receipt_fid}
        )
        assert [m["untrusted_content"]["subject"] for m in custom_res["messages"]] == [
            "Receipt 42"
        ]
        mid = custom_res["messages"][0]["message_id"]

        read = service.dispatch("read_message", {"account_id": "gm", "message_id": mid})
        assert read["untrusted_content"]["subject"] == "Receipt 42"
        atts = service.dispatch(
            "list_attachments", {"account_id": "gm", "message_id": mid}
        )
        assert len(atts["attachments"]) == 1
        fetched = service.dispatch(
            "fetch_attachment",
            {
                "account_id": "gm",
                "message_id": mid,
                "attachment_id": atts["attachments"][0]["attachment_id"],
            },
        )
        assert fetched["filename"] == "rec.pdf"
        draft = service.dispatch(
            "create_draft",
            {
                "account_id": "gm",
                "to": ["shop@example.test"],
                "subject": "Re: Receipt 42",
                "body_text": "Grazie",
                "reply_to_message_id": mid,
            },
        )
        assert draft["draft_id"].startswith("d_")
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 2. Outlook list_folders (nested depth cap + 200 cap), all-mail, custom folder
# ---------------------------------------------------------------------------


def test_outlook_list_folders_all_mail_and_custom_folder():
    srv = _rich_http()
    try:
        srv.outlook_folders = [
            {
                "id": "F_INBOX",
                "displayName": "Inbox",
                "wellKnownName": "inbox",
                "childFolderCount": 0,
            },
            {
                "id": "F_ARCHIVE",
                "displayName": "Archive",
                "wellKnownName": "archive",
                "childFolderCount": 0,
            },
            {
                "id": "F_DEL",
                "displayName": "Deleted Items",
                "wellKnownName": "deleteditems",
                "childFolderCount": 1,
            },
            {
                "id": "F_JUNK",
                "displayName": "Junk Email",
                "wellKnownName": "junkemail",
                "childFolderCount": 0,
            },
            {"id": "F_CLIENTS", "displayName": "Clients", "childFolderCount": 1},
        ]
        srv.outlook_children = {
            "F_CLIENTS": [
                {"id": "F_ACME", "displayName": "Acme\u202e", "childFolderCount": 1}
            ],
            "F_ACME": [{"id": "F_D2", "displayName": "Depth2", "childFolderCount": 1}],
            "F_D2": [{"id": "F_D3", "displayName": "Depth3", "childFolderCount": 1}],
            # Depth 4 must NOT be traversed (max depth is 3)
            "F_D3": [
                {"id": "F_D4", "displayName": "Depth4TooDeep", "childFolderCount": 0}
            ],
            "F_DEL": [
                {
                    "id": "F_DEL_CHILD",
                    "displayName": "DeletedChild",
                    "childFolderCount": 0,
                }
            ],
        }
        srv.outlook_messages = {
            "OM_INBOX": {
                "folder_match": lambda fid: fid in ("inbox", "F_INBOX"),
                "meta": {
                    "id": "OM_INBOX",
                    "subject": "Inbox Outlook",
                    "parentFolderId": "F_INBOX",
                    "receivedDateTime": "2026-12-07T09:00:00Z",
                    "hasAttachments": False,
                    "from": {"emailAddress": {"address": "a@example.test"}},
                },
                "raw": _make_email("Inbox Outlook"),
            },
            "OM_ARCHIVE": {
                "folder_match": lambda fid: fid == "F_ARCHIVE",
                "meta": {
                    "id": "OM_ARCHIVE",
                    "subject": "Archived Outlook",
                    "parentFolderId": "F_ARCHIVE",
                    "receivedDateTime": "2026-12-07T08:00:00Z",
                    "hasAttachments": True,
                    "from": {"emailAddress": {"address": "b@example.test"}},
                },
                "raw": _make_email(
                    "Archived Outlook", attachment=("arch.pdf", b"%PDF-A")
                ),
            },
            "OM_ACME": {
                "folder_match": lambda fid: fid == "F_ACME",
                "meta": {
                    "id": "OM_ACME",
                    "subject": "Acme contract",
                    "parentFolderId": "F_ACME",
                    "receivedDateTime": "2026-12-07T07:00:00Z",
                    "hasAttachments": True,
                    "from": {"emailAddress": {"address": "c@example.test"}},
                },
                "raw": _make_email("Acme contract", attachment=("acme.pdf", b"%PDF-C")),
            },
            "OM_DELETED": {
                "folder_match": lambda fid: fid == "F_DEL",
                "meta": {
                    "id": "OM_DELETED",
                    "subject": "In Trash",
                    "parentFolderId": "F_DEL",
                    "receivedDateTime": "2026-12-07T06:00:00Z",
                    "hasAttachments": False,
                    "from": {"emailAddress": {"address": "d@example.test"}},
                },
                "raw": _make_email("In Trash"),
            },
            "OM_JUNK": {
                "folder_match": lambda fid: fid == "F_JUNK",
                "meta": {
                    "id": "OM_JUNK",
                    "subject": "In Junk",
                    "parentFolderId": "F_JUNK",
                    "receivedDateTime": "2026-12-07T05:00:00Z",
                    "hasAttachments": False,
                    "from": {"emailAddress": {"address": "e@example.test"}},
                },
                "raw": _make_email("In Junk"),
            },
        }
        service = MailService(
            {"out": http_provider(outlook, outlook.OutlookProvider, srv)}
        )

        listed = service.dispatch("list_folders", {"account_id": "out"})
        assert listed["truncated"] is True  # depth 4 was capped
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert set(by_name) == {
            "Inbox",
            "Archive",
            "Clients",
            "Acme",
            "Depth2",
            "Depth3",
        }
        assert "Deleted Items" not in by_name and "Junk Email" not in by_name
        assert "DeletedChild" not in by_name and "Depth4TooDeep" not in by_name
        assert by_name["Archive"]["role"] == "archive"
        assert by_name["Acme"]["parent_folder_id"] == by_name["Clients"]["folder_id"]

        # folder="all" queries /v1.0/me/messages and excludes Deleted Items & Junk Email
        srv.requests.clear()
        all_res = service.dispatch(
            "search_messages", {"account_id": "out", "folder": "all"}
        )
        subjects = {m["untrusted_content"]["subject"] for m in all_res["messages"]}
        assert subjects == {"Inbox Outlook", "Archived Outlook", "Acme contract"}
        assert any(r[1] == "/v1.0/me/messages" for r in srv.requests)

        # Custom folder_id search + full downstream operations
        acme_fid = by_name["Acme"]["folder_id"]
        custom_res = service.dispatch(
            "search_messages", {"account_id": "out", "folder": acme_fid}
        )
        assert [m["untrusted_content"]["subject"] for m in custom_res["messages"]] == [
            "Acme contract"
        ]
        mid = custom_res["messages"][0]["message_id"]
        read = service.dispatch(
            "read_message", {"account_id": "out", "message_id": mid}
        )
        assert read["untrusted_content"]["subject"] == "Acme contract"
        atts = service.dispatch(
            "list_attachments", {"account_id": "out", "message_id": mid}
        )
        fetched = service.dispatch(
            "fetch_attachment",
            {
                "account_id": "out",
                "message_id": mid,
                "attachment_id": atts["attachments"][0]["attachment_id"],
            },
        )
        assert fetched["filename"] == "acme.pdf"
        draft = service.dispatch(
            "create_draft",
            {
                "account_id": "out",
                "to": ["c@example.test"],
                "subject": "Re: Acme",
                "body_text": "Ok",
                "reply_to_message_id": mid,
            },
        )
        assert draft["draft_id"].startswith("d_")
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 3. IMAP/PEC list_folders, all-mail pagination + UIDVALIDITY, custom folder
# ---------------------------------------------------------------------------


def test_imap_list_folders_all_mail_pagination_and_uidvalidity():
    list_lines = [
        '(\\HasNoChildren) "/" "INBOX"',
        '(\\HasNoChildren \\Sent) "/" "Sent"',
        '(\\HasNoChildren \\Drafts) "/" "Bozze"',
        '(\\Noselect \\HasChildren) "/" "Clients"',
        '(\\HasNoChildren) "/" "Clients/Acme"',
        '(\\HasNoChildren \\Archive) "/" "Archive"',
        '(\\HasNoChildren \\Trash) "/" "Trash"',
        '(\\HasNoChildren \\Junk) "/" "Spam"',
    ]
    mailboxes = {
        "INBOX": {
            "validity": 10,
            "messages": {
                1: _make_email("Inbox 1"),
                2: _make_email("Inbox 2"),
            },
        },
        "Sent": {"validity": 20, "messages": {}},
        "Bozze": {"validity": 30, "messages": {}},
        "Archive": {
            "validity": 40,
            "messages": {
                10: _make_email("Archived PEC", attachment=("fattura.pdf", b"%PDF-P")),
            },
        },
        "Clients/Acme": {
            "validity": 50,
            "messages": {
                7: _make_email("Acme PEC", attachment=("contratto.pdf", b"%PDF-K")),
            },
        },
        "Trash": {"validity": 60, "messages": {99: _make_email("Trashed PEC")}},
        "Spam": {"validity": 70, "messages": {88: _make_email("Spam PEC")}},
    }
    fake = _rich_imap(list_lines, mailboxes)
    provider = _imap_provider(fake)
    try:
        service = MailService({"pec": provider})

        listed = service.dispatch("list_folders", {"account_id": "pec"})
        assert listed["truncated"] is False
        by_name = {f["untrusted_content"]["display_name"]: f for f in listed["folders"]}
        assert set(by_name) == {"INBOX", "Sent", "Bozze", "Clients/Acme", "Archive"}
        assert "Clients" not in by_name  # \Noselect excluded
        assert "Trash" not in by_name and "Spam" not in by_name
        assert by_name["INBOX"]["role"] == "inbox"
        assert by_name["Sent"]["role"] == "sent"
        assert by_name["Bozze"]["role"] == "drafts"
        assert by_name["Archive"]["role"] == "archive"
        assert by_name["Clients/Acme"]["role"] == "custom"

        # folder="all" with limit=2 paginates deterministically across mailboxes
        page1 = service.dispatch(
            "search_messages", {"account_id": "pec", "folder": "all", "limit": 2}
        )
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            "Inbox 2",
            "Inbox 1",
        ]
        assert page1["next_cursor"] is not None

        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "limit": 2,
                "cursor": page1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            "Archived PEC",
            "Acme PEC",
        ]
        assert page2["next_cursor"] is None

        # UIDVALIDITY change on cursor resume raises CURSOR_EXPIRED
        mailboxes["Archive"]["validity"] = 41
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "search_messages",
                {
                    "account_id": "pec",
                    "folder": "all",
                    "limit": 2,
                    "cursor": page1["next_cursor"],
                },
            )
        assert caught.value.code == "CURSOR_EXPIRED"

        # Custom folder search + read_message, list_attachments, fetch_attachment, create_draft
        acme_fid = by_name["Clients/Acme"]["folder_id"]
        custom = service.dispatch(
            "search_messages", {"account_id": "pec", "folder": acme_fid}
        )
        assert [m["untrusted_content"]["subject"] for m in custom["messages"]] == [
            "Acme PEC"
        ]
        mid = custom["messages"][0]["message_id"]
        read = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": mid}
        )
        assert read["untrusted_content"]["subject"] == "Acme PEC"
        atts = service.dispatch(
            "list_attachments", {"account_id": "pec", "message_id": mid}
        )
        fetched = service.dispatch(
            "fetch_attachment",
            {
                "account_id": "pec",
                "message_id": mid,
                "attachment_id": atts["attachments"][0]["attachment_id"],
            },
        )
        assert fetched["filename"] == "contratto.pdf"
        draft = service.dispatch(
            "create_draft",
            {
                "account_id": "pec",
                "to": ["a@example.test"],
                "subject": "Re: Acme PEC",
                "body_text": "Ricevuto",
                "reply_to_message_id": mid,
            },
        )
        assert draft["draft_id"].startswith("d_")
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def _scanned_uids(commands) -> int:
    """UID esaminati con BODYSTRUCTURE (un comando può chiederne più di uno)."""
    return sum(len(c.split()[2].split(",")) for c in commands if "BODYSTRUCTURE" in c)


def test_imap_all_mail_has_attachments_scan_budget_and_cursor_pagination():
    from mailgw.providers.base import Criteria

    list_lines = [
        '(\\HasNoChildren) "/" "INBOX"',
        '(\\HasNoChildren \\Sent) "/" "Sent"',
        '(\\HasNoChildren \\Drafts) "/" "Bozze"',
        '(\\HasNoChildren \\Archive) "/" "Archive"',
    ]
    mailboxes = {
        "INBOX": {
            "validity": 10,
            "messages": {
                1: _make_email("Inbox Plain 1"),
                2: _make_email("Inbox Att 2", attachment=("a.pdf", b"%PDF-a")),
                3: _make_email("Inbox Plain 3"),
            },
        },
        "Sent": {
            "validity": 20,
            "messages": {
                4: _make_email("Sent Att 4", attachment=("b.pdf", b"%PDF-b")),
                5: _make_email("Sent Plain 5"),
            },
        },
        "Bozze": {"validity": 30, "messages": {}},
        "Archive": {
            "validity": 40,
            "messages": {
                8: _make_email("Archive Att 8", attachment=("c.pdf", b"%PDF-c")),
            },
        },
    }
    fake = _rich_imap(list_lines, mailboxes)
    provider = _imap_provider(fake, max_bodystructure_scan=2)
    try:
        service = MailService({"pec": provider})

        # Page 1: scans INBOX UIDs 3, 2 (budget=2) -> finds Inbox Att 2, stops mid-INBOX
        fake.commands.clear()
        p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "has_attachments": True,
                "limit": 5,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == [
            "Inbox Att 2"
        ]
        assert p1["next_cursor"] is not None
        assert _scanned_uids(fake.commands) == 2

        # Page 2: finishes INBOX UID 1 (budget used=1), then scans Sent UID 5 (budget used=2)
        fake.commands.clear()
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
        assert p2["messages"] == []
        assert p2["next_cursor"] is not None
        assert _scanned_uids(fake.commands) == 2

        # Page 3: finishes Sent UID 4 (budget used=1), skips empty Bozze, scans Archive UID 8
        fake.commands.clear()
        p3 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "has_attachments": True,
                "limit": 5,
                "cursor": p2["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p3["messages"]] == [
            "Sent Att 4",
            "Archive Att 8",
        ]
        assert p3["next_cursor"] is None
        assert _scanned_uids(fake.commands) == 2

        # Mailbox-boundary exhaustion emits a JSON cursor with u=None for the next mailbox
        mailboxes["INBOX"]["messages"].pop(3)  # INBOX now has exactly 2 UIDs (2, 1)
        criteria = Criteria(folder="all", has_attachments=True)
        fake.commands.clear()
        res1, raw_cursor1 = provider.search(criteria, limit=5, cursor=None)
        assert [s.subject for s in res1] == ["Inbox Att 2"]
        assert raw_cursor1 is not None
        assert json.loads(raw_cursor1) == {"m": "Sent", "v": "20", "u": None}
        assert _scanned_uids(fake.commands) == 2

        fake.commands.clear()
        res2, raw_cursor2 = provider.search(criteria, limit=5, cursor=raw_cursor1)
        assert [s.subject for s in res2] == ["Sent Att 4"]
        assert raw_cursor2 is not None
        assert json.loads(raw_cursor2) == {"m": "Archive", "v": "40", "u": None}
        assert _scanned_uids(fake.commands) == 2

        res3, raw_cursor3 = provider.search(criteria, limit=5, cursor=raw_cursor2)
        assert [s.subject for s in res3] == ["Archive Att 8"]
        assert raw_cursor3 is None
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


# ---------------------------------------------------------------------------
# 4. 200-folder cap enforcement
# ---------------------------------------------------------------------------


def test_folder_cap_200_gmail():
    srv = _rich_http()
    try:
        srv.gmail_labels = [
            {"id": f"L_{i}", "name": f"Label {i}", "type": "user"} for i in range(250)
        ]
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, srv)})
        listed = service.dispatch("list_folders", {"account_id": "gm"})
        assert len(listed["folders"]) == 200
        assert listed["truncated"] is True
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 5. Cross-account binding & raw folder name rejection
# ---------------------------------------------------------------------------


def test_folder_id_binding_and_raw_folder_rejection():
    srv = _rich_http()
    try:
        srv.gmail_labels = [{"id": "Label_1", "name": "Receipts", "type": "user"}]
        p_a = http_provider(gmail, gmail.GmailProvider, srv)
        p_b = http_provider(gmail, gmail.GmailProvider, srv)
        service = MailService({"a": p_a, "b": p_b})

        fid_a = service.dispatch("list_folders", {"account_id": "a"})["folders"][0][
            "folder_id"
        ]
        srv.requests.clear()

        # Cross-account folder_id -> NOT_FOUND
        with pytest.raises(GatewayError) as caught:
            service.dispatch("search_messages", {"account_id": "b", "folder": fid_a})
        assert caught.value.code == "NOT_FOUND"

        # Unknown/expired f_<32hex> -> NOT_FOUND
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "search_messages", {"account_id": "a", "folder": "f_" + "0" * 32}
            )
        assert caught.value.code == "NOT_FOUND"

        # Raw folder names, paths, non-handles -> INVALID_ARGUMENT
        for bad in (
            "Trash",
            "SPAM",
            "INBOX",
            "Clients/Acme",
            "Receipts",
            "f_forged",
            "/v1.0/me/messages",
            "",
            123,
        ):
            with pytest.raises(GatewayError) as caught:
                service.dispatch("search_messages", {"account_id": "a", "folder": bad})
            assert caught.value.code == "INVALID_ARGUMENT", bad

        # Zero provider requests made for any rejected folder
        assert srv.requests == []
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. IMAP _CommandGuard & HTTP route guard security tests
# ---------------------------------------------------------------------------


def test_imap_command_guard_allows_only_list_star_and_verified_examine():
    fake = _rich_imap(
        ['(\\HasNoChildren) "/" "INBOX"', '(\\HasNoChildren) "/" "Archive"'],
        {
            "INBOX": {"validity": 1, "messages": {}},
            "Archive": {"validity": 2, "messages": {}},
        },
    )
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze", "Archive"})
        conn.login("a", "b")

        # Allowed: LIST "" "*" and EXAMINE on verified mailbox
        status, _ = conn.list('""', "*")
        assert status == "OK"
        status, _ = conn.select("Archive", readonly=True)
        assert status == "OK"

        # Blocked: non-matching LIST, EXAMINE on unverified/trash, and all mutating commands
        conn.state = "SELECTED"
        for action in (
            lambda c: c.list("INBOX", "*"),
            lambda c: c.list('""', "%"),
            lambda c: c.select("Trash", readonly=True),
            lambda c: c.select("INBOX", readonly=False),
            lambda c: c.create("NewFolder"),
            lambda c: c.delete("Archive"),
            lambda c: c.rename("Archive", "Other"),
            lambda c: c.store("1", "+FLAGS", "\\Deleted"),
            lambda c: c.copy("1", "Trash"),
            lambda c: c.uid("MOVE", "1", "Trash"),
            lambda c: c.expunge(),
            lambda c: c.append("Archive", None, None, b"x"),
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
    "module,method,path",
    [
        (gmail, "POST", "/gmail/v1/users/me/labels"),
        (gmail, "PATCH", "/gmail/v1/users/me/labels/Label_1"),
        (gmail, "DELETE", "/gmail/v1/users/me/labels/Label_1"),
        (outlook, "POST", "/v1.0/me/mailFolders"),
        (outlook, "PATCH", "/v1.0/me/mailFolders/F1"),
        (outlook, "DELETE", "/v1.0/me/mailFolders/F1"),
        (outlook, "POST", "/v1.0/me/mailFolders/F1/childFolders"),
        (outlook, "POST", "/v1.0/me/mailFolders/F1/move"),
        (outlook, "POST", "/v1.0/me/mailFolders/F1/messages"),
    ],
)
def test_http_guard_blocks_folder_mutations(module, method, path):
    srv = _rich_http()
    try:
        cls = module.__dict__.get("GmailProvider") or module.__dict__.get(
            "OutlookProvider"
        )
        provider = http_provider(module, cls, srv)
        with pytest.raises(GatewayError) as caught:
            provider._http.request(method, path)
        assert caught.value.code == "INTERNAL"
        assert srv.requests == []
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 7. Backward-compatible modes.json (6 tools) & get_capabilities / MCP schema
# ---------------------------------------------------------------------------


def test_legacy_six_tool_modes_json_loads_cleanly_and_respects_ceiling(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    legacy_six = {
        "modes": {
            "list_accounts": "free",
            "search_messages": "free",
            "read_message": "free",
            "list_attachments": "free",
            "save_attachment": "ask",
            "create_draft": "ask",
        }
    }
    modes_path = state / "modes.json"
    modes_path.write_text(json.dumps(legacy_six))
    os.chmod(modes_path, 0o600)

    service = MailService({})
    history = History(str(state / "history.sqlite3"))
    ceiling = [frozenset(ALL_TOOLS)]
    gate = Gate(
        service,
        lambda: (_ for _ in ()).throw(OSError("no keys")),
        history,
        state_dir=str(state),
        ceiling=lambda: ceiling[0],
    )
    assert gate.modes() == DEFAULT_MODES
    assert gate.modes()["list_folders"] == "free"
    assert "list_folders" in gate.dispatch("get_capabilities", {})["enabled_tools"]

    # Respects enabled_tools ceiling
    ceiling[0] = frozenset({"list_accounts", "search_messages"})
    assert gate.modes()["list_folders"] == "off"
    assert "list_folders" not in gate.dispatch("get_capabilities", {})["enabled_tools"]


def test_mcp_schema_and_precheck_for_list_folders():
    by_name = {t["name"]: t for t in TOOLS}
    assert "list_folders" in by_name
    schema = by_name["list_folders"]["inputSchema"]
    assert schema["additionalProperties"] is False
    assert schema["required"] == []
    assert list(schema["properties"]) == ["account_id"]
    assert (
        "enum" not in by_name["search_messages"]["inputSchema"]["properties"]["folder"]
    )

    # Proxy rejects extra fields on list_folders
    class DummyClient:
        def call(self, op, params):
            if op == "get_capabilities":
                return {"enabled_tools": list(ALL_TOOLS)}
            return {"folders": [], "truncated": False}

    proxy = McpProxy(DummyClient(), None)
    resp = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "list_folders",
                "arguments": {"account_id": "gm", "extra": 1},
            },
        }
    )
    assert resp["result"]["isError"] is True
    assert (
        json.loads(resp["result"]["content"][0]["text"])["code"] == "INVALID_ARGUMENT"
    )

    # MailService.precheck handles list_folders without error
    srv = _rich_http()
    try:
        service = MailService({"gm": http_provider(gmail, gmail.GmailProvider, srv)})
        ctx = service.precheck("list_folders", {"account_id": "gm"})
        assert ctx == {"account_address": "io@example.test"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_precheck_search_messages_includes_sanitized_custom_folder_name_without_network():
    from mailgw.providers.base import Folder
    from mailgw.service import MAX_SHOWN

    list_calls = 0

    class StubProvider:
        kind = "gmail"
        address = "io@example.test"

        def list_folders(self):
            nonlocal list_calls
            list_calls += 1
            return (
                [
                    Folder(
                        native_id="Label_1",
                        display_name="Fatture\r\n\u202e2026",
                        role="custom",
                    ),
                    Folder(
                        native_id="Label_long",
                        display_name="X" * (MAX_SHOWN + 50),
                        role="custom",
                    ),
                ],
                False,
            )

    service = MailService({"gm": StubProvider()})
    listed = service.dispatch("list_folders", {"account_id": "gm"})
    assert list_calls == 1
    fid_sanitized = listed["folders"][0]["folder_id"]
    fid_long = listed["folders"][1]["folder_id"]

    # Built-in roles and omitted folder omit folder_display_name
    assert service.precheck("search_messages", {"account_id": "gm"}) == {
        "account_address": "io@example.test",
    }
    for role in ("inbox", "sent", "drafts", "all"):
        assert service.precheck(
            "search_messages", {"account_id": "gm", "folder": role}
        ) == {
            "account_address": "io@example.test",
        }

    # Custom folder handle includes sanitized display name without extra list_folders calls
    ctx = service.precheck(
        "search_messages", {"account_id": "gm", "folder": fid_sanitized}
    )
    assert ctx == {
        "account_address": "io@example.test",
        "folder_display_name": "Fatture 2026",
    }
    assert list_calls == 1

    # Display name is truncated to MAX_SHOWN
    ctx_long = service.precheck(
        "search_messages", {"account_id": "gm", "folder": fid_long}
    )
    assert ctx_long["folder_display_name"] == "X" * MAX_SHOWN
    assert len(ctx_long["folder_display_name"]) == MAX_SHOWN

    # Safe fallback to empty string if a handle exists in _handles without a cached name
    orphan_fid = service._handles.issue("f", "gm", "Label_orphan")
    assert service.precheck(
        "search_messages", {"account_id": "gm", "folder": orphan_fid}
    ) == {
        "account_address": "io@example.test",
        "folder_display_name": "",
    }
    assert list_calls == 1

    # Unknown custom folder handle still raises NOT_FOUND
    with pytest.raises(GatewayError) as exc:
        service.precheck(
            "search_messages", {"account_id": "gm", "folder": "f_" + "0" * 32}
        )
    assert exc.value.code == "NOT_FOUND"
