"""Tests for chunked multi-UID metadata batching with early stop in ImapPecProvider."""

import imaplib
import re
import socketserver
import threading
from email.message import EmailMessage

import pytest

from fakes import fake_imap
from mailgw.errors import GatewayError
from mailgw.providers.imap_pec import (
    FETCH_BODYSTRUCTURE,
    FETCH_FULL,
    FETCH_HEADERS,
    FETCH_META,
    META_BATCH_SIZE,
    GuardedIMAP4,
    ImapPecProvider,
)
from mailgw.service import MailService


def _serve(server):
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    return server


def _raw_email(
    subject: str, sender: str = "sender@example.test", body: str = "ciao"
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "io@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Wed, 16 Dec 2026 10:00:00 +0000"
    msg.set_content(body)
    return msg.as_bytes()


def _attached_email(subject: str, filename: str = "doc.pdf") -> bytes:
    msg = EmailMessage()
    msg["From"] = "billing@example.test"
    msg["To"] = "io@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Wed, 16 Dec 2026 10:00:00 +0000"
    msg.set_content("allegato")
    msg.add_attachment(
        b"%PDF-1.4", maintype="application", subtype="pdf", filename=filename
    )
    return msg.as_bytes()


_BS_PLAIN = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
_BS_PDF = (
    '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
    '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
    '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
)


def _batch_imap(
    mailboxes: dict[str, dict],
    list_lines: list[str] | None = None,
    *,
    reverse_fetch_order: bool = False,
    uid_last_in_fetch: bool = False,
    expunged_uids: set[int] | None = None,
    unsolicited_before: tuple[str, ...] = (),
    unsolicited_after: tuple[str, ...] = (),
):
    """Multi-mailbox fake IMAP server supporting multi-UID FETCH metadata batches.

    Each mailbox entry in `mailboxes` has:
      - validity: int
      - messages: dict[int, dict] with keys: date, raw, flags (optional), bodystructure (optional)
      - search_uids (optional): list[int] returned by UID SEARCH (allows simulating expunged UIDs)
    """
    expunged = expunged_uids or set()

    class Handler(socketserver.StreamRequestHandler):
        def send(self, line: str):
            self.wfile.write(line.encode("utf-8") + b"\r\n")

        def handle(self):
            self.send("* OK batch-imap")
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
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "LIST":
                    for entry in self.server.list_lines:
                        self.send(f"* LIST {entry}")
                elif verb == "EXAMINE":
                    mb = command[len("EXAMINE ") :].strip().strip('"')
                    if mb not in mailboxes:
                        self.send(f"{tag} NO unknown mailbox")
                        continue
                    selected = mb
                    box = mailboxes[mb]
                    self.send(f"* {len(box['messages'])} EXISTS")
                    self.send(f"* OK [UIDVALIDITY {box['validity']}] ok")
                elif command.startswith("UID SEARCH"):
                    box = mailboxes[selected]
                    uids = sorted(box.get("search_uids", box["messages"].keys()))
                    if bound := re.search(r"\bUID 1:(\d+)\b", command):
                        hi = int(bound[1])
                        uids = [u for u in uids if u <= hi]
                    self.send(
                        "* SEARCH " + " ".join(str(u) for u in uids)
                        if uids
                        else "* SEARCH"
                    )
                elif command.startswith("UID FETCH"):
                    parts = command.split()
                    box = mailboxes[selected]
                    if "RFC822.SIZE" in command:
                        req_uids = [int(u) for u in parts[2].split(",")]
                        if reverse_fetch_order:
                            req_uids = list(reversed(req_uids))
                        for line in unsolicited_before:
                            self.send(line)
                        for seq, uid in enumerate(req_uids, 1):
                            if uid in expunged or uid not in box["messages"]:
                                continue
                            msg = box["messages"][uid]
                            raw = msg["raw"]
                            size = msg.get("size", len(raw))
                            date = msg["date"]
                            flags = " ".join(msg.get("flags", ()))
                            if uid_last_in_fetch:
                                self.send(
                                    f"* {seq} FETCH (RFC822.SIZE {size} FLAGS ({flags}) "
                                    f'INTERNALDATE "{date}" UID {uid})'
                                )
                            else:
                                self.send(
                                    f"* {seq} FETCH (UID {uid} RFC822.SIZE {size} "
                                    f'INTERNALDATE "{date}" FLAGS ({flags}))'
                                )
                        for line in unsolicited_after:
                            self.send(line)
                    elif "BODYSTRUCTURE" in command:
                        for seq, uid in enumerate(
                            (int(u) for u in parts[2].split(",")), 1
                        ):
                            msg = box["messages"].get(uid)
                            if msg is None or uid in expunged:
                                continue
                            bs = msg.get("bodystructure", _BS_PLAIN)
                            self.send(f"* {seq} FETCH (UID {uid} BODYSTRUCTURE {bs})")
                    else:
                        for seq, uid in enumerate(
                            (int(u) for u in parts[2].split(",")), 1
                        ):
                            msg = box["messages"].get(uid)
                            if msg is None or uid in expunged:
                                continue
                            raw = msg["raw"]
                            if "BODYSTRUCTURE" in command:
                                bs = msg.get("bodystructure", _BS_PLAIN)
                                self.send(
                                    f"* {seq} FETCH (UID {uid} BODYSTRUCTURE {bs})"
                                )
                            else:
                                data = (
                                    raw
                                    if "BODY.PEEK[]" in command
                                    else raw.replace(b"\r\n", b"\n").split(b"\n\n", 1)[
                                        0
                                    ]
                                    + b"\n\n"
                                )
                                self.wfile.write(
                                    f"* {seq} FETCH (UID {uid} BODY[] {{{len(data)}}}\r\n".encode(
                                        "ascii"
                                    )
                                    + data
                                    + b")\r\n"
                                )
                elif verb == "LOGOUT":
                    self.send("* BYE")
                    self.send(f"{tag} OK")
                    return
                self.send(f"{tag} OK done")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.commands = []
    server.list_lines = (
        list_lines
        if list_lines is not None
        else [
            '() "/" "INBOX"',
            '(\\Sent) "/" "Sent"',
            '(\\Drafts) "/" "Bozze"',
        ]
    )
    return _serve(server)


def _provider(srv, max_bodystructure_scan: int = 200) -> ImapPecProvider:
    ep = ("127.0.0.1", srv.server_address[1])
    return ImapPecProvider(
        "io@pec.example.test",
        *ep,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({ep}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        max_bodystructure_scan=max_bodystructure_scan,
    )


def _meta_fetch_commands(commands: list[str]) -> list[str]:
    return [c for c in commands if c.startswith("UID FETCH") and "RFC822.SIZE" in c]


# ---------------------------------------------------------------------------
# 1. _CommandGuard tests for bounded multi-UID FETCH
# ---------------------------------------------------------------------------


def test_command_guard_allows_bounded_meta_uid_sets_and_blocks_unsafe_sets():
    fake = fake_imap(
        messages={
            i: {
                "raw": _raw_email(f"m{i}"),
                "date": "16-Dec-2026 10:00:00 +0000",
                "flags": (),
            }
            for i in range(1, META_BATCH_SIZE + 5)
        }
    )
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.select("INBOX", readonly=True)

        # Allowed: single UID and comma-separated positive ints up to META_BATCH_SIZE (50).
        # Lo stesso limite vale per metadati, strutture e corpi, letti a lotti per pagina.
        items = (FETCH_META, FETCH_BODYSTRUCTURE, FETCH_HEADERS, FETCH_FULL)
        for item in items:
            for uid_set in (
                "1",
                "1,2,3",
                ",".join(str(i) for i in range(1, META_BATCH_SIZE + 1)),
            ):
                status, _ = conn.uid("FETCH", uid_set, item)
                assert status == "OK"

        # Blocked for every item: >50 UIDs, ranges, wildcards, whitespace, 0, leading 0, malformed
        sent = list(fake.commands)
        oversized = ",".join(str(i) for i in range(1, META_BATCH_SIZE + 2))
        bad_uid_sets = [
            oversized,
            "",
            "0",
            "1,0",
            "01",
            "1,02",
            "1,",
            ",1",
            "1,,2",
            "1, 2",
            " 1",
            "1 ",
            "1:5",
            "1:*",
            "*",
            "1,*",
            "1,2:4",
            "1,abc",
            "²",
        ]
        for item in items:
            for bad in bad_uid_sets:
                with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                    conn.uid("FETCH", bad, item)
        for bad in ("1:2", "*", "0"):
            with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                conn.uid("FETCH", bad, FETCH_BODYSTRUCTURE)

        # Verify no blocked command was ever sent over the wire
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


# ---------------------------------------------------------------------------
# 2. Regression: single-folder date-bounded search over 200 candidates
# ---------------------------------------------------------------------------


def test_single_folder_date_bounded_200_candidates_issues_at_most_4_meta_fetches():
    # 200 candidates: UIDs 1..185 are out of range (before window),
    # UIDs 186..200 are in range (15 messages).
    # In desc order, first chunk (200..151) contains all 15 in-range messages,
    # so limit=10 stops after 1 chunk!
    # Also test a worst-case where matches are near the tail (UIDs 1..15 in range,
    # 16..200 out of range) -> scans 4 chunks (200 / 50 = 4) and no more.
    messages_tail = {}
    for uid in range(1, 201):
        in_win = uid <= 15
        date = "16-Dec-2026 10:30:00 +0000" if in_win else "15-Dec-2026 08:00:00 +0000"
        messages_tail[uid] = {
            "date": date,
            "raw": _raw_email(f"Msg {uid}"),
            "flags": (),
        }

    srv = _batch_imap({"INBOX": {"validity": 77, "messages": messages_tail}})
    prov = _provider(srv)
    try:
        service = MailService({"pec": prov})

        # Sub-day after bound over 200 candidates (worst-case matches at tail)
        srv.commands.clear()
        page1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "limit": 10,
                "order": "desc",
            },
        )
        meta_cmds = _meta_fetch_commands(srv.commands)
        assert len(meta_cmds) <= 4, f"Expected <= 4 meta fetches, got {len(meta_cmds)}"
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            f"Msg {u}" for u in range(15, 5, -1)
        ]
        assert page1["next_cursor"] is not None

        # Follow cursor to page 2
        srv.commands.clear()
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "limit": 10,
                "order": "desc",
                "cursor": page1["next_cursor"],
            },
        )
        assert len(_meta_fetch_commands(srv.commands)) == 1
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            f"Msg {u}" for u in range(5, 0, -1)
        ]
        assert page2["next_cursor"] is None

        # Plain YYYY-MM-DD bound over 200 candidates in asc order:
        # First chunk (1..50) has all 15 matches -> early stop after 1 meta fetch!
        srv.commands.clear()
        asc_page = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16",
                "before": "2026-12-17",
                "limit": 10,
                "order": "asc",
            },
        )
        asc_meta_cmds = _meta_fetch_commands(srv.commands)
        assert len(asc_meta_cmds) == 1
        assert [m["untrusted_content"]["subject"] for m in asc_page["messages"]] == [
            f"Msg {u}" for u in range(1, 11)
        ]
        assert asc_page["next_cursor"] is not None
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 3. Regression: folder="all" cursor probing stops on first matching chunk
# ---------------------------------------------------------------------------


def test_search_all_date_bounded_cursor_probe_stops_on_first_matching_chunk():
    # INBOX has 10 in-range messages (fills limit=10 exactly, no extra in INBOX).
    # Sent has 200 candidates where UIDs 190..200 are in range (first chunk in desc order).
    # Archive has 50 in-range candidates (should never be examined/fetched for page 1).
    inbox_msgs = {
        uid: {
            "date": "16-Dec-2026 10:00:00 +0000",
            "raw": _raw_email(f"Inbox {uid}"),
            "flags": (),
        }
        for uid in range(1, 11)
    }
    sent_msgs = {
        uid: {
            "date": "16-Dec-2026 10:00:00 +0000"
            if uid >= 190
            else "14-Dec-2026 08:00:00 +0000",
            "raw": _raw_email(f"Sent {uid}"),
            "flags": (),
        }
        for uid in range(1, 201)
    }
    archive_msgs = {
        uid: {
            "date": "16-Dec-2026 10:00:00 +0000",
            "raw": _raw_email(f"Archive {uid}"),
            "flags": (),
        }
        for uid in range(1, 51)
    }
    srv = _batch_imap(
        {
            "INBOX": {"validity": 10, "messages": inbox_msgs},
            "Sent": {"validity": 20, "messages": sent_msgs},
            "Bozze": {"validity": 30, "messages": {}},
            "Archive": {"validity": 40, "messages": archive_msgs},
        },
        list_lines=[
            '() "/" "INBOX"',
            '(\\Sent) "/" "Sent"',
            '(\\Drafts) "/" "Bozze"',
            '() "/" "Archive"',
        ],
    )
    prov = _provider(srv)
    try:
        service = MailService({"pec": prov})
        srv.commands.clear()
        page1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "limit": 10,
                "order": "desc",
            },
        )
        meta_cmds = _meta_fetch_commands(srv.commands)
        # 1 meta fetch for INBOX (10 UIDs) + 1 meta fetch for Sent first chunk (50 UIDs) = 2
        assert len(meta_cmds) <= 5, f"Expected <= 5 meta fetches, got {len(meta_cmds)}"
        assert len(meta_cmds) == 2
        assert len(page1["messages"]) == 10
        assert page1["next_cursor"] is not None

        # Resuming with cursor starts directly at Sent and returns Sent matches
        srv.commands.clear()
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "limit": 5,
                "order": "desc",
                "cursor": page1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            f"Sent {u}" for u in range(200, 195, -1)
        ]
        assert page2["next_cursor"] is not None
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 4. Out-of-order FETCH responses and arbitrary item order inside FETCH (...)
# ---------------------------------------------------------------------------


def test_out_of_order_fetch_responses_and_uid_token_placement():
    messages = {
        10: {
            "date": "16-Dec-2026 09:00:00 +0000",
            "raw": _raw_email("M10"),
            "flags": ("\\Seen",),
        },
        20: {
            "date": "16-Dec-2026 10:00:00 +0000",
            "raw": _raw_email("M20"),
            "flags": (),
        },
        30: {
            "date": "16-Dec-2026 11:00:00 +0000",
            "raw": _raw_email("M30"),
            "flags": ("\\Seen",),
        },
        40: {
            "date": "15-Dec-2026 08:00:00 +0000",
            "raw": _raw_email("Out"),
            "flags": (),
        },
    }
    srv = _batch_imap(
        {"INBOX": {"validity": 55, "messages": messages}},
        reverse_fetch_order=True,
        uid_last_in_fetch=True,
    )
    prov = _provider(srv)
    try:
        service = MailService({"pec": prov})
        res_desc = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T08:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "order": "desc",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_desc["messages"]] == [
            "M30",
            "M20",
            "M10",
        ]
        assert [m["is_unread"] for m in res_desc["messages"]] == [False, True, False]

        res_asc = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T08:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "order": "asc",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res_asc["messages"]] == [
            "M10",
            "M20",
            "M30",
        ]
        assert [m["is_unread"] for m in res_asc["messages"]] == [False, True, False]
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 5. Expunged / missing UIDs in a batch (partial and whole-chunk expunge)
# ---------------------------------------------------------------------------


def test_expunged_uids_in_batch_are_skipped_cleanly():
    # UID SEARCH returns 1..65; UIDs 16..65 (entire first desc chunk of 50!)
    # plus UID 12 (partial expunge in second chunk) were expunged before UID FETCH.
    messages = {
        uid: {
            "date": "16-Dec-2026 10:00:00 +0000",
            "raw": _raw_email(f"Alive {uid}"),
            "flags": (),
        }
        for uid in (10, 11, 13, 14)
    }
    expunged = set(range(16, 66)) | {12}
    srv = _batch_imap(
        {
            "INBOX": {
                "validity": 88,
                "messages": messages,
                "search_uids": list(range(10, 66)),
            }
        },
        expunged_uids=expunged,
    )
    prov = _provider(srv)
    try:
        service = MailService({"pec": prov})
        res = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16",
                "before": "2026-12-17",
                "order": "desc",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            "Alive 14",
            "Alive 13",
            "Alive 11",
            "Alive 10",
        ]
        assert res["next_cursor"] is None
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. Non-monotonic INTERNALDATE values (copied / appended messages)
# ---------------------------------------------------------------------------


def test_non_monotonic_internaldate_never_misses_out_of_order_messages():
    # UIDs 1..120:
    # - UID 120 has OLD internaldate (copied from archive -> out of range)
    # - UID 80 has IN-RANGE internaldate
    # - UID 40 has OLD internaldate
    # - UID 5 has IN-RANGE internaldate (appended with newer timestamp)
    messages = {}
    for uid in range(1, 121):
        if uid in (80, 5):
            date = "16-Dec-2026 10:30:00 +0000"
        elif uid > 80:
            date = "15-Dec-2026 07:00:00 +0000"  # older than window despite higher UID
        else:
            date = "17-Dec-2026 23:00:00 +0000"  # newer than window despite lower UID
        messages[uid] = {"date": date, "raw": _raw_email(f"UID {uid}"), "flags": ()}

    srv = _batch_imap({"INBOX": {"validity": 66, "messages": messages}})
    prov = _provider(srv)
    try:
        service = MailService({"pec": prov})
        res = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "order": "desc",
                "limit": 10,
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            "UID 80",
            "UID 5",
        ]
        assert res["next_cursor"] is None
        assert len(_meta_fetch_commands(srv.commands)) == 3  # ceil(120 / 50)
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 7. has_attachments with date bounds respects scan budget and batches metadata
# ---------------------------------------------------------------------------


def test_has_attachments_with_date_bounds_batches_meta_and_respects_scan_budget():
    # 120 candidates in INBOX:
    # - UIDs 1..120: only UIDs 115, 65, 10 are in range AND have attachments;
    #   UID 118 is in range without attachment; UID 119 is out of range WITH attachment.
    messages = {}
    for uid in range(1, 121):
        in_win = uid in (118, 115, 65, 10)
        has_att = uid in (119, 115, 65, 10)
        messages[uid] = {
            "date": "16-Dec-2026 10:30:00 +0000"
            if in_win
            else "15-Dec-2026 08:00:00 +0000",
            "raw": _attached_email(f"Att {uid}")
            if has_att
            else _raw_email(f"Plain {uid}"),
            "flags": (),
            "bodystructure": _BS_PDF if has_att else _BS_PLAIN,
        }

    srv = _batch_imap({"INBOX": {"validity": 44, "messages": messages}})
    # Cap scan budget to 60 so first page scans 120..61 (in 2 batches: 50 + 10) and emits cursor
    prov = _provider(srv, max_bodystructure_scan=60)
    try:
        service = MailService({"pec": prov})
        srv.commands.clear()
        p1 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "has_attachments": True,
                "limit": 10,
                "order": "desc",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p1["messages"]] == [
            "Att 115",
            "Att 65",
        ]
        assert p1["next_cursor"] is not None
        meta_cmds = _meta_fetch_commands(srv.commands)
        assert len(meta_cmds) == 2  # 50 + 10 UIDs within scan_budget=60
        bs_cmds = [c for c in srv.commands if "BODYSTRUCTURE" in c]
        # BODYSTRUCTURE only checked for in-range UIDs, one command per chunk (not out-of-range 119!)
        assert [c.split()[2] for c in bs_cmds] == ["118,115", "65"]

        # Page 2 scans remaining 60..1 and finds Att 10
        srv.commands.clear()
        p2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "has_attachments": True,
                "limit": 10,
                "order": "desc",
                "cursor": p1["next_cursor"],
            },
        )
        assert [m["untrusted_content"]["subject"] for m in p2["messages"]] == ["Att 10"]
        assert p2["next_cursor"] is None
        assert len(_meta_fetch_commands(srv.commands)) == 2  # 50 + 10
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_search_all_has_attachments_with_date_bounds_batches_meta():
    inbox_msgs = {
        uid: {
            "date": "16-Dec-2026 10:30:00 +0000"
            if uid == 2
            else "15-Dec-2026 08:00:00 +0000",
            "raw": _attached_email(f"InboxAtt {uid}")
            if uid == 2
            else _raw_email(f"InboxPlain {uid}"),
            "flags": (),
            "bodystructure": _BS_PDF if uid == 2 else _BS_PLAIN,
        }
        for uid in range(1, 31)
    }
    sent_msgs = {
        uid: {
            "date": "16-Dec-2026 10:30:00 +0000"
            if uid == 5
            else "15-Dec-2026 08:00:00 +0000",
            "raw": _attached_email(f"SentAtt {uid}")
            if uid == 5
            else _raw_email(f"SentPlain {uid}"),
            "flags": (),
            "bodystructure": _BS_PDF if uid == 5 else _BS_PLAIN,
        }
        for uid in range(1, 31)
    }
    srv = _batch_imap(
        {
            "INBOX": {"validity": 10, "messages": inbox_msgs},
            "Sent": {"validity": 20, "messages": sent_msgs},
            "Bozze": {"validity": 30, "messages": {}},
        },
    )
    prov = _provider(srv, max_bodystructure_scan=200)
    try:
        service = MailService({"pec": prov})
        srv.commands.clear()
        res = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "folder": "all",
                "after": "2026-12-16T09:00:00Z",
                "before": "2026-12-16T12:00:00Z",
                "has_attachments": True,
                "limit": 10,
                "order": "desc",
            },
        )
        assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
            "InboxAtt 2",
            "SentAtt 5",
        ]
        assert res["next_cursor"] is None
        # 1 batch for INBOX (30 UIDs) + 1 batch for Sent (30 UIDs) = 2 meta fetches
        assert len(_meta_fetch_commands(srv.commands)) == 2
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 8. Unsolicited FLAGS-only updates (RFC 3501 7.4.2) mixed into a meta batch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("position", "unread"),
    [
        (
            "unsolicited_before",
            True,
        ),  # la riga richiesta arriva dopo: valgono i suoi flag
        (
            "unsolicited_after",
            False,
        ),  # aggiornamento piu' recente: valgono i nuovi flag
    ],
)
@pytest.mark.parametrize("has_attachments", [False, True])
@pytest.mark.parametrize("dated", [True, False])
def test_unsolicited_flags_update_keeps_message_and_received_date(
    position, unread, has_attachments, dated
):
    messages = {
        uid: {
            "date": "16-Dec-2026 10:00:00 +0000",
            "raw": _attached_email(f"M{uid}"),
            "flags": (),
            "bodystructure": _BS_PDF,
        }
        for uid in (1, 2, 3)
    }
    srv = _batch_imap(
        {"INBOX": {"validity": 9, "messages": messages}},
        **{
            position: ("* 2 FETCH (FLAGS (\\Seen) UID 2)", "* 1 FETCH (FLAGS (\\Seen))")
        },
    )
    prov = _provider(srv)
    try:
        args = {"account_id": "pec"}
        if dated:
            args |= {"after": "2026-12-16", "before": "2026-12-17"}
        if has_attachments:
            args["has_attachments"] = True
        res = MailService({"pec": prov}).dispatch("search_messages", args)
        found = res["messages"]
        assert [m["untrusted_content"]["subject"] for m in found] == ["M3", "M2", "M1"]
        assert all(m["received_at"] for m in found)
        assert [m["is_unread"] for m in found] == [True, unread, True]
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()
