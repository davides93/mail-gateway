"""Regression and benchmark tests for bounded concurrent IMAP folder='all' search and folder caching."""

import json
import re
import socketserver
import threading
import time
from email.message import EmailMessage

import pytest

from mailgw.errors import GatewayError
from mailgw.providers.base import Criteria
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider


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


_BS_PLAIN = '("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1 NIL NIL NIL)'
_BS_PDF = (
    '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 20 1)'
    '("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 100 NIL '
    '("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED")'
)


class _ConcurrentImapHandler(socketserver.StreamRequestHandler):
    disable_nagle_algorithm = True

    def send(self, line: str):
        self.wfile.write(line.encode("utf-8") + b"\r\n")

    def handle(self):
        srv = self.server
        with srv.lock:
            if (
                srv.max_connections is not None
                and srv.active_connections >= srv.max_connections
            ):
                srv.rejected_connections += 1
                self.send("* BYE too many simultaneous connections")
                return
            srv.active_connections += 1
            srv.peak_connections = max(srv.peak_connections, srv.active_connections)

        try:
            self.send("* OK concurrent-imap")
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
                with srv.lock:
                    srv.commands.append((selected, command))
                if srv.command_delay > 0:
                    time.sleep(srv.command_delay)
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "LOGIN":
                    with srv.lock:
                        refused = srv.accept_logins == 0
                        if refused:
                            srv.refused_logins += 1
                        elif srv.accept_logins is not None:
                            srv.accept_logins -= 1
                    if refused:
                        self.send(f"{tag} NO [AUTHENTICATIONFAILED] credenziali errate")
                        continue
                elif verb == "LIST":
                    with srv.lock:
                        lines = list(srv.list_lines)
                    for entry in lines:
                        self.send(f"* LIST {entry}")
                elif verb == "EXAMINE":
                    mb = command[len("EXAMINE ") :].strip()
                    if len(mb) >= 2 and mb[0] == mb[-1] == '"':
                        mb = mb[1:-1]
                    with srv.lock:
                        box = srv.mailboxes.get(mb)
                    if box is None:
                        self.send(f"{tag} NO unknown mailbox")
                        continue
                    selected = mb
                    self.send(f"* {len(box['messages'])} EXISTS")
                    self.send(f"* OK [UIDVALIDITY {box['validity']}] ok")
                elif command.startswith("UID SEARCH"):
                    with srv.lock:
                        box = srv.mailboxes[selected]
                        msgs = dict(box["messages"])
                    uids = sorted(msgs.keys())
                    if literal is not None:
                        needle = literal.decode("utf-8").lower()
                        uids = [
                            u
                            for u in uids
                            if needle
                            in _msg_raw(msgs[u]).decode("utf-8", "replace").lower()
                        ]
                    self.send("* SEARCH " + " ".join(str(u) for u in uids))
                elif command.startswith("UID FETCH"):
                    parts = command.split()
                    for seq, uid in enumerate((int(u) for u in parts[2].split(",")), 1):
                        with srv.lock:
                            entry = srv.mailboxes[selected]["messages"][uid]
                        raw = _msg_raw(entry)
                        bs = (
                            entry["bodystructure"]
                            if isinstance(entry, dict)
                            else _BS_PLAIN
                        )
                        internaldate = (
                            entry.get("internaldate", " 7-Dec-2026 10:00:00 +0100")
                            if isinstance(entry, dict)
                            else " 7-Dec-2026 10:00:00 +0100"
                        )
                        if "RFC822.SIZE" in command:
                            self.send(
                                f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                f'INTERNALDATE "{internaldate}" FLAGS (\\Seen))'
                            )
                        elif "BODYSTRUCTURE" in command:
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
        finally:
            with srv.lock:
                srv.active_connections -= 1


def _msg_raw(entry) -> bytes:
    return entry["raw"] if isinstance(entry, dict) else entry


def _concurrent_imap(
    list_lines: list[str],
    mailboxes: dict,
    *,
    command_delay: float = 0.0,
    max_connections: int | None = None,
):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _ConcurrentImapHandler)
    server.daemon_threads = True
    server.lock = threading.Lock()
    server.list_lines = list_lines
    server.mailboxes = mailboxes
    server.commands = []
    server.command_delay = command_delay
    server.max_connections = max_connections
    server.active_connections = 0
    server.peak_connections = 0
    server.rejected_connections = 0
    server.accept_logins = None  # quanti LOGIN accettare ancora (None: tutti)
    server.refused_logins = 0
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    return server


def _provider(srv, **kwargs) -> ImapPecProvider:
    ep = ("127.0.0.1", srv.server_address[1])
    return ImapPecProvider(
        "io@pec.example.test",
        *ep,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({ep}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        **kwargs,
    )


def test_empty_mailboxes_emit_zero_uid_search_commands():
    list_lines = [
        '(\\HasNoChildren) "/" "INBOX"',
        '(\\HasNoChildren \\Sent) "/" "Sent"',
        '(\\HasNoChildren \\Drafts) "/" "Bozze"',
        '(\\HasNoChildren) "/" "Archive"',
        '(\\HasNoChildren) "/" "EmptyFolder"',
    ]
    mailboxes = {
        "INBOX": {"validity": 10, "messages": {1: _make_email("Inbox hit")}},
        "Sent": {"validity": 20, "messages": {}},
        "Bozze": {"validity": 30, "messages": {}},
        "Archive": {"validity": 40, "messages": {2: _make_email("Archive hit")}},
        "EmptyFolder": {"validity": 50, "messages": {}},
    }
    srv = _concurrent_imap(list_lines, mailboxes)
    prov = _provider(srv)
    try:
        results, cursor = prov.search(Criteria(folder="all"), limit=10, cursor=None)
        assert [s.subject for s in results] == ["Inbox hit", "Archive hit"]
        assert cursor is None

        searched_mailboxes = {
            mb for mb, cmd in srv.commands if cmd.startswith("UID SEARCH")
        }
        assert searched_mailboxes == {"INBOX", "Archive"}
        assert "Sent" not in searched_mailboxes
        assert "Bozze" not in searched_mailboxes
        assert "EmptyFolder" not in searched_mailboxes

        # UIDVALIDITY mismatch on an empty cursor mailbox still raises CURSOR_EXPIRED
        stale_cursor = json.dumps({"m": "EmptyFolder", "v": "49", "u": None})
        with pytest.raises(GatewayError) as exc:
            prov.search(Criteria(folder="all"), limit=10, cursor=stale_cursor)
        assert exc.value.code == "CURSOR_EXPIRED"
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_folder_cache_single_list_across_cursor_pages_and_refresh_rules():
    now = [100.0]
    list_lines = [
        '(\\HasNoChildren) "/" "INBOX"',
        '(\\HasNoChildren \\Sent) "/" "Sent"',
        '(\\HasNoChildren \\Drafts) "/" "Bozze"',
        '(\\HasNoChildren) "/" "Archive"',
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
                5: _make_email("Archive 5"),
            },
        },
    }
    srv = _concurrent_imap(list_lines, mailboxes)
    prov = _provider(srv, clock=lambda: now[0], folder_cache_ttl=60.0)
    try:
        # Page 1 populates cache -> exactly 1 LIST
        p1, c1 = prov.search(Criteria(folder="all"), limit=2, cursor=None)
        assert [s.subject for s in p1] == ["Inbox 2", "Inbox 1"]
        assert c1 is not None
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 1

        # Page 2 within TTL -> still only 1 LIST total
        now[0] = 130.0
        p2, c2 = prov.search(Criteria(folder="all"), limit=2, cursor=c1)
        assert [s.subject for s in p2] == ["Archive 5"]
        assert c2 is None
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 1

        # list_folders always refreshes the cache
        prov.list_folders()
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 2

        # Cursor referencing a mailbox absent from cache refreshes once before CURSOR_EXPIRED
        missing_cursor = json.dumps({"m": "DeletedFolder", "v": "99", "u": None})
        with pytest.raises(GatewayError) as exc:
            prov.search(Criteria(folder="all"), limit=2, cursor=missing_cursor)
        assert exc.value.code == "CURSOR_EXPIRED"
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 3

        # Cursor referencing a newly added mailbox succeeds after the single cache refresh
        with srv.lock:
            srv.list_lines.append('(\\HasNoChildren) "/" "NewBox"')
            srv.mailboxes["NewBox"] = {
                "validity": 77,
                "messages": {3: _make_email("New msg")},
            }
        new_cursor = json.dumps({"m": "NewBox", "v": "77", "u": None})
        p3, c3 = prov.search(Criteria(folder="all"), limit=2, cursor=new_cursor)
        assert [s.subject for s in p3] == ["New msg"]
        assert c3 is None
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 4

        # Advancing clock past TTL triggers a fresh LIST
        now[0] = 200.0
        prov.search(Criteria(folder="all"), limit=2, cursor=None)
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 5
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_concurrent_search_matches_sequential_order_cursors_and_attachments():
    list_lines = [
        '(\\HasNoChildren) "/" "INBOX"',
        '(\\HasNoChildren \\Sent) "/" "Sent"',
        '(\\HasNoChildren \\Drafts) "/" "Bozze"',
        '(\\HasNoChildren) "/" "Clients/Alpha"',
        '(\\HasNoChildren) "/" "Clients/Beta"',
        '(\\HasNoChildren) "/" "Clients/Gamma"',
    ]
    mailboxes = {
        "INBOX": {
            "validity": 1,
            "messages": {
                1: {"raw": _make_email("Inbox plain 1"), "bodystructure": _BS_PLAIN},
                2: {
                    "raw": _make_email("Inbox pdf 2", attachment=("a.pdf", b"%PDF")),
                    "bodystructure": _BS_PDF,
                },
                3: {"raw": _make_email("Inbox plain 3"), "bodystructure": _BS_PLAIN},
            },
        },
        "Sent": {"validity": 2, "messages": {}},
        "Bozze": {
            "validity": 3,
            "messages": {
                4: {
                    "raw": _make_email("Draft pdf 4", attachment=("b.pdf", b"%PDF")),
                    "bodystructure": _BS_PDF,
                },
            },
        },
        "Clients/Alpha": {
            "validity": 4,
            "messages": {
                10: {"raw": _make_email("Alpha plain 10"), "bodystructure": _BS_PLAIN},
                11: {
                    "raw": _make_email("Alpha pdf 11", attachment=("c.pdf", b"%PDF")),
                    "bodystructure": _BS_PDF,
                },
            },
        },
        "Clients/Beta": {"validity": 5, "messages": {}},
        "Clients/Gamma": {
            "validity": 6,
            "messages": {
                20: {"raw": _make_email("Gamma plain 20"), "bodystructure": _BS_PLAIN},
                21: {
                    "raw": _make_email("Gamma pdf 21", attachment=("d.pdf", b"%PDF")),
                    "bodystructure": _BS_PDF,
                },
            },
        },
    }
    srv = _concurrent_imap(list_lines, mailboxes)
    seq_prov = _provider(srv, max_all_workers=1, max_bodystructure_scan=2)
    par_prov = _provider(srv, max_all_workers=4, max_bodystructure_scan=2)
    try:

        def drain(prov, criteria, limit):
            pages = []
            cursor = None
            while True:
                items, cursor = prov.search(criteria, limit=limit, cursor=cursor)
                pages.append(([s.subject for s in items], cursor))
                if cursor is None:
                    break
            return pages

        for criteria, limit in (
            (Criteria(folder="all"), 2),
            (Criteria(folder="all", order="asc"), 2),
            (Criteria(folder="all", has_attachments=True), 2),
            (Criteria(folder="all", has_attachments=True), 5),
        ):
            assert drain(par_prov, criteria, limit) == drain(
                seq_prov, criteria, limit
            ), (criteria, limit)

        # Verify CURSOR_EXPIRED parity on UIDVALIDITY change
        _, c1 = par_prov.search(Criteria(folder="all"), limit=2, cursor=None)
        assert c1 is not None
        with srv.lock:
            srv.mailboxes["INBOX"]["validity"] = 999
        for prov in (seq_prov, par_prov):
            with pytest.raises(GatewayError) as exc:
                prov.search(Criteria(folder="all"), limit=2, cursor=c1)
            assert exc.value.code == "CURSOR_EXPIRED"
    finally:
        seq_prov.close()
        par_prov.close()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("conn_cap", [2, 1])
def test_worker_failure_on_secondary_connections_degrades_gracefully(conn_cap):
    list_lines = ['(\\HasNoChildren) "/" "INBOX"'] + [
        f'(\\HasNoChildren) "/" "Folder/{i:02d}"' for i in range(12)
    ]
    mailboxes = {"INBOX": {"validity": 1, "messages": {1: _make_email("Inbox msg")}}}
    for i in range(12):
        mailboxes[f"Folder/{i:02d}"] = {
            "validity": i + 2,
            "messages": {10 + i: _make_email(f"Msg {i:02d}")} if i % 3 == 0 else {},
        }
    srv = _concurrent_imap(
        list_lines, mailboxes, command_delay=0.003, max_connections=conn_cap
    )
    prov = _provider(srv, max_all_workers=4, max_idle=4)
    try:
        # Warm cache first so all 4 workers attempt to run in batch 1
        prov.list_folders()
        results, cursor = prov.search(Criteria(folder="all"), limit=20, cursor=None)
        assert [s.subject for s in results] == [
            "Inbox msg",
            "Msg 00",
            "Msg 03",
            "Msg 06",
            "Msg 09",
        ]
        assert cursor is None
        assert srv.peak_connections <= conn_cap
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_search_all_deadline_returns_provider_unavailable():
    now = [0.0]

    def ticking_clock():
        # Advance clock on every check to trip deadline deterministically
        now[0] += 10.0
        return now[0]

    list_lines = ['(\\HasNoChildren) "/" "INBOX"'] + [
        f'(\\HasNoChildren) "/" "Folder/{i:02d}"' for i in range(10)
    ]
    mailboxes = {"INBOX": {"validity": 1, "messages": {}}}
    for i in range(10):
        mailboxes[f"Folder/{i:02d}"] = {
            "validity": i + 2,
            "messages": {1: _make_email(f"M {i}")},
        }

    srv = _concurrent_imap(list_lines, mailboxes)
    prov = _provider(srv, clock=ticking_clock, search_deadline=25.0)
    try:
        with pytest.raises(GatewayError) as exc:
            prov.search(Criteria(folder="all"), limit=20, cursor=None)
        assert exc.value.code == "PROVIDER_UNAVAILABLE"
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_benchmark_50_mailboxes_5ms_delay_speedup():
    list_lines = ['(\\HasNoChildren) "/" "INBOX"'] + [
        f'(\\HasNoChildren) "/" "Archive/{i:02d}"' for i in range(1, 50)
    ]
    mailboxes = {
        "INBOX": {"validity": 1, "messages": {1: _make_email("Ordinary invoice")}},
    }
    for i in range(1, 50):
        mailboxes[f"Archive/{i:02d}"] = {
            "validity": i + 1,
            "messages": {1: _make_email(f"Ordinary archive {i}")},
        }
    srv = _concurrent_imap(list_lines, mailboxes, command_delay=0.005)
    baseline = _provider(srv, max_all_workers=1, max_idle=1, folder_cache_ttl=0.0)
    optimized = _provider(srv, max_all_workers=4, max_idle=4, folder_cache_ttl=60.0)
    try:
        criteria = Criteria(folder="all", text="nonexistent-needle-xyz")
        t0 = time.perf_counter()
        res_base, cur_base = baseline.search(criteria, limit=20, cursor=None)
        baseline_elapsed = time.perf_counter() - t0

        t1 = time.perf_counter()
        res_opt, cur_opt = optimized.search(criteria, limit=20, cursor=None)
        optimized_elapsed = time.perf_counter() - t1

        assert res_base == [] and cur_base is None
        assert res_opt == [] and cur_opt is None
        speedup = baseline_elapsed / optimized_elapsed
        assert speedup >= 2.5, (
            f"Expected >= 2.5x speedup, got {speedup:.2f}x "
            f"(baseline={baseline_elapsed:.3f}s, optimized={optimized_elapsed:.3f}s)"
        )
    finally:
        baseline.close()
        optimized.close()
        srv.shutdown()
        srv.server_close()


def _six_folders(**kwargs):
    names = ["INBOX", "Archivio", "Clienti", "Fatture", "Progetti", "Vecchie"]
    list_lines = [f'(\\HasNoChildren) "/" "{name}"' for name in names]
    mailboxes = {
        name: {"validity": i + 1, "messages": {1: _make_email(f"in {name}")}}
        for i, name in enumerate(names)
    }
    return _concurrent_imap(list_lines, mailboxes, **kwargs)


def _remove_folder(srv, name: str) -> None:
    with srv.lock:
        del srv.mailboxes[name]
        srv.list_lines[:] = [line for line in srv.list_lines if f'"{name}"' not in line]


@pytest.mark.parametrize("has_attachments", [False, True])
@pytest.mark.parametrize("workers", [1, 4])
def test_folder_deleted_with_warm_cache_does_not_break_global_search(
    workers, has_attachments
):
    srv = _six_folders()
    for box in srv.mailboxes.values():
        box["messages"] = {1: {"raw": box["messages"][1], "bodystructure": _BS_PDF}}
    prov = _provider(srv, max_all_workers=workers)
    criteria = Criteria(folder="all", has_attachments=has_attachments)
    try:
        assert len(prov.search(criteria, limit=20, cursor=None).messages) == 6
        _remove_folder(srv, "Clienti")
        for _ in range(2):
            results, cursor = prov.search(criteria, limit=20, cursor=None)
            assert len(results) == 5 and cursor is None
        assert sum(1 for _, cmd in srv.commands if cmd.startswith("LIST ")) == 2
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


def test_cursor_on_folder_deleted_with_warm_cache_expires():
    srv = _six_folders()
    prov = _provider(srv)
    try:
        prov.list_folders()
        validity = str(srv.mailboxes["Clienti"]["validity"])
        _remove_folder(srv, "Clienti")
        cursor = json.dumps({"m": "Clienti", "v": validity, "u": None})
        with pytest.raises(GatewayError) as exc:
            prov.search(Criteria(folder="all"), limit=20, cursor=cursor)
        assert exc.value.code == "CURSOR_EXPIRED"
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("warm_folders", [False, True])
def test_rejected_password_costs_a_single_login(warm_folders):
    srv = _six_folders()
    prov = _provider(srv)
    try:
        if warm_folders:
            prov.search(Criteria(folder="all"), limit=20, cursor=None)
            with prov._pool_lock:
                prov._idle.clear()  # come dopo la scadenza delle connessioni inattive
        with srv.lock:
            srv.accept_logins = 0
        with pytest.raises(GatewayError) as exc:
            prov.search(Criteria(folder="all"), limit=20, cursor=None)
        assert exc.value.code == "AUTH_REQUIRED"
        assert srv.refused_logins == 1
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("already_connected", [False, True])
def test_login_refused_only_for_extra_connections_degrades_to_the_open_one(
    already_connected,
):
    srv = _six_folders(command_delay=0.003)
    prov = _provider(srv, max_all_workers=4)
    try:
        if already_connected:
            prov.list_folders()
        with srv.lock:
            srv.accept_logins = 0 if already_connected else 1
        results, cursor = prov.search(Criteria(folder="all"), limit=20, cursor=None)
        assert len(results) == 6 and cursor is None
        # con una connessione già aperta il primo rifiuto ferma gli altri tentativi
        assert (
            srv.refused_logins == 1
            if already_connected
            else 1 <= srv.refused_logins <= 3
        )
    finally:
        prov.close()
        srv.shutdown()
        srv.server_close()
