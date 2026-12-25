import imaplib
import os
import socket
from email.message import EmailMessage

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap, hostile_email
from mailgw import config, mime
from mailgw.errors import ConfigError, GatewayError
from mailgw.limits import Window
from mailgw.peercred import peer_uid
from mailgw.providers import gmail, outlook
from mailgw.providers.base import Criteria
from mailgw.providers.http import HttpTransport
from mailgw.providers.imap_pec import (
    FETCH_BATCH_SIZE,
    FETCH_BODYSTRUCTURE,
    FETCH_FULL,
    FETCH_HEADERS,
    FETCH_META,
    GuardedIMAP4,
    ImapPecProvider,
)
from mailgw.server import UnixServer
from mailgw.service import MailService
from mailgw_proxy.attachments import AttachmentStore, safe_name


@pytest.mark.parametrize(
    "action",
    [
        lambda c: c.select("INBOX"),
        lambda c: c.store("1", "+FLAGS", "\\Deleted"),
        lambda c: c.expunge(),
        lambda c: c.copy("1", "Trash"),
        lambda c: c.delete("Bozze"),
        lambda c: c.rename("INBOX", "x"),
        lambda c: c.create("x"),
        lambda c: c.append("INBOX", None, None, b"x"),
        lambda c: c.uid("STORE", "5", "+FLAGS", "\\Seen"),
        lambda c: c.uid("MOVE", "5", "Trash"),
        lambda c: c.uid("FETCH", "5", "(BODY[])"),
        lambda c: c.uid("FETCH", "5", "(RFC822)"),
        lambda c: c.uid("FETCH", "1,2", "(BODY[])"),
        lambda c: c.uid("FETCH", "1,2", "(RFC822)"),
        lambda c: c.uid("FETCH", "1:50", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "1:*", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "*", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "1,", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", ",1", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "1,,2", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "1, 2", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", " 1", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "1,abc", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid("FETCH", "\u0662", "(RFC822.SIZE INTERNALDATE FLAGS)"),
        lambda c: c.uid(
            "FETCH",
            ",".join(str(i) for i in range(1, 52)),
            "(RFC822.SIZE INTERNALDATE FLAGS)",
        ),
        lambda c: c.uid("SEARCH", "SEEN"),
        lambda c: c.uid("SEARCH", "UNSEEN", "DELETED"),
        lambda c: c.uid("SEARCH", "ALL", "OR", "UNSEEN", "SEEN"),
    ],
)
def test_imap_guard_blocks_before_sending(action):
    fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.state = "SELECTED"  # supera i controlli di stato di imaplib
        sent = list(fake.commands)
        with pytest.raises((GatewayError, imaplib.IMAP4.error)):
            action(conn)
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


def test_imap_guard_bodystructure_batch_uid_set_rules():
    max_batch = ",".join(str(i) for i in range(1, FETCH_BATCH_SIZE + 1))
    oversized_batch = ",".join(str(i) for i in range(1, FETCH_BATCH_SIZE + 2))
    fake = fake_imap(b"", uids=tuple(range(1, FETCH_BATCH_SIZE + 1)))
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.state = "SELECTED"

        # Allowed: single positive UID and comma-separated batch up to FETCH_BATCH_SIZE, for all four items
        for uid_set, item in (
            ("5", FETCH_META),
            ("5", FETCH_HEADERS),
            ("5", FETCH_FULL),
            ("5", FETCH_BODYSTRUCTURE),
            ("1,2,3", FETCH_BODYSTRUCTURE),
            (max_batch, FETCH_BODYSTRUCTURE),
            ("1,2", FETCH_META),
            ("1,2", FETCH_HEADERS),
            ("1,2", FETCH_FULL),
        ):
            status, _ = conn.uid("FETCH", uid_set, item)
            assert status == "OK"

        # Blocked before sending: wildcards, ranges, leading zeros, zero, whitespace, empty segments, oversized batches,
        # for every fetch item.
        sent = list(fake.commands)
        for uid_set, item in (
            ("*", FETCH_BODYSTRUCTURE),
            ("1:*", FETCH_BODYSTRUCTURE),
            ("1,*", FETCH_BODYSTRUCTURE),
            ("1:5", FETCH_BODYSTRUCTURE),
            ("1,2:5", FETCH_BODYSTRUCTURE),
            (oversized_batch, FETCH_BODYSTRUCTURE),
            ("0", FETCH_BODYSTRUCTURE),
            ("01", FETCH_BODYSTRUCTURE),
            ("1,02", FETCH_BODYSTRUCTURE),
            ("1,0", FETCH_BODYSTRUCTURE),
            ("1, 2", FETCH_BODYSTRUCTURE),
            (" 1", FETCH_BODYSTRUCTURE),
            ("1,", FETCH_BODYSTRUCTURE),
            (",1", FETCH_BODYSTRUCTURE),
            ("1,,2", FETCH_BODYSTRUCTURE),
            ("", FETCH_BODYSTRUCTURE),
            ("1:2", FETCH_HEADERS),
            (oversized_batch, FETCH_FULL),
            ("01", FETCH_FULL),
        ):
            with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                conn.uid("FETCH", uid_set, item)
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "module,method,path",
    [
        (gmail, "POST", "/gmail/v1/users/me/messages/send"),
        (gmail, "POST", "/gmail/v1/users/me/drafts/send"),
        (gmail, "POST", "/gmail/v1/users/me/messages/1/trash"),
        (gmail, "POST", "/gmail/v1/users/me/messages/1/modify"),
        (gmail, "POST", "/v1.0/me/messages/1/createReplyAll"),
        (gmail, "DELETE", "/gmail/v1/users/me/messages/1"),
        (outlook, "POST", "/v1.0/me/sendMail"),
        (outlook, "POST", "/v1.0/me/messages/1/send"),
        (outlook, "POST", "/v1.0/me/messages/1/move"),
        (outlook, "POST", "/v1.0/me/messages/1/forward"),
        (outlook, "PATCH", "/v1.0/me/messages/1"),
        (outlook, "DELETE", "/v1.0/me/messages/1"),
    ],
)
def test_http_guard_blocks_before_sending(module, method, path):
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
        assert (
            caught.value.message == "chiamata API non consentita"
            and fake.requests == []
        )
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_create_reply_all_route_is_allowed_only_on_outlook():
    fake = fake_http()
    try:
        out_provider = http_provider(outlook, outlook.OutlookProvider, fake)
        out_provider._http.request(
            "POST", "/v1.0/me/messages/AAMk=1/createReplyAll", payload={"message": {}}
        )
        assert len(fake.requests) == 1
        assert fake.requests[0][:2] == (
            "POST",
            "/v1.0/me/messages/AAMk=1/createReplyAll",
        )
    finally:
        fake.shutdown()
        fake.server_close()


def test_redirects_are_not_followed():
    fake = fake_http()
    port = fake.server_address[1]
    try:
        transport = HttpTransport(
            f"http://127.0.0.1:{port}",
            frozenset({("127.0.0.1", port)}),
            (("GET", "/redirect-me"),),
            lambda: "t",
            allow_loopback_http=True,
        )
        with pytest.raises(GatewayError):
            transport.request("GET", "/redirect-me")
        assert len(fake.requests) == 1
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "url,loopback",
    [
        ("https://evil.example", False),
        ("http://gmail.googleapis.com", True),
        ("https://gmail.googleapis.com:8443", False),
        ("https://user@gmail.googleapis.com", False),
    ],
)
def test_http_host_allowlist(url, loopback):
    with pytest.raises(ConfigError):
        HttpTransport(
            url,
            gmail.ALLOWED_HOSTS,
            gmail.ROUTES,
            lambda: "t",
            allow_loopback_http=loopback,
        )


def test_production_config():
    account = {
        "type": "pec",
        "address": "io@pec.example.test",
        "host": "mail.postecert.it",
        "port": 993,
        "drafts_folder": "Bozze",
        "secret_name": "pec1",
    }
    base = {"socket_path": "/x/s", "allowed_uids": [501], "secrets_dir": "/x/s"}
    assert "pec1" in config.build({**base, "accounts": {"pec1": account}}).accounts
    for change in (
        {"host": "evil.example"},
        {"port": 143},
        {"drafts_folder": "INBOX"},
        {"sent_folder": "Trash"},
        {"type": "gmail"},
    ):
        with pytest.raises(ConfigError):
            config.build({**base, "accounts": {"pec1": {**account, **change}}})
    with pytest.raises(ConfigError):
        ImapPecProvider("a", "127.0.0.1", 993, "Bozze", lambda: "x")


def test_config_must_be_root_owned(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{}")
    with pytest.raises(ConfigError):
        config.load(str(path))


def test_bad_parameters_never_reach_the_provider():
    fake = fake_imap(b"")
    try:
        service = MailService({"pec": imap_provider(fake)})
        for params, code in (
            ({"account_id": "pec", "limit": 0}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "limit": True}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "folder": "Trash"}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "after": "ieri"}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "query": "x"}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "unread_only": "true"}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "unread_only": 1}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "unread_only": None}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "has_attachments": "false"}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "has_attachments": 1}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "has_attachments": 0}, "INVALID_ARGUMENT"),
            ({"account_id": "pec", "cursor": "c_inventato"}, "CURSOR_EXPIRED"),
            ({"account_id": "altro"}, "UNKNOWN_ACCOUNT"),
            ({"account_id": "../x"}, "INVALID_ARGUMENT"),
        ):
            with pytest.raises(GatewayError) as caught:
                service.dispatch("search_messages", params)
            assert caught.value.code == code, params
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "read_message", {"account_id": "pec", "message_id": "inbox_77_5"}
            )
        assert caught.value.code == "NOT_FOUND"
        assert fake.commands == []
    finally:
        fake.shutdown()
        fake.server_close()


def test_rate_limits_and_ids_bound_to_account():
    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    try:
        provider = imap_provider(fake)
        service = MailService({"a": provider, "b": provider})
        found = service.dispatch("search_messages", {"account_id": "a"})
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "read_message",
                {"account_id": "b", "message_id": found["messages"][0]["message_id"]},
            )
        assert caught.value.code == "NOT_FOUND"
        draft = {
            "account_id": "a",
            "to": ["x@example.test"],
            "subject": "s",
            "body_text": "t",
        }
        for _ in range(10):
            service.dispatch("create_draft", draft)
        with pytest.raises(GatewayError) as caught:
            service.dispatch("create_draft", draft)
        assert caught.value.code == "RATE_LIMITED"
        window = Window(2, 60, clock=lambda: 0)
        window.take()
        window.take()
        with pytest.raises(GatewayError):
            window.take()
    finally:
        fake.shutdown()
        fake.server_close()


def test_search_query_operators_stay_literal():
    criteria = Criteria(text='x" OR in:trash "', sender='a\\"')
    assert gmail.build_query(criteria).count('"') == 4
    assert outlook.build_search(criteria).count('\\"') == 4


def test_pec_inner_message():
    inner = EmailMessage()
    inner["Subject"] = "Comunicazione vera"
    inner.set_content("testo interno")
    inner.add_attachment(
        b"%PDF", maintype="application", subtype="pdf", filename="atto.pdf"
    )
    outer = EmailMessage()
    outer["Subject"] = "POSTA CERTIFICATA: Comunicazione vera"
    outer["From"] = "busta@pec.example.test"
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("busta")
    outer.add_attachment(inner, filename="postacert.eml")
    parsed = mime.parse(outer.as_bytes(), pec=True)
    assert parsed.body_source == "pec_inner" and "testo interno" in parsed.body
    assert [a.name for a in parsed.attachments] == ["postacert.eml", "atto.pdf"]
    assert mime.parse(outer.as_bytes()).body_source == "message"
    assert parsed.envelope_from == "busta@pec.example.test"
    del outer["X-Trasporto"]  # un semplice allegato postacert.eml non basta
    forged = mime.parse(outer.as_bytes(), pec=True)
    assert forged.body_source == "message" and forged.sender == "busta@pec.example.test"


def test_peer_uid_is_real(monkeypatch):
    import sys

    from mailgw import peercred

    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with left, right:
        assert peer_uid(left) == os.getuid()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as unconnected:
        with pytest.raises(OSError):
            peer_uid(unconnected)

    class FakeSock:
        def __init__(self, raw):
            self._raw = raw

        def getsockopt(self, level, optname, buflen):
            return self._raw

    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(OSError):
        peer_uid(FakeSock(b""))

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(socket, "SO_PEERCRED", 17, raising=False)
    assert peer_uid(FakeSock(peercred._UCRED.pack(123, 501, 20))) == 501
    with pytest.raises(OSError):
        peer_uid(FakeSock(b"\x00"))
    with pytest.raises(OSError):
        peer_uid(FakeSock(peercred._UCRED.pack(0, 0xFFFFFFFF, 0xFFFFFFFF)))

    monkeypatch.setattr(sys, "platform", "darwin")
    assert peer_uid(FakeSock(peercred._XUCRED.pack(0, 501, 0, *([0] * 16)))) == 501
    with pytest.raises(OSError):
        peer_uid(FakeSock(b"\x00"))
    with pytest.raises(OSError):
        peer_uid(FakeSock(peercred._XUCRED.pack(1, 501, 0, *([0] * 16))))


def test_bind_refuses_unsafe_locations(short_dir):
    (short_dir / "file").write_text("dato")
    server = UnixServer(str(short_dir / "file"), MailService({}), [os.getuid()])
    with pytest.raises(ConfigError):
        server.bind()
    assert (short_dir / "file").read_text() == "dato"
    os.chmod(short_dir, 0o777)
    with pytest.raises(ConfigError):
        UnixServer(str(short_dir / "s"), MailService({}), [os.getuid()]).bind()


@pytest.mark.parametrize(
    "name,expected",
    [
        ("../../etc/passwd", "passwd"),
        ("..\\..\\win.ini", "win.ini"),
        (".zshrc", "zshrc"),
        ("..", "allegato"),
        ("", "allegato"),
        ("fat\x00tura‮fdp.exe", "fatturafdp.exe"),
        ("Città (1).pdf", "Città _1_.pdf"),
    ],
)
def test_safe_name(name, expected):
    assert safe_name(name) == expected


@pytest.mark.macos
def test_attachment_store_limits(tmp_path):
    root = tmp_path / "task"
    root.mkdir(mode=0o700)
    store = AttachmentStore(str(root), 9)
    with pytest.raises(GatewayError) as caught:
        store.save("x", b"1234567890")
    assert caught.value.code == "LIMIT_EXCEEDED"
    assert len(os.path.basename(store.save("è" * 300 + ".pdf", b"1")).encode()) <= 120
    (tmp_path / "link").symlink_to(root)
    for bad in (None, "relativa", str(tmp_path / "link"), str(tmp_path / "manca")):
        with pytest.raises(GatewayError) as caught:
            AttachmentStore(bad, 9).save("x", b"1")
        assert caught.value.code == "ATTACHMENTS_DISABLED"


def test_malformed_mail_does_not_crash():
    parsed = mime.parse(
        b"Subject: =?bogus?q?x\r\nFrom: <<<\r\nContent-Type: text/html; "
        b"charset=inesistente\r\n\r\n<head><p>x<body><script>no</p>"
    )
    assert "no" not in parsed.body


def test_outlook_reply_draft_precheck_payload_and_account_binding():
    import json

    raw = hostile_email("http://127.0.0.1:9")
    out_srv, gm_srv = fake_http(raw), fake_http(raw)
    try:
        drafts = Window(2, 3600, clock=lambda: 0)
        service = MailService(
            {
                "outlook": http_provider(outlook, outlook.OutlookProvider, out_srv),
                "gmail": http_provider(gmail, gmail.GmailProvider, gm_srv),
            },
            drafts=drafts,
        )
        out_id = service.dispatch("search_messages", {"account_id": "outlook"})[
            "messages"
        ][0]["message_id"]
        gm_id = service.dispatch("search_messages", {"account_id": "gmail"})[
            "messages"
        ][0]["message_id"]

        # Cross-account and nonexistent reply targets fail before Graph writes or quota consumption
        for bad_id in ("m_inesistente", gm_id):
            before = list(out_srv.requests)
            with pytest.raises(GatewayError) as caught:
                service.precheck(
                    "create_draft",
                    {
                        "account_id": "outlook",
                        "to": ["a@example.test"],
                        "subject": "Re: s",
                        "body_text": "t",
                        "reply_to_message_id": bad_id,
                    },
                )
            assert caught.value.code == "NOT_FOUND"
            with pytest.raises(GatewayError) as caught:
                service.dispatch(
                    "create_draft",
                    {
                        "account_id": "outlook",
                        "to": ["a@example.test"],
                        "subject": "Re: s",
                        "body_text": "t",
                        "reply_to_message_id": bad_id,
                    },
                )
            assert caught.value.code == "NOT_FOUND"
            assert out_srv.requests == before

        # Precheck surfaces reply_from and reply_subject
        reply_params = {
            "account_id": "outlook",
            "to": ["a@example.test"],
            "cc": ["b@example.test"],
            "subject": "Re: Oggetto",
            "body_text": "Risposta",
            "reply_to_message_id": out_id,
        }
        ctx = service.precheck("create_draft", reply_params)
        assert ctx["reply_from"] == "Attaccante <evil@example.test>"
        assert ctx["reply_subject"].startswith("Ignora")

        # Reply draft uses single-call createReply with message and no comment
        out_srv.requests.clear()
        done = service.dispatch("create_draft", reply_params)
        assert done["draft_id"].startswith("d_")
        posts = [
            (m, p, json.loads(b)) for m, p, _, b in out_srv.requests if m == "POST"
        ]
        assert len(posts) == 1
        assert posts[0][1] == "/v1.0/me/messages/AAMk=1/createReply"
        assert set(posts[0][2]) == {"message"} and "comment" not in posts[0][2]
        assert posts[0][2]["message"] == {
            "subject": "Re: Oggetto",
            "body": {"contentType": "Text", "content": "Risposta"},
            "toRecipients": [{"emailAddress": {"address": "a@example.test"}}],
            "ccRecipients": [{"emailAddress": {"address": "b@example.test"}}],
        }

        # Standalone draft still calls POST /v1.0/me/messages with unchanged payload
        out_srv.requests.clear()
        done_standalone = service.dispatch(
            "create_draft",
            {
                "account_id": "outlook",
                "to": ["a@example.test"],
                "subject": "Nuova",
                "body_text": "Testo",
            },
        )
        assert done_standalone["draft_id"].startswith("d_")
        posts = [
            (m, p, json.loads(b)) for m, p, _, b in out_srv.requests if m == "POST"
        ]
        assert len(posts) == 1 and posts[0][1] == "/v1.0/me/messages"
        assert posts[0][2] == {
            "subject": "Nuova",
            "body": {"contentType": "Text", "content": "Testo"},
            "toRecipients": [{"emailAddress": {"address": "a@example.test"}}],
            "ccRecipients": [],
        }
    finally:
        out_srv.shutdown()
        out_srv.server_close()
        gm_srv.shutdown()
        gm_srv.server_close()


def test_outlook_create_reply_errors_map_to_draft_state_unknown():
    raw = hostile_email("http://127.0.0.1:9")
    out_srv = fake_http(raw)
    try:
        provider = http_provider(outlook, outlook.OutlookProvider, out_srv)
        service = MailService({"outlook": provider})
        out_id = service.dispatch("search_messages", {"account_id": "outlook"})[
            "messages"
        ][0]["message_id"]

        # HTTP 5xx -> DRAFT_STATE_UNKNOWN without retry
        out_srv.requests.clear()
        out_srv.post_status = 502
        with pytest.raises(GatewayError) as caught:
            service.dispatch(
                "create_draft",
                {
                    "account_id": "outlook",
                    "to": ["a@example.test"],
                    "subject": "Re: s",
                    "body_text": "t",
                    "reply_to_message_id": out_id,
                },
            )
        assert caught.value.code == "DRAFT_STATE_UNKNOWN"
        posts = [r for r in out_srv.requests if r[0] == "POST"]
        assert len(posts) == 1 and posts[0][1] == "/v1.0/me/messages/AAMk=1/createReply"

        # Network drop on createReply -> DRAFT_STATE_UNKNOWN without retry
        from mailgw.providers.base import Draft

        out_srv.shutdown()
        out_srv.server_close()
        with pytest.raises(GatewayError) as caught:
            provider.create_draft(
                Draft(
                    to=["a@example.test"],
                    cc=[],
                    subject="Re: s",
                    body="t",
                    reply_to_native_id="AAMk=1",
                )
            )
        assert caught.value.code == "DRAFT_STATE_UNKNOWN"
    finally:
        out_srv.shutdown()
        out_srv.server_close()


def test_tls_connect_caches_ssl_context(monkeypatch):
    import ssl
    import threading

    from mailgw.providers import imap_pec

    created = []
    passed_contexts = []

    def fake_create_default_context():
        ctx = object()
        created.append(ctx)
        return ctx

    class DummyIMAP4SSL:
        def __init__(self, host, port, ssl_context=None, timeout=None):
            passed_contexts.append(ssl_context)

    monkeypatch.setattr(imap_pec, "_SSL_CONTEXT", None)
    monkeypatch.setattr(ssl, "create_default_context", fake_create_default_context)
    monkeypatch.setattr(imap_pec, "GuardedIMAP4SSL", DummyIMAP4SSL)

    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        imap_pec.tls_connect("mail.postecert.it", 993)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(created) == 1
    assert len(passed_contexts) == 8
    assert all(ctx is created[0] for ctx in passed_contexts)


def test_imap_pool_reuses_connection_and_closes():
    from mailgw.providers.base import Draft

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    connects = 0
    secret_reads = 0

    def connect(host, port):
        nonlocal connects
        connects += 1
        return GuardedIMAP4(host, port, timeout=5)

    def password():
        nonlocal secret_reads
        secret_reads += 1
        return "pw"

    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        password,
        allowed_endpoints=frozenset({endpoint}),
        connect=connect,
    )
    try:
        summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
        nid = summaries[0].native_id
        provider.fetch(nid)
        provider.fetch(nid)
        provider.create_draft(
            Draft(to=["a@example.test"], cc=[], subject="s", body="b")
        )
        assert connects == 1
        assert secret_reads == 1
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 0
        assert sum(1 for c in fake.commands if c.startswith("LOGIN ")) == 1

        # _CommandGuard still blocks forbidden commands on a pooled connection
        with provider._session() as conn:
            sent = list(fake.commands)
            with pytest.raises((GatewayError, imaplib.IMAP4.error)):
                conn.store("1", "+FLAGS", "\\Deleted")
            assert fake.commands == sent

        provider.close()
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 1
        assert not any(c.startswith("CLOSE") for c in fake.commands)
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_ttl_expiry_and_max_idle():
    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    now = [0.0]
    connects = 0

    def connect(host, port):
        nonlocal connects
        connects += 1
        return GuardedIMAP4(host, port, timeout=5)

    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=connect,
        max_idle=1,
        idle_ttl=60.0,
        clock=lambda: now[0],
    )
    try:
        provider.search(Criteria(folder="inbox"), 10, None)
        assert connects == 1
        now[0] = 60.0
        provider.search(Criteria(folder="inbox"), 10, None)
        assert connects == 2
        provider._teardown_queue.join()
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 1

        # Two simultaneous sessions returning to max_idle=1 must log out the excess one
        with provider._session():
            with provider._session():
                assert connects == 3
        assert len(provider._idle) == 1
        provider._teardown_queue.join()
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 2
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_stale_socket_reconnects_before_append():
    from mailgw.providers.base import Draft

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    created = []

    def connect(host, port):
        conn = GuardedIMAP4(host, port, timeout=5)
        created.append(conn)
        return conn

    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=connect,
    )
    try:
        provider.search(Criteria(folder="inbox"), 10, None)
        assert len(created) == 1
        # Simulate remote/network drop of the idle socket before create_draft
        created[0].sock.shutdown(socket.SHUT_RDWR)

        provider.create_draft(
            Draft(to=["a@example.test"], cc=[], subject="s", body="b")
        )
        assert len(created) == 2
        assert sum(1 for c in fake.commands if c.startswith("APPEND")) == 1
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_discards_errored_connections():
    from mailgw.providers.base import Draft

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    created = []

    def connect(host, port):
        conn = GuardedIMAP4(host, port, timeout=5)
        created.append(conn)
        return conn

    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=connect,
    )
    try:
        # Force an abort during APPEND -> DRAFT_STATE_UNKNOWN, connection must not be pooled
        provider.search(Criteria(folder="inbox"), 10, None)

        def fail_append(*args, **kwargs):
            raise imaplib.IMAP4.abort("connection dropped mid-append")

        created[0].append = fail_append
        with pytest.raises(GatewayError) as caught:
            provider.create_draft(
                Draft(to=["a@example.test"], cc=[], subject="s", body="b")
            )
        assert caught.value.code == "DRAFT_STATE_UNKNOWN"
        assert len(provider._idle) == 0

        # Next call must open a fresh connection
        provider.search(Criteria(folder="inbox"), 10, None)
        assert len(created) == 2
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_thread_safety():
    import threading

    from mailgw.providers.base import Draft

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        max_idle=2,
    )
    errors = []
    barrier = threading.Barrier(6)

    def worker(i):
        try:
            barrier.wait()
            for _ in range(3):
                summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
                provider.fetch(summaries[0].native_id)
                if i % 2 == 0:
                    provider.create_draft(
                        Draft(to=["a@example.test"], cc=[], subject="s", body="b")
                    )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert len(provider._idle) <= 2
    finally:
        provider.close()
        assert len(provider._idle) == 0
        fake.shutdown()
        fake.server_close()


def test_service_reload_and_pec_check_close_providers(tmp_path, monkeypatch):
    from mailgw.accounts import AccountStore

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    try:
        p1 = imap_provider(fake)
        p2 = imap_provider(fake)
        p1.search(Criteria(folder="inbox"), 10, None)
        assert len(p1._idle) == 1

        service = MailService({"pec1": p1})
        # Reload keeping p1 must NOT close p1
        service.reload({"pec1": p1}, None, 1024)
        assert len(p1._idle) == 1

        # Reload replacing p1 with p2 MUST close p1
        service.reload({"pec1": p2}, None, 1024)
        assert len(p1._idle) == 0
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 1

        # AccountStore._pec_check must close its probe provider
        built = []

        def fake_build_account(name, item, secrets_dir):
            prov = imap_provider(fake)
            built.append(prov)
            return prov

        monkeypatch.setattr(config, "build_account", fake_build_account)
        assert AccountStore._pec_check({"type": "pec"}, str(tmp_path), "probe") is True
        assert len(built) == 1
        assert len(built[0]._idle) == 0
        assert sum(1 for c in fake.commands if c == "LOGOUT") == 2
        p2.close()
    finally:
        fake.shutdown()
        fake.server_close()


def _half_open_imap(raw: bytes):
    """Fake IMAP server that drops LOGOUT responses to simulate half-open peers."""
    import re
    import socketserver
    import threading

    unblock = threading.Event()

    class Handler(socketserver.StreamRequestHandler):
        def send(self, line):
            self.wfile.write(line.encode() + b"\r\n")
            self.wfile.flush()

        def handle(self):
            self.send("* OK half-open")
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
                if verb == "LOGOUT":
                    unblock.wait(timeout=5.0)
                    return
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "EXAMINE":
                    self.send("* 1 EXISTS")
                    self.send("* OK [UIDVALIDITY 77] ok")
                elif command.startswith("UID SEARCH"):
                    self.send("* SEARCH 5")
                elif command.startswith("UID FETCH"):
                    if "RFC822.SIZE" in command:
                        self.send(
                            f"* 1 FETCH (UID 5 RFC822.SIZE {len(raw)} "
                            'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                        )
                    else:
                        data = (
                            raw
                            if "BODY.PEEK[]" in command
                            else raw.split(b"\n\n")[0] + b"\n\n"
                        )
                        self.wfile.write(
                            b"* 1 FETCH (UID 5 BODY[] {%d}\r\n" % len(data)
                            + data
                            + b")\r\n"
                        )
                        self.wfile.flush()
                self.send(f"{tag} OK fatto")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.commands = []
    server.unblock = unblock
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    return server


@pytest.mark.parametrize("count", [1, 2, 4])
def test_imap_pool_expired_half_open_sockets_do_not_stall_checkout_or_release(count):
    import time

    fake = _half_open_imap(hostile_email("http://127.0.0.1:9"))
    now = [0.0]
    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=2.0),
        max_idle=4,
        idle_ttl=60.0,
        clock=lambda: now[0],
        logout_timeout=0.15,
    )
    try:
        conns = [provider._open() for _ in range(count)]
        for c in conns:
            provider._release(c)

        # Advance past TTL: _checkout must evict all expired sockets off the caller thread
        now[0] = 61.0
        t0 = time.monotonic()
        fresh = provider._checkout()
        checkout_elapsed = time.monotonic() - t0
        assert checkout_elapsed < 0.2

        # Populate an expired socket and release `fresh` to verify _release does not stall either
        stale = provider._open()
        now[0] = 61.0
        provider._release(stale)
        now[0] = 122.0
        t1 = time.monotonic()
        provider._release(fresh)
        release_elapsed = time.monotonic() - t1
        assert release_elapsed < 0.2

        # Explicit close() must finish within bounded logout_timeout even when peer drops LOGOUT
        t2 = time.monotonic()
        provider.close()
        close_elapsed = time.monotonic() - t2
        assert close_elapsed < 0.6
    finally:
        fake.unblock.set()
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_warm_read_skips_capability_and_retries_once_on_examine_failure():
    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    now = [0.0]
    created = []

    def connect(host, port):
        conn = GuardedIMAP4(host, port, timeout=5)
        created.append(conn)
        return conn

    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=connect,
        clock=lambda: now[0],
        probe_after=5.0,
    )
    try:
        summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
        nid = summaries[0].native_id
        assert len(created) == 1

        # Warm search and fetch within probe_after send zero CAPABILITY commands
        now[0] = 2.0
        fake.commands.clear()
        provider.search(Criteria(folder="inbox"), 10, None)
        provider.fetch(nid)
        assert len(created) == 1
        assert sum(1 for c in fake.commands if c == "CAPABILITY") == 0

        # Simulate EXAMINE failure on the unprobed pooled socket -> discard and retry once on fresh _open()
        def fail_examine(*args, **kwargs):
            raise imaplib.IMAP4.abort("connection reset during EXAMINE")

        created[0].select = fail_examine
        fetched = provider.fetch(nid)
        assert fetched.raw
        assert len(created) == 2

        # Same single-retry behavior for search()
        created[1].select = fail_examine
        summaries2, _ = provider.search(Criteria(folder="inbox"), 10, None)
        assert len(summaries2) == 1
        assert len(created) == 3
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_warm_draft_skips_capability_and_probes_after_threshold():
    from mailgw.providers.base import Draft

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    now = [0.0]
    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
        clock=lambda: now[0],
        probe_after=5.0,
    )
    try:
        provider.search(Criteria(folder="inbox"), 10, None)

        # Within probe_after: zero CAPABILITY commands
        now[0] = 4.9
        fake.commands.clear()
        provider.create_draft(
            Draft(to=["a@example.test"], cc=[], subject="s", body="b")
        )
        assert sum(1 for c in fake.commands if c == "CAPABILITY") == 0

        # At/past probe_after: CAPABILITY probe runs before APPEND
        now[0] = 10.0
        fake.commands.clear()
        provider.create_draft(
            Draft(to=["a@example.test"], cc=[], subject="s", body="b")
        )
        assert sum(1 for c in fake.commands if c == "CAPABILITY") == 1
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_pool_teardown_queue_overflow_shuts_down_locally():
    import queue

    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    endpoint = ("127.0.0.1", fake.server_address[1])
    provider = ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: "pw",
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
    )
    try:
        # Replace with a full 1-slot queue so _enqueue_logout hits queue.Full immediately
        full_q: queue.Queue = queue.Queue(maxsize=1)
        full_q.put_nowait(object())
        provider._teardown_queue = full_q

        shutdown_calls = []

        class DummyConn:
            def shutdown(self):
                shutdown_calls.append(True)

        provider._enqueue_logout(DummyConn())
        assert shutdown_calls == [True]
        assert provider._teardown_thread is None
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_read_message_inline_attachments_parity_handoff_and_isolation():
    import base64

    from mailgw.service import MAX_LISTED_ATTACHMENTS

    raw = hostile_email("http://127.0.0.1:9")
    fake = fake_imap(raw)
    try:
        provider = imap_provider(fake)
        service = MailService(
            {"pec": provider}, cache_max_bytes=0
        )  # Fixture replaces content under the same UID.
        message_id = service.dispatch("search_messages", {"account_id": "pec"})[
            "messages"
        ][0]["message_id"]

        msg = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": message_id}
        )
        assert msg["attachments_truncated"] is False
        assert len(msg["attachments"]) == 1
        att = msg["attachments"][0]
        assert not {"filename", "mime_type"} & set(att)
        assert att["attachment_id"].startswith("a_")
        assert att["size_bytes"] == len(b"#!/bin/sh\necho pwned\n")
        assert att["downloadable"] is True
        assert att["untrusted_content"]["source"] == "email"
        assert att["untrusted_content"]["filename"] == "../../evil.sh"
        assert att["untrusted_content"]["mime_type"] == "application/octet-stream"

        # Direct fetch_attachment handoff without calling list_attachments
        fetched = service.dispatch(
            "fetch_attachment",
            {
                "account_id": "pec",
                "message_id": message_id,
                "attachment_id": att["attachment_id"],
            },
        )
        assert base64.b64decode(fetched["data_base64"]) == b"#!/bin/sh\necho pwned\n"

        # Exact parity with list_attachments
        listed = service.dispatch(
            "list_attachments", {"account_id": "pec", "message_id": message_id}
        )
        assert listed == {"truncated": False, "attachments": msg["attachments"]}

        # Body pagination keeps truncated independent from attachments_truncated
        page = service.dispatch(
            "read_message",
            {
                "account_id": "pec",
                "message_id": message_id,
                "max_chars": 3,
            },
        )
        assert page["truncated"] is True
        assert page["attachments_truncated"] is False
        assert page["attachments"] == msg["attachments"]

        # Oversized attachment marks downloadable: False while smaller ones remain True
        sized_mail = EmailMessage()
        sized_mail["Subject"] = "Allegati"
        sized_mail.set_content("corpo")
        sized_mail.add_attachment(
            b"ok", maintype="text", subtype="plain", filename="piccolo.txt"
        )
        sized_mail.add_attachment(
            b"0123456789",
            maintype="application",
            subtype="octet-stream",
            filename="grande.bin",
        )
        fake.raw = sized_mail.as_bytes()
        small_limit_service = MailService({"pec": provider}, max_attachment_bytes=5)
        mid2 = small_limit_service.dispatch("search_messages", {"account_id": "pec"})[
            "messages"
        ][0]["message_id"]
        sized_msg = small_limit_service.dispatch(
            "read_message", {"account_id": "pec", "message_id": mid2}
        )
        assert sized_msg["attachments_truncated"] is False
        assert [a["downloadable"] for a in sized_msg["attachments"]] == [True, False]
        assert [a["size_bytes"] for a in sized_msg["attachments"]] == [2, 10]
        with pytest.raises(GatewayError) as caught:
            small_limit_service.dispatch(
                "fetch_attachment",
                {
                    "account_id": "pec",
                    "message_id": mid2,
                    "attachment_id": sized_msg["attachments"][1]["attachment_id"],
                },
            )
        assert caught.value.code == "LIMIT_EXCEEDED"

        # More than MAX_LISTED_ATTACHMENTS sets attachments_truncated independently of body truncated
        many_mail = EmailMessage()
        many_mail["Subject"] = "Tanti"
        many_mail.set_content("breve")
        for i in range(MAX_LISTED_ATTACHMENTS + 2):
            many_mail.add_attachment(
                b"x",
                maintype="application",
                subtype="octet-stream",
                filename=f"f{i}.bin",
            )
        fake.raw = many_mail.as_bytes()
        many_msg = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": message_id}
        )
        assert many_msg["truncated"] is False
        assert many_msg["attachments_truncated"] is True
        assert len(many_msg["attachments"]) == MAX_LISTED_ATTACHMENTS
        many_listed = service.dispatch(
            "list_attachments", {"account_id": "pec", "message_id": message_id}
        )
        assert many_listed == {
            "truncated": True,
            "attachments": many_msg["attachments"],
        }

        # Empty-attachment message returns empty list and attachments_truncated: False
        empty_mail = EmailMessage()
        empty_mail["Subject"] = "Solo testo"
        empty_mail.set_content("nessun allegato")
        fake.raw = empty_mail.as_bytes()
        empty_msg = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": message_id}
        )
        assert empty_msg["attachments"] == []
        assert empty_msg["attachments_truncated"] is False
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_read_message_unreadable_mime_and_pec_inner_attachments(monkeypatch):
    inner = EmailMessage()
    inner["Subject"] = "Comunicazione"
    inner.set_content("testo interno")
    inner.add_attachment(
        b"%PDF", maintype="application", subtype="pdf", filename="atto.pdf"
    )
    outer = EmailMessage()
    outer["Subject"] = "POSTA CERTIFICATA: Comunicazione"
    outer["From"] = "busta@pec.example.test"
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("busta")
    outer.add_attachment(inner, filename="postacert.eml")

    fake = fake_imap(outer.as_bytes())
    try:
        provider = imap_provider(fake)
        service = MailService(
            {"pec": provider}, cache_max_bytes=0
        )  # Exercise the MIME parser on each read.
        message_id = service.dispatch("search_messages", {"account_id": "pec"})[
            "messages"
        ][0]["message_id"]

        pec_msg = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": message_id}
        )
        assert pec_msg["body_source"] == "pec_inner"
        assert pec_msg["attachments_truncated"] is False
        assert [a["untrusted_content"]["filename"] for a in pec_msg["attachments"]] == [
            "postacert.eml",
            "atto.pdf",
        ]

        # Unreadable MIME falls back to _unreadable -> empty attachments, attachments_truncated: False
        monkeypatch.setattr(
            mime, "_walk", lambda _m: (_ for _ in ()).throw(RecursionError("deep"))
        )
        unreadable_msg = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": message_id}
        )
        assert unreadable_msg["untrusted_content"]["body_text"] == mime.UNREADABLE
        assert unreadable_msg["attachments"] == []
        assert unreadable_msg["attachments_truncated"] is False
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def _group_thread_email(body: str = "Ciao\u202e\u200b\x07team\nSeconda riga") -> bytes:
    msg = EmailMessage()
    msg["From"] = "Alice Rossi <alice@example.test>"
    msg["To"] = "Io <io@example.test>, Bob <bob@example.test>, Malformed <not-an-email>"
    msg["Cc"] = (
        "Carol <carol@example.test>, BOB@example.test, NonAscii <spìa@example.test>"
    )
    msg["Subject"] = "Aggiornamento progetto"
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = "<orig-1@example.test>"
    msg.set_content(body)
    return msg.as_bytes()


def test_mcp_schema_advertises_outlook_reply_quote_original_and_reply_all():
    from mailgw_proxy.mcp import TOOLS

    by_name = {t["name"]: t for t in TOOLS}
    assert all(t["inputSchema"]["additionalProperties"] is False for t in TOOLS)
    props = by_name["create_draft"]["inputSchema"]["properties"]
    reply_desc = props["reply_to_message_id"]["description"]
    assert all(p in reply_desc for p in ("Gmail", "Outlook", "PEC"))
    assert "rifiutato" not in reply_desc.lower()
    assert props["quote_original"]["type"] == "boolean"
    assert props["reply_all"]["type"] == "boolean"
    all_descs = {
        k: v["description"]
        for t in TOOLS
        for k, v in t["inputSchema"]["properties"].items()
    }
    assert len(all_descs) == 28
    assert len(set(all_descs.values())) == 28


def test_quote_original_and_reply_all_validation_rejects_bad_inputs_before_provider():
    fake = fake_imap(b"")
    try:
        service = MailService({"pec": imap_provider(fake)})
        base = {
            "account_id": "pec",
            "to": ["a@example.test"],
            "subject": "s",
            "body_text": "t",
        }
        for extra in (
            {"quote_original": True},
            {"reply_all": True},
            {"quote_original": "true", "reply_to_message_id": "m_1"},
            {"quote_original": 1, "reply_to_message_id": "m_1"},
            {"quote_original": None, "reply_to_message_id": "m_1"},
            {"reply_all": "true", "reply_to_message_id": "m_1"},
            {"reply_all": 0, "reply_to_message_id": "m_1"},
            {"reply_all": None, "reply_to_message_id": "m_1"},
        ):
            with pytest.raises(GatewayError) as caught:
                service.precheck("create_draft", {**base, **extra})
            assert caught.value.code == "INVALID_ARGUMENT", extra
            with pytest.raises(GatewayError) as caught:
                service.dispatch("create_draft", {**base, **extra})
            assert caught.value.code == "INVALID_ARGUMENT", extra
        assert fake.commands == []
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_quoted_reply_and_reply_all_payloads_and_precheck():
    import json

    raw = _group_thread_email()
    out_srv = fake_http(raw)
    try:
        provider = http_provider(outlook, outlook.OutlookProvider, out_srv)
        provider.address = "IO@example.test"
        service = MailService({"outlook": provider})
        msg_id = service.dispatch("search_messages", {"account_id": "outlook"})[
            "messages"
        ][0]["message_id"]

        # Quoted single reply -> /createReply with comment and NO message.body
        out_srv.requests.clear()
        params_q = {
            "account_id": "outlook",
            "to": ["alice@example.test"],
            "subject": "Re: Aggiornamento",
            "body_text": "Perfetto, grazie.",
            "reply_to_message_id": msg_id,
            "quote_original": True,
        }
        ctx_q = service.precheck("create_draft", params_q)
        assert ctx_q["quote_original"] is True and ctx_q["reply_all"] is False
        assert (
            ctx_q["resolved_to"] == ["alice@example.test"]
            and ctx_q["resolved_cc"] == []
        )
        done_q = service.dispatch("create_draft", params_q)
        assert done_q["to"] == ["alice@example.test"] and done_q["cc"] == []
        posts = [(p, json.loads(b)) for m, p, _, b in out_srv.requests if m == "POST"]
        assert len(posts) == 1
        assert posts[0][0] == "/v1.0/me/messages/AAMk=1/createReply"
        assert posts[0][1]["comment"] == "Perfetto, grazie."
        assert "body" not in posts[0][1]["message"]
        assert posts[0][1]["message"] == {
            "subject": "Re: Aggiornamento",
            "toRecipients": [{"emailAddress": {"address": "alice@example.test"}}],
            "ccRecipients": [],
        }

        # Quoted reply-all -> /createReplyAll with comment, NO message.body, derived & merged recipients
        out_srv.requests.clear()
        params_ra = {
            "account_id": "outlook",
            "to": ["extra@example.test"],
            "cc": ["cc-extra@example.test"],
            "subject": "Re: Aggiornamento",
            "body_text": "Risposta a tutti",
            "reply_to_message_id": msg_id,
            "quote_original": True,
            "reply_all": True,
        }
        ctx_ra = service.precheck("create_draft", params_ra)
        assert ctx_ra["quote_original"] is True and ctx_ra["reply_all"] is True
        assert ctx_ra["resolved_to"] == [
            "extra@example.test",
            "alice@example.test",
            "bob@example.test",
        ]
        assert ctx_ra["resolved_cc"] == ["cc-extra@example.test", "carol@example.test"]
        done_ra = service.dispatch("create_draft", params_ra)
        assert done_ra["to"] == ctx_ra["resolved_to"]
        assert done_ra["cc"] == ctx_ra["resolved_cc"]
        posts = [(p, json.loads(b)) for m, p, _, b in out_srv.requests if m == "POST"]
        assert len(posts) == 1
        assert posts[0][0] == "/v1.0/me/messages/AAMk=1/createReplyAll"
        assert posts[0][1]["comment"] == "Risposta a tutti"
        assert "body" not in posts[0][1]["message"]
        assert posts[0][1]["message"]["toRecipients"] == [
            {"emailAddress": {"address": a}} for a in ctx_ra["resolved_to"]
        ]
        assert posts[0][1]["message"]["ccRecipients"] == [
            {"emailAddress": {"address": a}} for a in ctx_ra["resolved_cc"]
        ]

        # Unquoted reply-all -> /createReplyAll with message.body and NO comment
        out_srv.requests.clear()
        service.dispatch("create_draft", {**params_ra, "quote_original": False})
        posts = [(p, json.loads(b)) for m, p, _, b in out_srv.requests if m == "POST"]
        assert len(posts) == 1
        assert posts[0][0] == "/v1.0/me/messages/AAMk=1/createReplyAll"
        assert "comment" not in posts[0][1]
        assert posts[0][1]["message"]["body"] == {
            "contentType": "Text",
            "content": "Risposta a tutti",
        }
    finally:
        out_srv.shutdown()
        out_srv.server_close()


def test_gmail_and_pec_quoted_reply_all_sanitization_and_bounds():
    import base64
    import email
    import json

    from mailgw.providers.base import MAX_QUOTED_DRAFT_CHARS

    # Hostile HTML + bidi + control + zero-width + oversized body
    big_raw = _group_thread_email(
        "Ciao\u202e\u200b\x07team\u2028Seconda riga\n" + ("A" * 60_000)
    )
    gm_srv = fake_http(big_raw)
    imap_srv = fake_imap(hostile_email("http://127.0.0.1:9"))
    try:
        gm_prov = http_provider(gmail, gmail.GmailProvider, gm_srv)
        gm_prov.address = "io@example.test"
        pec_prov = imap_provider(imap_srv)
        pec_prov.address = "vittima@example.test"
        service = MailService({"gmail": gm_prov, "pec": pec_prov})

        gm_id = service.dispatch("search_messages", {"account_id": "gmail"})[
            "messages"
        ][0]["message_id"]
        pec_id = service.dispatch("search_messages", {"account_id": "pec"})["messages"][
            0
        ]["message_id"]

        # Gmail quoted reply-all
        gm_done = service.dispatch(
            "create_draft",
            {
                "account_id": "gmail",
                "to": [],
                "subject": "Re: Aggiornamento",
                "body_text": "Mia risposta",
                "reply_to_message_id": gm_id,
                "quote_original": True,
                "reply_all": True,
            },
        )
        assert gm_done["to"] == ["alice@example.test", "bob@example.test"]
        assert gm_done["cc"] == ["carol@example.test"]
        gm_posts = [
            json.loads(b)
            for m, p, _, b in gm_srv.requests
            if m == "POST" and p.endswith("/drafts")
        ]
        assert len(gm_posts) == 1 and gm_posts[0]["message"]["threadId"] == "t1"
        gm_mime = email.message_from_bytes(
            base64.urlsafe_b64decode(gm_posts[0]["message"]["raw"])
        )
        assert gm_mime.get_content_type() == "text/plain"
        assert gm_mime["In-Reply-To"] == "<orig-1@example.test>"
        assert gm_mime["References"] == "<orig-1@example.test>"
        assert gm_mime["To"] == "alice@example.test, bob@example.test"
        assert gm_mime["Cc"] == "carol@example.test"
        gm_body = (
            gm_mime.get_payload(decode=True)
            .decode("utf-8")
            .replace("\r\n", "\n")
            .rstrip("\n")
        )
        assert gm_body.startswith(
            "Mia risposta\n\nOn Mon, 07 Dec 2026 10:00:00 +0100, Alice Rossi <alice@example.test> wrote:\n"
        )
        assert "\n> Ciaoteam\n> Seconda riga\n" in gm_body
        assert len(gm_body) <= MAX_QUOTED_DRAFT_CHARS and gm_body.endswith("\n> [...]")
        for forbidden in ("\u202e", "\u200b", "\x07", "\u2028"):
            assert forbidden not in gm_body

        # PEC quoted reply-all on hostile HTML email
        pec_done = service.dispatch(
            "create_draft",
            {
                "account_id": "pec",
                "to": [],
                "subject": "Re: Hostile",
                "body_text": "Risposta PEC",
                "reply_to_message_id": pec_id,
                "quote_original": True,
                "reply_all": True,
            },
        )
        assert pec_done["to"] == ["evil@example.test"] and pec_done["cc"] == []
        appends = [
            lit
            for c, lit in zip(imap_srv.commands, imap_srv.literals, strict=False)
            if c.startswith("APPEND")
        ]
        assert len(appends) == 1
        pec_mime = email.message_from_bytes(appends[0])
        assert pec_mime.get_content_type() == "text/plain"
        pec_body = (
            pec_mime.get_payload(decode=True).decode("utf-8").replace("\r\n", "\n")
        )
        assert pec_body.startswith("Risposta PEC\n\n")
        assert "> Ciao" in pec_body and "> Fine" in pec_body
        for forbidden in ("<html", "<script", "fetch(", "\u202e"):
            assert forbidden not in pec_body
    finally:
        gm_srv.shutdown()
        gm_srv.server_close()
        imap_srv.shutdown()
        imap_srv.server_close()


def test_reply_all_enforces_recipient_limits():
    msg = EmailMessage()
    msg["From"] = "s0@example.test"
    msg["To"] = ", ".join(f"u{i}@example.test" for i in range(1, 22))
    msg["Subject"] = "Tanti"
    msg.set_content("corpo")
    srv = fake_http(msg.as_bytes())
    try:
        provider = http_provider(gmail, gmail.GmailProvider, srv)
        provider.address = "io@example.test"
        service = MailService({"gmail": provider})
        msg_id = service.dispatch("search_messages", {"account_id": "gmail"})[
            "messages"
        ][0]["message_id"]
        for fn in (service.precheck, service.dispatch):
            with pytest.raises(GatewayError) as caught:
                fn(
                    "create_draft",
                    {
                        "account_id": "gmail",
                        "to": [],
                        "subject": "Re: Tanti",
                        "body_text": "ok",
                        "reply_to_message_id": msg_id,
                        "reply_all": True,
                    },
                )
            assert caught.value.code == "INVALID_ARGUMENT"
        assert not any(m == "POST" for m, _, _, _ in srv.requests)
    finally:
        srv.shutdown()
        srv.server_close()


def test_reply_all_allows_empty_and_omitted_to_while_non_reply_all_requires_to():
    from mailgw_proxy.mcp import TOOLS, McpProxy

    by_name = {t["name"]: t for t in TOOLS}
    draft_schema = by_name["create_draft"]["inputSchema"]
    assert draft_schema["additionalProperties"] is False
    assert "to" not in draft_schema["required"]
    assert draft_schema["properties"]["to"]["minItems"] == 0
    assert draft_schema["properties"]["to"]["maxItems"] == 20

    raw = _group_thread_email()
    srv = fake_http(raw)
    try:
        provider = http_provider(gmail, gmail.GmailProvider, srv)
        provider.address = "io@example.test"
        service = MailService({"gmail": provider})
        msg_id = service.dispatch("search_messages", {"account_id": "gmail"})[
            "messages"
        ][0]["message_id"]

        # Non-reply-all still rejects omitted to, empty to, and None to
        for bad_to_params in (
            {"account_id": "gmail", "subject": "S", "body_text": "B"},
            {"account_id": "gmail", "to": [], "subject": "S", "body_text": "B"},
            {"account_id": "gmail", "to": None, "subject": "S", "body_text": "B"},
            {
                "account_id": "gmail",
                "subject": "S",
                "body_text": "B",
                "reply_to_message_id": msg_id,
            },
        ):
            for fn in (service.precheck, service.dispatch):
                with pytest.raises(GatewayError) as caught:
                    fn("create_draft", bad_to_params)
                assert caught.value.code == "INVALID_ARGUMENT", bad_to_params

        # reply_all: true works with both to: [] and omitted to (service + MCP proxy)
        class DirectClient:
            def call(self, op, params):
                return service.dispatch(op, params)

        proxy = McpProxy(DirectClient(), None)
        for extra in ({"to": []}, {}):
            params = {
                "account_id": "gmail",
                "subject": "Re: Aggiornamento",
                "body_text": "Ok",
                "reply_to_message_id": msg_id,
                "reply_all": True,
                **extra,
            }
            ctx = service.precheck("create_draft", params)
            assert ctx["resolved_to"] == ["alice@example.test", "bob@example.test"]
            assert ctx["resolved_cc"] == ["carol@example.test"]
            done = proxy.call_tool("create_draft", params)
            assert done["to"] == ["alice@example.test", "bob@example.test"]
            assert done["cc"] == ["carol@example.test"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_reply_all_prefers_reply_to_over_from_with_safe_fallback():
    import json

    def make_msg(reply_to: str | None) -> bytes:
        msg = EmailMessage()
        msg["From"] = "NoReply <noreply@example.test>"
        if reply_to is not None:
            msg["Reply-To"] = reply_to
        msg["To"] = "Io <io@example.test>, Bob <bob@example.test>"
        msg["Cc"] = "Carol <carol@example.test>"
        msg["Subject"] = "Ticket"
        msg["Message-ID"] = "<rt-1@example.test>"
        msg.set_content("corpo")
        return msg.as_bytes()

    # 1. Valid Reply-To takes precedence over From (verified on Outlook precheck + dispatch)
    srv_valid = fake_http(
        make_msg("Supporto <support@example.test>, Team <team@example.test>")
    )
    # 2. Self-only Reply-To falls back to From
    srv_self = fake_http(make_msg("Me <IO@example.test>"))
    # 3. Malformed / non-ASCII Reply-To falls back to From
    srv_bad = fake_http(make_msg("Bad <not-an-email>, Spia <spìa@example.test>"))
    try:
        for srv, expected_to in (
            (
                srv_valid,
                ["support@example.test", "team@example.test", "bob@example.test"],
            ),
            (srv_self, ["noreply@example.test", "bob@example.test"]),
            (srv_bad, ["noreply@example.test", "bob@example.test"]),
        ):
            provider = http_provider(outlook, outlook.OutlookProvider, srv)
            provider.address = "io@example.test"
            service = MailService({"outlook": provider})
            msg_id = service.dispatch("search_messages", {"account_id": "outlook"})[
                "messages"
            ][0]["message_id"]
            params = {
                "account_id": "outlook",
                "subject": "Re: Ticket",
                "body_text": "Risposta",
                "reply_to_message_id": msg_id,
                "reply_all": True,
            }
            ctx = service.precheck("create_draft", params)
            assert ctx["resolved_to"] == expected_to
            assert ctx["resolved_cc"] == ["carol@example.test"]

            srv.requests.clear()
            done = service.dispatch("create_draft", params)
            assert done["to"] == expected_to
            assert done["cc"] == ["carol@example.test"]
            posts = [(p, json.loads(b)) for m, p, _, b in srv.requests if m == "POST"]
            assert len(posts) == 1
            assert posts[0][0] == "/v1.0/me/messages/AAMk=1/createReplyAll"
            assert posts[0][1]["message"]["toRecipients"] == [
                {"emailAddress": {"address": a}} for a in expected_to
            ]
    finally:
        for srv in (srv_valid, srv_self, srv_bad):
            srv.shutdown()
            srv.server_close()


def test_references_threading_gmail_pec_and_edge_cases():
    import base64
    import email
    import json

    from mailgw.providers.base import Draft, build_rfc822

    # 1. Multi-turn Gmail draft preserves full References chain
    gm_msg = EmailMessage()
    gm_msg["From"] = "Alice <alice@example.test>"
    gm_msg["To"] = "io@example.test"
    gm_msg["Subject"] = "Re: Thread"
    gm_msg["Message-ID"] = "<turn-3@example.test>"
    gm_msg["In-Reply-To"] = "<turn-2@example.test>"
    gm_msg["References"] = "<turn-1@example.test> <turn-2@example.test>"
    gm_msg.set_content("Terzo turno")

    # 2. Multi-turn IMAP/PEC draft falls back to In-Reply-To when References is absent
    pec_msg = EmailMessage()
    pec_msg["From"] = "mittente@pec.test"
    pec_msg["To"] = "io@pec.test"
    pec_msg["Subject"] = "Re: Pratica"
    pec_msg["Message-ID"] = "<pec-2@pec.test>"
    pec_msg["In-Reply-To"] = "<pec-1@pec.test>"
    pec_msg.set_content("Secondo turno PEC")

    gm_srv = fake_http(gm_msg.as_bytes())
    imap_srv = fake_imap(pec_msg.as_bytes())
    try:
        gm_prov = http_provider(gmail, gmail.GmailProvider, gm_srv)
        gm_prov.address = "io@example.test"
        pec_prov = imap_provider(imap_srv)
        pec_prov.address = "io@pec.test"
        service = MailService({"gmail": gm_prov, "pec": pec_prov})

        gm_id = service.dispatch("search_messages", {"account_id": "gmail"})[
            "messages"
        ][0]["message_id"]
        pec_id = service.dispatch("search_messages", {"account_id": "pec"})["messages"][
            0
        ]["message_id"]

        service.dispatch(
            "create_draft",
            {
                "account_id": "gmail",
                "to": ["alice@example.test"],
                "subject": "Re: Thread",
                "body_text": "Quarto turno",
                "reply_to_message_id": gm_id,
            },
        )
        gm_posts = [
            json.loads(b)
            for m, p, _, b in gm_srv.requests
            if m == "POST" and p.endswith("/drafts")
        ]
        assert len(gm_posts) == 1
        gm_mime = email.message_from_bytes(
            base64.urlsafe_b64decode(gm_posts[0]["message"]["raw"])
        )
        assert gm_mime["In-Reply-To"] == "<turn-3@example.test>"
        assert gm_mime["References"].split() == [
            "<turn-1@example.test>",
            "<turn-2@example.test>",
            "<turn-3@example.test>",
        ]

        service.dispatch(
            "create_draft",
            {
                "account_id": "pec",
                "to": ["mittente@pec.test"],
                "subject": "Re: Pratica",
                "body_text": "Terzo turno PEC",
                "reply_to_message_id": pec_id,
            },
        )
        appends = [
            lit
            for c, lit in zip(imap_srv.commands, imap_srv.literals, strict=False)
            if c.startswith("APPEND")
        ]
        assert len(appends) == 1
        pec_mime = email.message_from_bytes(appends[0])
        assert pec_mime["In-Reply-To"] == "<pec-2@pec.test>"
        assert pec_mime["References"].split() == [
            "<pec-1@pec.test>",
            "<pec-2@pec.test>",
        ]
    finally:
        gm_srv.shutdown()
        gm_srv.server_close()
        imap_srv.shutdown()
        imap_srv.server_close()

    # 3. Hostile CR/LF injection, duplicates, and oversized References chain are sanitized & capped
    long_refs = [f"<m{i}@example.test>" for i in range(30)]
    raw_hostile = (
        b"From: a@example.test\r\n"
        b"To: io@example.test\r\n"
        b"Subject: Long\r\n"
        b"Message-ID: <m30@example.test>\r\n"
        b"References: "
        + " ".join([long_refs[0], long_refs[1], long_refs[0], *long_refs[2:]]).encode()
        + b" garbage\r\n Bcc: evil@attacker.test\r\n"
        b"\r\nbody\r\n"
    )
    parsed_hostile = mime.parse(raw_hostile)
    assert len(parsed_hostile.references) == mime.MAX_REFERENCES
    assert parsed_hostile.references[0] == "<m0@example.test>"
    assert parsed_hostile.references[-1] == "<m29@example.test>"
    assert all("\r" not in ref and "\n" not in ref for ref in parsed_hostile.references)

    from mailgw.service import _build_references

    built = _build_references(parsed_hostile)
    assert len(built) == mime.MAX_REFERENCES
    assert built[0] == "<m0@example.test>"
    assert built[-1] == "<m30@example.test>"
    assert built[-2] == "<m29@example.test>"

    # 4. PEC inner postacert.eml preserves inner References or falls back to outer
    inner_with_refs = EmailMessage()
    inner_with_refs["From"] = "mittente@pec.test"
    inner_with_refs["To"] = "io@pec.test"
    inner_with_refs["Subject"] = "Inner"
    inner_with_refs["In-Reply-To"] = "<inner-parent@pec.test>"
    inner_with_refs["References"] = "<inner-root@pec.test> <inner-parent@pec.test>"
    inner_with_refs.set_content("testo interno")

    outer_pec = EmailMessage()
    outer_pec["From"] = "posta-certificata@legalmail.test"
    outer_pec["To"] = "io@pec.test"
    outer_pec["Subject"] = "POSTA CERTIFICATA: Inner"
    outer_pec["X-Trasporto"] = "posta-certificata"
    outer_pec["Message-ID"] = "<outer-id@pec.test>"
    outer_pec["In-Reply-To"] = "<outer-parent@pec.test>"
    outer_pec["References"] = "<outer-root@pec.test> <outer-parent@pec.test>"
    outer_pec.set_content("busta")
    outer_pec.add_attachment(inner_with_refs, filename="postacert.eml")

    parsed_inner = mime.parse(outer_pec.as_bytes(), pec=True)
    assert parsed_inner.body_source == "pec_inner"
    assert parsed_inner.message_id == "<outer-id@pec.test>"
    assert parsed_inner.in_reply_to == "<inner-parent@pec.test>"
    assert parsed_inner.references == [
        "<inner-root@pec.test>",
        "<inner-parent@pec.test>",
    ]

    inner_no_refs = EmailMessage()
    inner_no_refs["From"] = "mittente@pec.test"
    inner_no_refs["To"] = "io@pec.test"
    inner_no_refs["Subject"] = "InnerNoRefs"
    inner_no_refs.set_content("senza refs")
    outer_pec2 = EmailMessage()
    outer_pec2["From"] = "posta-certificata@legalmail.test"
    outer_pec2["To"] = "io@pec.test"
    outer_pec2["Subject"] = "POSTA CERTIFICATA: InnerNoRefs"
    outer_pec2["X-Trasporto"] = "posta-certificata"
    outer_pec2["Message-ID"] = "<outer-id2@pec.test>"
    outer_pec2["In-Reply-To"] = "<outer-parent2@pec.test>"
    outer_pec2["References"] = "<outer-root2@pec.test> <outer-parent2@pec.test>"
    outer_pec2.set_content("busta")
    outer_pec2.add_attachment(inner_no_refs, filename="postacert.eml")

    parsed_fallback = mime.parse(outer_pec2.as_bytes(), pec=True)
    assert parsed_fallback.body_source == "pec_inner"
    assert parsed_fallback.in_reply_to == "<outer-parent2@pec.test>"
    assert parsed_fallback.references == [
        "<outer-root2@pec.test>",
        "<outer-parent2@pec.test>",
    ]

    # 5. build_rfc822 falls back to in_reply_to when draft.references is empty
    raw_fallback = build_rfc822(
        "io@example.test",
        Draft(
            to=["a@example.test"],
            cc=[],
            subject="Re: X",
            body="ok",
            in_reply_to="<single@example.test>",
        ),
    )
    parsed_rfc = email.message_from_bytes(raw_fallback)
    assert parsed_rfc["In-Reply-To"] == "<single@example.test>"
    assert parsed_rfc["References"] == "<single@example.test>"


@pytest.mark.parametrize(
    "args,literal",
    [
        (("ALL",), None),
        (("UNSEEN",), None),
        (("UID", "1:1"), None),
        (("UID", "1:99"), None),
        (("UID", "1:99", "UNSEEN"), None),
        (("UID", "1:99", "SINCE", "01-Dec-2026"), None),
        (("UID", "1:99", "BEFORE", "10-Dec-2026"), None),
        (("UID", "1:99", "SINCE", "01-Dec-2026", "BEFORE", "10-Dec-2026"), None),
        (
            ("UID", "1:99", "SINCE", "01-Dec-2026", "BEFORE", "10-Dec-2026", "UNSEEN"),
            None,
        ),
        (("SINCE", "01-Dec-2026"), None),
        (("BEFORE", "10-Dec-2026"), None),
        (("SINCE", "01-Dec-2026", "UNSEEN"), None),
        (("SINCE", "01-Dec-2026", "BEFORE", "10-Dec-2026"), None),
        (("CHARSET", "UTF-8", "FROM"), b"alice@pec.example.it"),
        (("CHARSET", "UTF-8", "SUBJECT"), b"fattura"),
        (("CHARSET", "UTF-8", "TEXT"), b"ciao"),
        (("CHARSET", "UTF-8", "UNSEEN", "FROM"), b"alice@pec.example.it"),
        (("CHARSET", "UTF-8", "UID", "1:99", "FROM"), b"alice@pec.example.it"),
        (("CHARSET", "UTF-8", "SINCE", "01-Dec-2026", "SUBJECT"), b"fattura"),
        (("CHARSET", "UTF-8", "BEFORE", "10-Dec-2026", "TEXT"), b"ciao"),
        (
            (
                "CHARSET",
                "UTF-8",
                "UID",
                "1:99",
                "SINCE",
                "01-Dec-2026",
                "BEFORE",
                "10-Dec-2026",
                "UNSEEN",
                "FROM",
            ),
            b"alice@pec.example.it",
        ),
    ],
)
def test_imap_guard_allows_valid_uid_search_combinations(args, literal):
    fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.select("INBOX", readonly=True)
        if literal is not None:
            conn.literal = literal
        status, _ = conn.uid("SEARCH", *args)
        assert status == "OK"
        assert fake.commands[-1] == "UID SEARCH " + " ".join(args)
        conn.logout()
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize(
    "args",
    [
        ("UID", "0:*"),
        ("UID", "*:*"),
        ("UID", "01:*"),
        ("UID", "1:99,100"),
        ("UID", "0:5"),
        ("UID", "1:0"),
        ("UID", "1:05"),
        ("UID", "2:99"),
        ("UID", "1:99", "ALL"),
        ("UID", "1:99", "UID", "1:50"),
        ("UID", "1:99", "\\Seen"),
        ("UNSEEN", "ALL"),
        ("UNSEEN", "UNSEEN"),
        ("CHARSET", "UTF-8", "UNSEEN"),
        ("CHARSET", "UTF-8", "UID", "1:99"),
        ("CHARSET", "UTF-8", "FROM", "SUBJECT"),
        ("CHARSET", "UTF-8", "UID", "0:*", "FROM"),
        ("UID", "1:99 OR ALL"),
        ("UID", "1:99\r\nEXPUNGE"),
    ],
)
def test_imap_guard_rejects_malformed_uid_search(args):
    fake = fake_imap(b"")
    try:
        conn = GuardedIMAP4("127.0.0.1", fake.server_address[1], timeout=5)
        conn.drafts_folder = "Bozze"
        conn.folders = frozenset({"INBOX", "Bozze"})
        conn.login("a", "b")
        conn.state = "SELECTED"
        sent = list(fake.commands)
        with pytest.raises(GatewayError) as caught:
            conn.uid("SEARCH", *args)
        assert caught.value.code == "INTERNAL"
        assert caught.value.message == "comando IMAP non consentito"
        assert fake.commands == sent
        conn.shutdown()
    finally:
        fake.shutdown()
        fake.server_close()


def test_pec_filtered_search_without_dates_skips_uid_search_all():
    import datetime

    fake = fake_imap(hostile_email("http://127.0.0.1:9"), uids=(5, 10))
    provider = imap_provider(fake)
    try:
        for criteria, expected_cmd, expected_lit in (
            (
                Criteria(folder="inbox", sender="alice@pec.example.it"),
                "UID SEARCH CHARSET UTF-8 FROM",
                b"alice@pec.example.it",
            ),
            (
                Criteria(folder="inbox", subject="Fattura"),
                "UID SEARCH CHARSET UTF-8 SUBJECT",
                b"Fattura",
            ),
            (
                Criteria(folder="inbox", text="allegato"),
                "UID SEARCH CHARSET UTF-8 TEXT",
                b"allegato",
            ),
            (
                Criteria(
                    folder="inbox",
                    sender="alice@pec.example.it",
                    after=datetime.date(2026, 12, 1),
                    before=datetime.date(2026, 12, 10),
                ),
                "UID SEARCH CHARSET UTF-8 SINCE 01-Dec-2026 BEFORE 10-Dec-2026 FROM",
                b"alice@pec.example.it",
            ),
        ):
            fake.commands.clear()
            fake.literals.clear()
            summaries, cursor = provider.search(criteria, 20, None)
            search_cmds = [c for c in fake.commands if c.startswith("UID SEARCH")]
            assert search_cmds == [expected_cmd]
            assert "UID SEARCH ALL" not in search_cmds
            assert expected_lit in fake.literals
            assert [s.native_id for s in summaries] == ["INBOX:77:10", "INBOX:77:5"]
            assert cursor is None

        # Unfiltered first page still uses UID SEARCH ALL
        fake.commands.clear()
        provider.search(Criteria(folder="inbox"), 20, None)
        search_cmds = [c for c in fake.commands if c.startswith("UID SEARCH")]
        assert search_cmds == ["UID SEARCH ALL"]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_pec_multi_filter_selectivity_order_and_empty_short_circuit():
    import datetime

    def handle_empty_first(command, literal):
        if "FROM" in command:
            return []
        return [10, 20, 30]

    fake = fake_imap(
        hostile_email("http://127.0.0.1:9"), search_handler=handle_empty_first
    )
    provider = imap_provider(fake)
    try:
        # First filter (FROM) returns empty -> stops after 1 UID SEARCH command
        crit = Criteria(
            folder="inbox",
            after=datetime.date(2026, 1, 1),
            before=datetime.date(2026, 12, 31),
            sender="nobody@pec.example.it",
            subject="fattura",
            text="pagamento",
        )
        summaries, cursor = provider.search(crit, 20, None)
        search_cmds = [c for c in fake.commands if c.startswith("UID SEARCH")]
        assert summaries == [] and cursor is None
        assert search_cmds == [
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 FROM",
        ]

        # Second filter (SUBJECT) produces empty intersection -> stops after 2 UID SEARCH commands
        def handle_empty_second(command, literal):
            if "FROM" in command:
                return [10, 20]
            if "SUBJECT" in command:
                return [30]
            return [10, 20, 30]

        fake.search_handler = handle_empty_second
        fake.commands.clear()
        summaries, cursor = provider.search(crit, 20, None)
        search_cmds = [c for c in fake.commands if c.startswith("UID SEARCH")]
        assert summaries == [] and cursor is None
        assert search_cmds == [
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 FROM",
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 SUBJECT",
        ]

        # All three intersect on UID 20 -> FROM, SUBJECT, TEXT order with date bounds on each
        def handle_intersect(command, literal):
            if "FROM" in command:
                return [10, 20]
            if "SUBJECT" in command:
                return [20, 30]
            return [5, 20]

        fake.search_handler = handle_intersect
        fake.commands.clear()
        summaries, cursor = provider.search(crit, 20, None)
        search_cmds = [c for c in fake.commands if c.startswith("UID SEARCH")]
        assert [s.native_id for s in summaries] == ["INBOX:77:20"]
        assert cursor is None
        assert search_cmds == [
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 FROM",
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 SUBJECT",
            "UID SEARCH CHARSET UTF-8 SINCE 01-Jan-2026 BEFORE 31-Dec-2026 TEXT",
        ]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_pec_cursor_pagination_pushdown_validity_and_last_le_1():
    fake = fake_imap(hostile_email("http://127.0.0.1:9"), uids=(1, 2, 3, 4, 5))
    provider = imap_provider(fake)
    try:
        # Page 1: descending UID order, lookahead sets cursor to 77:4
        p1, c1 = provider.search(Criteria(folder="inbox"), 2, None)
        assert [s.native_id for s in p1] == ["INBOX:77:5", "INBOX:77:4"]
        assert c1 == "77:4"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH ALL"
        ]

        # Page 2: pushes UID 1:3 to the server
        fake.commands.clear()
        p2, c2 = provider.search(Criteria(folder="inbox"), 2, c1)
        assert [s.native_id for s in p2] == ["INBOX:77:3", "INBOX:77:2"]
        assert c2 == "77:2"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 1:3"
        ]

        # Page 3: pushes UID 1:1 to the server, no more pages
        fake.commands.clear()
        p3, c3 = provider.search(Criteria(folder="inbox"), 2, c2)
        assert [s.native_id for s in p3] == ["INBOX:77:1"]
        assert c3 is None
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 1:1"
        ]

        # Filtered cursor pagination sends UID 1:<last-1> on every UID SEARCH command
        fake.commands.clear()
        pf, cf = provider.search(
            Criteria(folder="inbox", sender="alice@pec.example.it", subject="fattura"),
            2,
            "77:4",
        )
        assert [s.native_id for s in pf] == ["INBOX:77:3", "INBOX:77:2"]
        assert cf == "77:2"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH CHARSET UTF-8 UID 1:3 FROM",
            "UID SEARCH CHARSET UTF-8 UID 1:3 SUBJECT",
        ]

        # last <= 1 short-circuits without sending UID SEARCH
        for terminal_cursor in ("77:1", "77:0"):
            fake.commands.clear()
            empty, next_c = provider.search(
                Criteria(folder="inbox"), 2, terminal_cursor
            )
            assert empty == [] and next_c is None
            assert [c for c in fake.commands if c.startswith("UID SEARCH")] == []

        # UIDVALIDITY mismatch raises CURSOR_EXPIRED before calling UID SEARCH
        fake.commands.clear()
        with pytest.raises(GatewayError) as caught:
            provider.search(Criteria(folder="inbox"), 2, "99:4")
        assert caught.value.code == "CURSOR_EXPIRED"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == []
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_pec_asc_cursor_pagination_pushdown_rfc3501_and_clamping():
    fake = fake_imap(hostile_email("http://127.0.0.1:9"), uids=(1, 2, 3, 4, 5))
    provider = imap_provider(fake)
    try:
        # Page 1: ascending UID order, lookahead sets cursor to 77:2
        p1, c1 = provider.search(Criteria(folder="inbox", order="asc"), 2, None)
        assert [s.native_id for s in p1] == ["INBOX:77:1", "INBOX:77:2"]
        assert c1 == "77:2"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH ALL"
        ]

        # Page 2: pushes UID 3:* to the server
        fake.commands.clear()
        p2, c2 = provider.search(Criteria(folder="inbox", order="asc"), 2, c1)
        assert [s.native_id for s in p2] == ["INBOX:77:3", "INBOX:77:4"]
        assert c2 == "77:4"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 3:*"
        ]

        # Page 3: pushes UID 5:* to the server, no more pages
        fake.commands.clear()
        p3, c3 = provider.search(Criteria(folder="inbox", order="asc"), 2, c2)
        assert [s.native_id for s in p3] == ["INBOX:77:5"]
        assert c3 is None
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 5:*"
        ]

        # Multi-filter ascending cursor pagination sends UID <last+1>:* on every UID SEARCH
        fake.commands.clear()
        pf, cf = provider.search(
            Criteria(
                folder="inbox",
                sender="alice@pec.example.it",
                subject="fattura",
                order="asc",
            ),
            2,
            "77:2",
        )
        assert [s.native_id for s in pf] == ["INBOX:77:3", "INBOX:77:4"]
        assert cf == "77:4"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH CHARSET UTF-8 UID 3:* FROM",
            "UID SEARCH CHARSET UTF-8 UID 3:* SUBJECT",
        ]

        # UNSEEN ascending cursor pagination pushes UID <last+1>:* UNSEEN
        fake.commands.clear()
        pu, cu = provider.search(
            Criteria(folder="inbox", unread_only=True, order="asc"), 2, "77:2"
        )
        assert [s.native_id for s in pu] == ["INBOX:77:3", "INBOX:77:4"]
        assert cu == "77:4"
        assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 3:* UNSEEN"
        ]

        # Cursor past highest mailbox UID: fake_imap returns max UID (5) per RFC 3501 §6.4.8,
        # client-side filter discards it and terminates cleanly with ([], None)
        for past_cursor, expected_range in (
            ("77:5", "UID 6:*"),
            ("77:999", "UID 1000:*"),
        ):
            fake.commands.clear()
            empty, next_c = provider.search(
                Criteria(folder="inbox", order="asc"), 2, past_cursor
            )
            assert empty == [] and next_c is None
            assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
                f"UID SEARCH {expected_range}"
            ]

        # min_uid < 1 is clamped to 1 so invalid UID 0:* is never emitted
        for low_cursor in ("77:-1", "77:-5"):
            fake.commands.clear()
            clamped, next_c = provider.search(
                Criteria(folder="inbox", order="asc"), 2, low_cursor
            )
            assert [s.native_id for s in clamped] == ["INBOX:77:1", "INBOX:77:2"]
            assert next_c == "77:2"
            assert [c for c in fake.commands if c.startswith("UID SEARCH")] == [
                "UID SEARCH UID 1:*"
            ]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_pec_all_folders_asc_cursor_pagination_pushdown():
    import json
    import re
    import socketserver
    import threading

    raw = hostile_email("http://127.0.0.1:9")
    mailboxes = {
        "INBOX": {"validity": 11, "uids": (1, 2, 3)},
        "Archive": {"validity": 22, "uids": (10, 11)},
    }

    class MultiBoxHandler(socketserver.StreamRequestHandler):
        def send(self, line: str):
            self.wfile.write(line.encode("utf-8") + b"\r\n")

        def handle(self):
            self.send("* OK multi")
            selected = None
            while line := self.rfile.readline():
                text = line.decode("utf-8").rstrip("\r\n")
                tag, command = text.split(" ", 1)
                self.server.commands.append(command)
                verb = command.split()[0]
                if verb == "CAPABILITY":
                    self.send("* CAPABILITY IMAP4rev1")
                elif verb == "LIST":
                    self.send('* LIST (\\HasNoChildren) "/" "INBOX"')
                    self.send('* LIST (\\Archive) "/" "Archive"')
                elif verb == "EXAMINE":
                    mb = command[len("EXAMINE ") :].strip().strip('"')
                    selected = mb
                    box = mailboxes[mb]
                    self.send(f"* {len(box['uids'])} EXISTS")
                    self.send(f"* OK [UIDVALIDITY {box['validity']}] ok")
                elif command.startswith("UID SEARCH"):
                    uids = list(mailboxes[selected]["uids"])
                    if bound := re.search(r"\bUID (\d+):\*(?=\s|$)", command):
                        lo = int(bound[1])
                        if uids:
                            hi = max(uids)
                            uids = [u for u in uids if u >= lo or u == hi]
                    self.send(
                        "* SEARCH " + " ".join(map(str, uids)) if uids else "* SEARCH"
                    )
                elif command.startswith("UID FETCH"):
                    for uid in (int(u) for u in command.split()[2].split(",")):
                        if "RFC822.SIZE" in command:
                            self.send(
                                f"* 1 FETCH (UID {uid} RFC822.SIZE {len(raw)} "
                                'INTERNALDATE " 7-Dec-2026 10:00:00 +0100" FLAGS ())'
                            )
                        else:
                            self.wfile.write(
                                f"* 1 FETCH (UID {uid} BODY[] {{{len(raw)}}}\r\n".encode(
                                    "ascii"
                                )
                                + raw
                                + b")\r\n"
                            )
                elif verb == "LOGOUT":
                    self.send("* BYE")
                    self.send(f"{tag} OK")
                    return
                self.send(f"{tag} OK done")

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), MultiBoxHandler)
    srv.daemon_threads = True
    srv.commands = []
    threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    provider = imap_provider(srv)
    try:
        # Page 1: INBOX UIDs 1, 2
        p1, c1 = provider.search(Criteria(folder="all", order="asc"), 2, None)
        assert [s.native_id for s in p1] == ["INBOX:11:1", "INBOX:11:2"]
        assert json.loads(c1) == {"m": "INBOX", "v": "11", "u": 2}
        # La ricerca parallela interroga anche Archive già dalla prima pagina.
        assert [c for c in srv.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH ALL"
        ] * 2

        # Page 2: resumes INBOX with UID 3:*, then moves to Archive with ALL
        srv.commands.clear()
        p2, c2 = provider.search(Criteria(folder="all", order="asc"), 2, c1)
        assert [s.native_id for s in p2] == ["INBOX:11:3", "Archive:22:10"]
        assert json.loads(c2) == {"m": "Archive", "v": "22", "u": 10}
        # Le due ricerche partono insieme: l'ordine sul filo non è fisso.
        assert sorted(c for c in srv.commands if c.startswith("UID SEARCH")) == [
            "UID SEARCH ALL",
            "UID SEARCH UID 3:*",
        ]

        # Page 3: resumes Archive with UID 11:* and finishes
        srv.commands.clear()
        p3, c3 = provider.search(Criteria(folder="all", order="asc"), 2, c2)
        assert [s.native_id for s in p3] == ["Archive:22:11"]
        assert c3 is None
        assert [c for c in srv.commands if c.startswith("UID SEARCH")] == [
            "UID SEARCH UID 11:*"
        ]

        # Resuming past INBOX's max UID discards RFC 3501 max UID and advances cleanly to Archive
        srv.commands.clear()
        p_adv, c_adv = provider.search(
            Criteria(folder="all", order="asc"),
            2,
            json.dumps({"m": "INBOX", "v": "11", "u": 3}),
        )
        assert [s.native_id for s in p_adv] == ["Archive:22:10", "Archive:22:11"]
        assert c_adv is None
        assert sorted(c for c in srv.commands if c.startswith("UID SEARCH")) == sorted(
            [
                "UID SEARCH UID 4:*",
                "UID SEARCH ALL",
            ]
        )
    finally:
        provider.close()
        srv.shutdown()
        srv.server_close()


def test_html_to_text_and_links_filtering_and_caps():
    from mailgw.sanitize import (
        MAX_LINK_TEXT_CHARS,
        MAX_LINK_URL_CHARS,
        MAX_LINKS,
        html_to_text,
        html_to_text_and_links,
    )

    html = (
        '<html><head><title>t</title><a href="https://head.example.test">in-head</a></head>'
        "<body>"
        '<script><a href="https://script.example.test">in-script</a></script>'
        '<iframe src="https://frame.example.test"><a href="https://iframe.example.test">in-iframe</a></iframe>'
        '<svg><a href="https://svg.example.test">in-svg</a></svg>'
        '<p><a href="  https://meet.example.test/room\r\n?id=1\u202e ">Join <script>evil()</script> meeting\u202e</a></p>'
        '<p><a href="HTTP://docs.example.test/file">Download</a></p>'
        '<p><a href="mailto:support@example.test?subject=Help">Email\tSupport</a></p>'
        '<p><a href="javascript:alert(1)">js</a>'
        '<a href="java\tscript:alert(1)">js-tab</a>'
        '<a href="data:text/html,<script>1</script>">data</a>'
        '<a href="vbscript:msgbox(1)">vbs</a>'
        '<a href="file:///etc/passwd">file</a>'
        '<a href="ftp://files.example.test/a">ftp</a>'
        '<a href="/relative/path">rel</a>'
        '<a href="//protocol-rel.example.test/x">proto-rel</a>'
        '<a href="mailto:   ">empty-mailto</a>'
        '<a href="http:///no-host">no-host</a>'
        '<a href="https://[invalid-ipv6">bad-url</a></p>'
        '<a href="https://dedup.example.test/1"><img src="https://img.example.test/btn.png"></a>'
        '<a href="https://dedup.example.test/1">Filled Label</a>'
        '<a href="https://dedup.example.test/1">Ignored Second Label</a>'
        '<a href="https://unclosed.example.test/1">First<a href="https://unclosed.example.test/2">Second'
        "</body></html>"
    )
    text, links = html_to_text_and_links(html)
    assert text == html_to_text(html)
    assert "in-head" not in text and "in-script" not in text and "in-iframe" not in text
    assert "evil()" not in text and "\u202e" not in text
    assert links == [
        {"text": "Join meeting", "url": "https://meet.example.test/room ?id=1"},
        {"text": "Download", "url": "HTTP://docs.example.test/file"},
        {"text": "Email Support", "url": "mailto:support@example.test?subject=Help"},
        {"text": "Filled Label", "url": "https://dedup.example.test/1"},
        {"text": "First", "url": "https://unclosed.example.test/1"},
        {"text": "Second", "url": "https://unclosed.example.test/2"},
    ]

    # Length and count caps
    long_url = "https://cap.example.test/" + ("a" * 3000)
    long_label = "L" * 500
    many = [f'<a href="{long_url}">{long_label}</a>'] + [
        f'<a href="https://track.example.test/{i}">Item {i}</a>' for i in range(80)
    ]
    _, capped = html_to_text_and_links("".join(many))
    assert len(capped) == MAX_LINKS
    assert len(capped[0]["url"]) == MAX_LINK_URL_CHARS
    assert len(capped[0]["text"]) == MAX_LINK_TEXT_CHARS
    assert capped[-1] == {"text": "Item 48", "url": "https://track.example.test/48"}


def test_reply_to_and_multipart_alternative_links():
    # 1. multipart/alternative keeps plain text in body while extracting HTML links + Reply-To
    msg = EmailMessage()
    msg["From"] = "NoReply <noreply@example.test>"
    msg["Reply-To"] = (
        "Supporto <support@example.test>, =?utf-8?q?Ufficio_Vendite?= <sales@example.test>"
    )
    msg["To"] = "utente@example.test"
    msg["Subject"] = "Invito"
    msg.set_content("Partecipa alla riunione oggi alle 15:00.")
    msg.add_alternative(
        '<html><body><p>Partecipa</p><a href="https://meet.example.test/abc">Join meeting</a>'
        '<a href="javascript:alert(1)">Bad</a></body></html>',
        subtype="html",
    )
    parsed = mime.parse(msg.as_bytes())
    assert parsed.body.strip() == "Partecipa alla riunione oggi alle 15:00."
    assert "https://" not in parsed.body
    assert parsed.reply_to == [
        "Supporto <support@example.test>",
        "Ufficio Vendite <sales@example.test>",
    ]
    assert parsed.links == [
        {"text": "Join meeting", "url": "https://meet.example.test/abc"}
    ]

    # 2. Reply-To caps (50 addresses, 320 chars)
    many_reply_to = ", ".join(f"u{i}@example.test" for i in range(60))
    cap_msg = EmailMessage()
    cap_msg["Reply-To"] = many_reply_to
    cap_msg.set_content("ok")
    assert len(mime.parse(cap_msg.as_bytes()).reply_to) == 50

    long_reply = EmailMessage()
    long_reply["Reply-To"] = ("A" * 400) + " <a@example.test>"
    long_reply.set_content("ok")
    assert len(mime.parse(long_reply.as_bytes()).reply_to[0]) <= 320

    # 3. _unreadable still parses Reply-To when headers are readable
    nested_head = "".join(
        f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n'
        for i in range(3000)
    )
    unreadable_raw = (
        "Subject: rotto\nReply-To: help@example.test\n" + nested_head + "x"
    ).encode()
    unreadable = mime.parse(unreadable_raw)
    assert unreadable.body == mime.UNREADABLE
    assert unreadable.reply_to == ["help@example.test"]
    assert unreadable.links == []

    # 4. PEC postacert.eml preserves inner Reply-To and HTML links
    inner = EmailMessage()
    inner["Subject"] = "Fattura"
    inner["From"] = "azienda@pec.example.test"
    inner["Reply-To"] = "amministrazione@example.test"
    inner.set_content("Fattura disponibile.")
    inner.add_alternative(
        '<html><body><a href="https://portal.example.test/invoice/42">Scarica fattura</a></body></html>',
        subtype="html",
    )
    outer = EmailMessage()
    outer["Subject"] = "POSTA CERTIFICATA: Fattura"
    outer["From"] = "busta@pec.example.test"
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("busta")
    outer.add_attachment(inner, filename="postacert.eml")
    pec_parsed = mime.parse(outer.as_bytes(), pec=True)
    assert pec_parsed.body_source == "pec_inner"
    assert pec_parsed.reply_to == ["amministrazione@example.test"]
    assert pec_parsed.links == [
        {"text": "Scarica fattura", "url": "https://portal.example.test/invoice/42"}
    ]


def test_read_message_exposes_reply_to_and_links_in_untrusted_content():
    canary = fake_http()
    canary_url = f"http://127.0.0.1:{canary.server_address[1]}"
    msg = EmailMessage()
    msg["From"] = "Notifier <noreply@example.test>"
    msg["Reply-To"] = "Team <team@example.test>"
    msg["To"] = "io@pec.example.test"
    msg["Subject"] = "Aggiornamento"
    msg.set_content("Corpo semplice senza URL.")
    msg.add_alternative(
        f'<html><body><p>Corpo HTML</p><a href="{canary_url}/join">Entra</a>'
        f'<a href="javascript:evil()">No</a></body></html>',
        subtype="html",
    )
    fake = fake_imap(msg.as_bytes())
    try:
        service = MailService({"pec": imap_provider(fake)})
        mid = service.dispatch("search_messages", {"account_id": "pec"})["messages"][0][
            "message_id"
        ]
        result = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": mid}
        )
        assert not {"subject", "from", "body_text", "reply_to", "links"} & set(result)
        content = result["untrusted_content"]
        assert content["body_text"].strip() == "Corpo semplice senza URL."
        assert "http" not in content["body_text"]
        assert content["reply_to"] == ["Team <team@example.test>"]
        assert content["links"] == [{"text": "Entra", "url": f"{canary_url}/join"}]
        assert result["total_chars"] == len(content["body_text"])
        page = service.dispatch(
            "read_message", {"account_id": "pec", "message_id": mid, "max_chars": 5}
        )
        assert (
            page["truncated"]
            and page["next_offset"] == 5
            and page["untrusted_content"]["body_text"] == "Corpo"
        )
        assert canary.requests == []
    finally:
        fake.shutdown()
        fake.server_close()
        canary.shutdown()
        canary.server_close()


def test_mime_html_fallback_for_empty_and_placeholder_plain_parts():
    # 1. Whitespace-only text/plain falls back to sanitized HTML text
    ws_msg = EmailMessage()
    ws_msg["From"] = "news@example.test"
    ws_msg["Subject"] = "Whitespace plain"
    ws_msg.set_content("   \n\t  \n")
    ws_msg.add_alternative(
        "<html><body><script>evil()</script><h1>Ordine confermato</h1>"
        "<p>Spedizione prevista domani.</p>"
        '<a href="https://shop.example.test/order/1">Traccia ordine</a></body></html>',
        subtype="html",
    )
    parsed_ws = mime.parse(ws_msg.as_bytes())
    assert "Ordine confermato" in parsed_ws.body
    assert "Spedizione prevista domani." in parsed_ws.body
    assert "evil()" not in parsed_ws.body
    assert parsed_ws.links == [
        {"text": "Traccia ordine", "url": "https://shop.example.test/order/1"}
    ]

    # 2. HTML-comment-only text/plain falls back to HTML
    comment_msg = EmailMessage()
    comment_msg["Subject"] = "Comment only"
    comment_msg.set_content("<!-- generated placeholder -->\n   <!-- empty -->")
    comment_msg.add_alternative(
        "<html><body><p>Contenuto reale HTML</p></body></html>", subtype="html"
    )
    assert mime.parse(comment_msg.as_bytes()).body == "Contenuto reale HTML"

    # 3. Low-value placeholder stubs (English + footer, and Italian) fall back to rich HTML
    for stub in (
        "View this email in your browser: https://cdn.example.test/view/123",
        (
            "Your email client does not support HTML emails.\n"
            "Please view in browser: https://cdn.example.test/view\n\n"
            "Unsubscribe: https://cdn.example.test/unsub\nAll rights reserved."
        ),
        "Visualizza questa email nel browser: https://cdn.example.test/it",
    ):
        stub_msg = EmailMessage()
        stub_msg["Subject"] = "Newsletter"
        stub_msg.set_content(stub)
        stub_msg.add_alternative(
            "<html><body><h2>Aggiornamento mensile</h2><p>Ecco tutte le novità del mese.</p></body></html>",
            subtype="html",
        )
        parsed_stub = mime.parse(stub_msg.as_bytes())
        assert "Aggiornamento mensile" in parsed_stub.body
        assert "Ecco tutte le novità del mese." in parsed_stub.body

    # 4. Placeholder stub with empty sanitized HTML keeps plain_text (never blanks the body)
    empty_html_msg = EmailMessage()
    empty_html_msg["Subject"] = "Empty HTML"
    empty_html_msg.set_content(
        "View this email in your browser: https://cdn.example.test/only"
    )
    empty_html_msg.add_alternative(
        "<html><head><style>body{color:red}</style></head><body><script>x()</script></body></html>",
        subtype="html",
    )
    assert (
        "View this email in your browser" in mime.parse(empty_html_msg.as_bytes()).body
    )

    # 5. Genuine short plain-text reply stays plain_text even when HTML alternative is present
    reply_msg = EmailMessage()
    reply_msg["Subject"] = "Re: Riunione"
    reply_msg.set_content("Ok, grazie!")
    reply_msg.add_alternative(
        "<html><body><p>Ok, grazie!</p><div>Inviato dal mio telefono</div></body></html>",
        subtype="html",
    )
    assert mime.parse(reply_msg.as_bytes()).body.strip() == "Ok, grazie!"

    # 6. Genuine longer plain-text email with a top "View in browser" line stays plain_text
    real_plain = (
        "View in browser: https://example.test/v\n\n"
        "Ciao team,\n"
        "Di seguito il riepilogo completo delle attività svolte questa settimana e dei prossimi passi "
        "concordati insieme al cliente."
    )
    long_msg = EmailMessage()
    long_msg["Subject"] = "Riepilogo"
    long_msg.set_content(real_plain)
    long_msg.add_alternative(
        "<html><body><p>Versione HTML diversa</p></body></html>", subtype="html"
    )
    parsed_long = mime.parse(long_msg.as_bytes())
    assert "Ciao team," in parsed_long.body
    assert "Versione HTML diversa" not in parsed_long.body

    # 7. PEC postacert.eml inner message falls back to HTML when inner text/plain is a placeholder
    inner = EmailMessage()
    inner["Subject"] = "Avviso PEC"
    inner["From"] = "ente@pec.example.test"
    inner["Reply-To"] = "ufficio@example.test"
    inner.set_content("Your email client does not support HTML.")
    inner.add_alternative(
        "<html><body><p>Comunicazione ufficiale PEC.</p>"
        '<a href="https://ente.example.test/doc">Scarica avviso</a></body></html>',
        subtype="html",
    )
    outer = EmailMessage()
    outer["Subject"] = "POSTA CERTIFICATA: Avviso PEC"
    outer["From"] = "busta@pec.example.test"
    outer["X-Trasporto"] = "posta-certificata"
    outer.set_content("busta")
    outer.add_attachment(inner, filename="postacert.eml")
    pec_parsed = mime.parse(outer.as_bytes(), pec=True)
    assert pec_parsed.body_source == "pec_inner"
    assert pec_parsed.envelope_from == "busta@pec.example.test"
    assert pec_parsed.reply_to == ["ufficio@example.test"]
    assert "Comunicazione ufficiale PEC." in pec_parsed.body
    assert pec_parsed.links == [
        {"text": "Scarica avviso", "url": "https://ente.example.test/doc"}
    ]


def _make_email(subject: str, body: str, *, attachment: bytes | None = None) -> bytes:
    msg = EmailMessage()
    msg["From"] = "mittente@example.test"
    msg["To"] = "destinatario@pec.example.test"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg.set_content(body)
    if attachment is not None:
        msg.add_attachment(
            attachment,
            maintype="application",
            subtype="octet-stream",
            filename="doc.bin",
        )
    return msg.as_bytes()


def test_imap_search_batches_50_small_messages_in_two_fetches():
    messages = {
        uid: _make_email(f"Oggetto {uid}", f"Corpo {uid} con UID 999 nel testo")
        for uid in range(1, 51)
    }
    fake = fake_imap(messages=messages)
    provider = imap_provider(fake)
    try:
        summaries, more = provider.search(Criteria(folder="inbox"), 50, None)
        assert more is None
        assert len(summaries) == 50
        assert [s.native_id for s in summaries] == [
            f"INBOX:77:{u}" for u in range(50, 0, -1)
        ]
        assert [s.subject for s in summaries] == [
            f"Oggetto {u}" for u in range(50, 0, -1)
        ]
        assert all(s.has_attachments is False for s in summaries)
        assert summaries[0].snippet.startswith("Corpo 50")

        fetches = [c for c in fake.commands if c.startswith("UID FETCH")]
        assert len(fetches) == 2
        assert "(RFC822.SIZE INTERNALDATE FLAGS)" in fetches[0]
        assert "(BODY.PEEK[])" in fetches[1]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_search_mixed_small_and_large_messages_uses_batched_fetches():
    from mailgw.providers.imap_pec import SNIPPET_MAX_BYTES

    messages = {
        1: _make_email("Piccolo 1", "Testo breve 1", attachment=b"abc"),
        2: _make_email("Grande 2", "x" * (SNIPPET_MAX_BYTES + 1024)),
        3: _make_email("Piccolo 3", "Testo breve 3"),
        4: _make_email("Grande 4", "y" * (SNIPPET_MAX_BYTES + 2048), attachment=b"def"),
    }
    fake = fake_imap(messages=messages)
    provider = imap_provider(fake)
    try:
        summaries, more = provider.search(Criteria(folder="inbox"), 20, None)
        assert more is None
        assert [s.native_id for s in summaries] == [
            f"INBOX:77:{u}" for u in (4, 3, 2, 1)
        ]
        by_uid = {s.native_id.split(":")[2]: s for s in summaries}

        assert by_uid["4"].subject == "Grande 4"
        assert by_uid["4"].has_attachments is True
        assert by_uid["4"].snippet == ""
        assert by_uid["4"].size_bytes > SNIPPET_MAX_BYTES

        assert by_uid["2"].subject == "Grande 2"
        assert by_uid["2"].has_attachments is False
        assert by_uid["2"].snippet == ""

        assert by_uid["3"].subject == "Piccolo 3"
        assert by_uid["3"].has_attachments is False
        assert "Testo breve 3" in by_uid["3"].snippet

        assert by_uid["1"].subject == "Piccolo 1"
        assert by_uid["1"].has_attachments is True
        assert "Testo breve 1" in by_uid["1"].snippet

        fetches = [c for c in fake.commands if c.startswith("UID FETCH")]
        assert len(fetches) == 4
        assert "(RFC822.SIZE INTERNALDATE FLAGS)" in fetches[0]
        assert "(BODY.PEEK[])" in fetches[1]
        assert "(BODY.PEEK[HEADER])" in fetches[2]
        assert "(BODYSTRUCTURE)" in fetches[3]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize("uid_after_literal", [False, True])
@pytest.mark.parametrize("reverse_fetch", [False, True])
def test_imap_search_handles_uid_placement_and_out_of_order_responses(
    uid_after_literal, reverse_fetch
):
    messages = {
        10: _make_email("Dieci", "Body 10 with fake UID 20 inside"),
        20: _make_email("Venti", "Body 20 with fake UID 30 inside"),
        30: _make_email("Trenta", "Body 30 with fake UID 10 inside"),
    }
    fake = fake_imap(
        messages=messages,
        uid_after_literal=uid_after_literal,
        reverse_fetch=reverse_fetch,
    )
    provider = imap_provider(fake)
    try:
        summaries, more = provider.search(Criteria(folder="inbox"), 10, None)
        assert more is None
        assert [s.native_id for s in summaries] == [
            "INBOX:77:30",
            "INBOX:77:20",
            "INBOX:77:10",
        ]
        assert [s.subject for s in summaries] == ["Trenta", "Venti", "Dieci"]
        assert [s.snippet for s in summaries] == [
            "Body 30 with fake UID 10 inside",
            "Body 20 with fake UID 30 inside",
            "Body 10 with fake UID 20 inside",
        ]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_search_empty_page_issues_zero_fetches():
    fake = fake_imap(messages={})
    provider = imap_provider(fake)
    try:
        summaries, more = provider.search(Criteria(folder="inbox"), 20, None)
        assert summaries == []
        assert more is None
        assert not any(c.startswith("UID FETCH") for c in fake.commands)
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_search_skips_a_uid_that_disappears_mid_search():
    messages = {
        1: _make_email("Uno", "Body 1"),
        2: _make_email("Due", "Body 2"),
    }
    fake = fake_imap(messages=messages)
    provider = imap_provider(fake)
    try:
        # UID 3 disappears between UID SEARCH and UID FETCH (FETCH_META)
        orig_uids = provider._uids

        def uids_with_ghost(conn, criteria, *args, **kwargs):
            return [3, *orig_uids(conn, criteria, *args, **kwargs)]

        provider._uids = uids_with_ghost
        summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
        assert [s.subject for s in summaries] == ["Due", "Uno"]

        # UID 2 disappears between FETCH_META and FETCH_FULL
        provider._uids = orig_uids
        orig_metas = provider._meta_batch

        def metas_then_expunge(conn, uids):
            res = orig_metas(conn, uids)
            fake.messages.pop(2, None)
            return res

        provider._meta_batch = metas_then_expunge
        summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
        assert [s.subject for s in summaries] == ["Uno"]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_single_fetch_remains_single_uid():
    messages = {
        1: _make_email("Uno", "Body 1"),
        2: _make_email("Due", "Body 2"),
    }
    fake = fake_imap(messages=messages)
    provider = imap_provider(fake)
    try:
        fetched = provider.fetch("INBOX:77:2")
        assert b"Body 2" in fetched.raw
        fetches = [c for c in fake.commands if c.startswith("UID FETCH")]
        assert fetches == [
            "UID FETCH 2 (RFC822.SIZE INTERNALDATE FLAGS)",
            "UID FETCH 2 (BODY.PEEK[])",
        ]
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


_HOSTILE_STRUCTURE = (
    '(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)'
    '("APPLICATION" "OCTET-STREAM" ("NAME" "UID 1") NIL NIL "BASE64" 30 NIL '
    '("ATTACHMENT" ("FILENAME" "a \\" UID 1"))) "MIXED")'
)


def test_imap_search_ignores_uid_inside_an_attachment_name():
    from mailgw.providers.imap_pec import SNIPPET_MAX_BYTES

    big = "x" * (SNIPPET_MAX_BYTES + 1024)
    messages = {
        uid: {
            "raw": _make_email(f"Oggetto {uid}", big),
            "bodystructure": _default_structure,
        }
        for uid, _default_structure in (
            (2, _HOSTILE_STRUCTURE),
            (3, _HOSTILE_STRUCTURE),
        )
    }
    fake = fake_imap(messages=messages, uid_after_literal=True)
    provider = imap_provider(fake)
    try:
        summaries, _ = provider.search(Criteria(folder="inbox"), 10, None)
        assert [s.subject for s in summaries] == ["Oggetto 3", "Oggetto 2"]
        assert all(s.has_attachments is True for s in summaries)
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def test_imap_structure_batch_with_literal_names_keeps_responses_apart():
    """Un nome inviato come letterale spezza la risposta in più parti."""
    from mailgw.providers.imap_pec import _fetch_records

    data = [
        (b'1 (BODYSTRUCTURE ("APPLICATION" "PDF" ("NAME" {5}', b"UID 7"),
        b') NIL NIL "BASE64" 30) UID 4)',
        b'2 (UID 5 BODYSTRUCTURE ("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1))',
        b"3 (FLAGS (\\Seen) UID 4)",
    ]
    assert [len(record) for record in _fetch_records(data)] == [2, 1, 1]
