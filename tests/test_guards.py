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
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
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


@pytest.mark.parametrize(
    "module,method,path",
    [
        (gmail, "POST", "/gmail/v1/users/me/messages/send"),
        (gmail, "POST", "/gmail/v1/users/me/drafts/send"),
        (gmail, "POST", "/gmail/v1/users/me/messages/1/trash"),
        (gmail, "POST", "/gmail/v1/users/me/messages/1/modify"),
        (gmail, "DELETE", "/gmail/v1/users/me/messages/1"),
        (outlook, "POST", "/v1.0/me/sendMail"),
        (outlook, "POST", "/v1.0/me/messages/1/send"),
        (outlook, "POST", "/v1.0/me/messages/1/move"),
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


def test_peer_uid_is_real():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with left, right:
        assert peer_uid(left) == os.getuid()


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
