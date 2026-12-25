"""Unit and integration tests for expanded IMAP allowlist, custom hosts, and SSRF protection."""

import json
import os
import socket
import stat

import pytest

from fakes import fake_imap, hostile_email
from mailgw import accounts, appapi, config
from mailgw.errors import ConfigError, GatewayError
from mailgw.providers import imap_pec
from mailgw.providers.imap_pec import (
    ALLOWED_DRAFTS,
    ALLOWED_ENDPOINTS,
    ALLOWED_SENT,
    GuardedIMAP4,
    ImapPecProvider,
    default_folders_for_host,
)
from mailgw.service import MailService

EXPECTED_CURATED_HOSTS = {
    "imap.fastmail.com",
    "imap.mail.me.com",
    "imap.mail.yahoo.com",
    "imap.zoho.com",
    "imappro.zoho.com",
    "mail.postecert.it",
    "mail.postecertifica.it",
    "imaps.pec.aruba.it",
    "mbox.cert.legalmail.it",
    "imaps.pec.register.it",
}


# ------------------------------------------------------------------ Curated registry & defaults


def test_curated_hosts_accepted_on_993_and_unlisted_or_non_993_rejected():
    assert {h for h, p in ALLOWED_ENDPOINTS} == EXPECTED_CURATED_HOSTS
    assert all(p == 993 for _, p in ALLOWED_ENDPOINTS)

    for host in EXPECTED_CURATED_HOSTS:
        drafts, sent = default_folders_for_host(host)
        assert drafts in ALLOWED_DRAFTS
        assert sent in ALLOWED_SENT
        provider = ImapPecProvider("user@example.com", host, 993, drafts, lambda: "pw")
        assert provider._endpoint == (host, 993)
        assert provider._folders["drafts"] == drafts
        assert provider._folders["sent"] == sent

    assert default_folders_for_host("imap.mail.me.com") == ("Drafts", "Sent Messages")
    assert default_folders_for_host("imap.mail.yahoo.com") == ("Draft", "Sent")
    assert default_folders_for_host("mail.postecert.it") == ("Bozze", "Inviata")
    assert default_folders_for_host("imaps.pec.aruba.it") == (
        "INBOX.Drafts",
        "INBOX.Sent",
    )
    assert default_folders_for_host("imap.custom.example") == ("Drafts", "Sent")

    # Unlisted hosts and non-993 ports must be rejected with ConfigError
    for bad_host, bad_port in [
        ("imap.unlisted.example", 993),
        ("127.0.0.1", 993),
        ("imap.fastmail.com", 143),
        ("imap.mail.me.com", 587),
        ("mail.postecert.it", 995),
    ]:
        with pytest.raises(ConfigError):
            ImapPecProvider(
                "user@example.com", bad_host, bad_port, "Drafts", lambda: "pw"
            )


# ------------------------------------------------------------------ config.py custom hosts


def test_parse_allowed_imap_hosts_merges_valid_public_hosts():
    merged = config.parse_allowed_imap_hosts(
        ["IMAP.Custom-Corp.COM", "mail.example.org"]
    )
    assert ALLOWED_ENDPOINTS.issubset(merged)
    assert ("imap.custom-corp.com", 993) in merged
    assert ("mail.example.org", 993) in merged
    assert config.parse_allowed_imap_hosts(None) == ALLOWED_ENDPOINTS
    assert config.parse_allowed_imap_hosts([]) == ALLOWED_ENDPOINTS


@pytest.mark.parametrize(
    "bad_value",
    [
        "imap.example.com",
        {"host": "imap.example.com"},
        123,
        [123],
        [""],
        ["   "],
        [" imap.example.com"],
        ["imap.example.com "],
        ["127.0.0.1"],
        ["10.0.0.1"],
        ["93.184.216.34"],
        ["::1"],
        ["[::1]"],
        ["2001:db8::1"],
        ["localhost"],
        ["mail.localhost"],
        ["mail.local"],
        ["mail.localdomain"],
        ["mail.internal"],
        ["mail.home.arpa"],
        ["singlelabel"],
        ["imap.example.com:993"],
        ["imaps://imap.example.com"],
        ["*.example.com"],
        ["imap.example.com."],
        ["-bad.example.com"],
        ["bad-.example.com"],
        ["imap..example.com"],
        ["imap.123"],
    ],
)
def test_parse_allowed_imap_hosts_rejects_malformed_or_ip_literals(bad_value):
    with pytest.raises(ConfigError):
        config.parse_allowed_imap_hosts(bad_value)


def test_config_load_allows_custom_hosts_in_accounts_json(tmp_path, monkeypatch):
    secrets_dir = tmp_path / "secrets"
    state_dir = tmp_path / "state"
    secrets_dir.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    accounts_file = state_dir / "accounts.json"
    cfg_path = tmp_path / "config.json"

    custom_account = {
        "type": "pec",
        "address": "me@custom-corp.example",
        "host": "imap.custom-corp.example",
        "port": 993,
        "drafts_folder": "Drafts",
        "secret_name": "corp-pec",
    }
    accounts_file.write_text(json.dumps({"accounts": {"corp": custom_account}}))
    os.chmod(accounts_file, 0o600)

    raw = {
        "socket_path": str(tmp_path / "s.sock"),
        "allowed_uids": [os.getuid()],
        "secrets_dir": str(secrets_dir),
        "accounts_file": str(accounts_file),
        "allowed_imap_hosts": ["imap.custom-corp.example"],
    }
    cfg_path.write_text(json.dumps(raw))
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)

    loaded = config.load(str(cfg_path))
    assert "corp" in loaded.accounts
    assert ("imap.custom-corp.example", 993) in loaded.allowed_imap_endpoints
    assert loaded.accounts["corp"]._folders["sent"] == "Sent"

    # Without allowed_imap_hosts, loading the same accounts.json must fail
    raw.pop("allowed_imap_hosts")
    cfg_path.write_text(json.dumps(raw))
    with pytest.raises(ConfigError):
        config.load(str(cfg_path))


# ------------------------------------------------------------------ tls_connect SSRF protection


@pytest.mark.parametrize(
    "bad_ips",
    [
        ["127.0.0.1"],
        ["127.0.0.2"],
        ["::1"],
        ["10.0.0.1"],
        ["172.16.0.1"],
        ["192.168.1.1"],
        ["169.254.169.254"],
        ["100.64.0.1"],
        ["0.0.0.0"],
        ["224.0.0.1"],
        ["240.0.0.1"],
        ["fc00::1"],
        ["fd12:3456::1"],
        ["fe80::1"],
        ["ff02::1"],
        ["::"],
        ["::ffff:127.0.0.1"],
        ["::ffff:10.0.0.1"],
        ["::ffff:169.254.169.254"],
        # Mixed public + private DNS response must also be rejected
        ["93.184.216.34", "127.0.0.1"],
    ],
)
def test_tls_connect_blocks_non_public_ips_before_socket(monkeypatch, bad_ips):
    def fake_getaddrinfo(host, port, type=0):
        res = []
        for ip in bad_ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            res.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return res

    def must_not_connect(*args, **kwargs):
        raise AssertionError("GuardedIMAP4SSL must not be called for non-public IPs")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(imap_pec, "GuardedIMAP4SSL", must_not_connect)

    with pytest.raises(GatewayError) as exc:
        imap_pec.tls_connect("imap.custom.example", 993)
    assert exc.value.code == "PROVIDER_UNAVAILABLE"
    for ip in bad_ips:
        assert ip not in str(exc.value)


def test_tls_connect_rejects_dns_failure_and_non_993_port(monkeypatch):
    with pytest.raises(ConfigError):
        imap_pec.tls_connect("imap.fastmail.com", 143)

    def fail_dns(host, port, type=0):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(GatewayError) as exc:
        imap_pec.tls_connect("imap.fastmail.com", 993)
    assert exc.value.code == "PROVIDER_UNAVAILABLE"


@pytest.mark.parametrize(
    "public_ip,family",
    [
        ("93.184.216.34", socket.AF_INET),
        ("2606:2800:220:1:248:1893:25c8:1946", socket.AF_INET6),
    ],
)
def test_tls_connect_allows_public_ip(monkeypatch, public_ip, family):
    sockaddr = (public_ip, 993, 0, 0) if family == socket.AF_INET6 else (public_ip, 993)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)
        ],
    )
    opened = []

    class DummySSL:
        def __init__(self, host, port, ssl_context=None, timeout=None):
            opened.append((host, port, ssl_context, timeout))

    monkeypatch.setattr(imap_pec, "GuardedIMAP4SSL", DummySSL)
    imap_pec.tls_connect("imap.fastmail.com", 993)
    assert len(opened) == 1
    assert opened[0][0] == "imap.fastmail.com"
    assert opened[0][1] == 993


# ------------------------------------------------------------------ AccountStore & AppApi integration


def _make_env(tmp_path, extra_cfg=None):
    secrets_dir = tmp_path / "secrets"
    state_dir = tmp_path / "state"
    secrets_dir.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    cfg_path = tmp_path / "config.json"
    raw = {
        "socket_path": str(tmp_path / "s.sock"),
        "allowed_uids": [os.getuid()],
        "secrets_dir": str(secrets_dir),
        "accounts_file": str(state_dir / "accounts.json"),
        "providers": {},
        **(extra_cfg or {}),
    }
    cfg_path.write_text(json.dumps(raw))
    return cfg_path, secrets_dir, state_dir


def test_account_store_onboards_curated_and_custom_hosts_with_probe(
    tmp_path, monkeypatch
):
    cfg_path, secrets_dir, state_dir = _make_env(
        tmp_path,
        {"allowed_imap_hosts": ["imap.custom-corp.example"]},
    )
    store = accounts.AccountStore(
        str(cfg_path), root_check=lambda p: None, reload_service=lambda d: True
    )

    # Probe runs real ImapPecProvider against local fake IMAP (overriding only connect)
    fake = fake_imap(hostile_email("http://127.0.0.1:9"))
    real_provider = config.ImapPecProvider

    def fake_tls_provider(*args, **kwargs):
        kwargs["connect"] = lambda h, p: GuardedIMAP4(
            "127.0.0.1", fake.server_address[1], timeout=5
        )
        return real_provider(*args, **kwargs)

    monkeypatch.setattr(config, "ImapPecProvider", fake_tls_provider)
    try:
        store.add_pec(
            {
                "name": "corp1",
                "address": "me@custom-corp.example",
                "host": "imap.custom-corp.example",
                "drafts_folder": "Drafts",
                "password": "APP-PASSWORD-1",
            }
        )
        assert any(kind == "ok" for kind, _ in store.flash), store.flash
        assert any(c.startswith("EXAMINE INBOX") for c in fake.commands)
        assert not any(
            c.startswith(("APPEND", "STORE", "EXPUNGE")) for c in fake.commands
        )

        saved = config.load_accounts_file(
            str(state_dir / "accounts.json"),
            allowed_endpoints=config.parse_allowed_imap_hosts(
                ["imap.custom-corp.example"]
            ),
        )
        assert saved["corp1"]["host"] == "imap.custom-corp.example"
        assert stat.S_IMODE(os.stat(secrets_dir / "corp1-pec").st_mode) == 0o400

        # Unlisted host must be rejected before probing
        store.flash.clear()
        before_cmds = len(fake.commands)
        store.add_pec(
            {
                "name": "bad1",
                "address": "me@evil.example",
                "host": "imap.evil.example",
                "drafts_folder": "Drafts",
                "password": "APP-PASSWORD-2",
            }
        )
        assert any(kind == "err" for kind, _ in store.flash)
        assert len(fake.commands) == before_cmds
    finally:
        fake.shutdown()
        fake.server_close()


def test_account_store_probe_blocks_custom_host_resolving_to_private_ip(
    tmp_path, monkeypatch
):
    cfg_path, secrets_dir, state_dir = _make_env(
        tmp_path,
        {"allowed_imap_hosts": ["imap.internal-rebind.example"]},
    )
    store = accounts.AccountStore(
        str(cfg_path), root_check=lambda p: None, reload_service=lambda d: True
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.168.1.50", port),
            )
        ],
    )
    store.add_pec(
        {
            "name": "rebind1",
            "address": "me@internal-rebind.example",
            "host": "imap.internal-rebind.example",
            "drafts_folder": "Drafts",
            "password": "APP-PASSWORD-3",
        }
    )
    assert any(
        kind == "err" and "server IMAP non raggiungibile" in msg
        for kind, msg in store.flash
    )
    assert not any("192.168.1.50" in msg for _, msg in store.flash)
    assert not (state_dir / "accounts.json").exists()
    assert list(secrets_dir.iterdir()) == []


def test_appapi_account_list_returns_merged_curated_and_custom_hosts(tmp_path):
    cfg_path, _, state_dir = _make_env(
        tmp_path,
        {"allowed_imap_hosts": ["imap.custom-corp.example"]},
    )
    accounts_file = state_dir / "accounts.json"
    accounts_file.write_text(
        json.dumps(
            {
                "accounts": {
                    "corp": {
                        "type": "pec",
                        "address": "me@custom-corp.example",
                        "host": "imap.custom-corp.example",
                        "port": 993,
                        "drafts_folder": "Drafts",
                        "secret_name": "corp-pec",
                    }
                }
            }
        )
    )
    os.chmod(accounts_file, 0o600)

    store = accounts.AccountStore(
        str(cfg_path), root_check=lambda p: None, reload_service=lambda d: True
    )

    class StubGate:
        service = MailService({})

    api = appapi.AppApi(StubGate(), accounts=store)
    listed = api._account_list()
    assert set(listed["pec"]["hosts"]) == EXPECTED_CURATED_HOSTS | {
        "imap.custom-corp.example"
    }
    assert listed["pec"]["hosts"] == sorted(listed["pec"]["hosts"])
    assert set(listed["pec"]["drafts_folders"]) == set(ALLOWED_DRAFTS)
    assert any(a["name"] == "corp" and a["managed"] is True for a in listed["accounts"])
