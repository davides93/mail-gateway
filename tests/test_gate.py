"""Gate del servizio: proxy vero (processo) -> socket -> gate -> MailService -> server finti.

Chiavi P-256 software al posto del Secure Enclave. Nessun segreto o casella reale.
"""

import base64
import http.client
import json
import logging
import os
import secrets
import socket
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import FAKE_SECRET, Proxy, http_provider, imap_provider
from fakes import fake_http, fake_imap, hostile_email
from mailgw import config, frames, migrate
from mailgw import gate as gatemod
from mailgw import history as history_mod
from mailgw.__main__ import HISTORY_NAME, build_app
from mailgw.errors import GatewayError
from mailgw.history import History
from mailgw.providers import gmail, outlook
from mailgw.server import UnixServer
from mailgw.service import ALL_TOOLS, MailService
from mailgw.verify import KeyError_
from test_accounts import CLIENT_ID, CLIENT_SECRET, REFRESH, put, token_server  # noqa: F401
from test_flow import DRAFT, EXPECTED_TOOLS, attachment_args, first_message, raw_call


class SoftKey:
    def __init__(self, folder, name):
        self.private = str(folder / f"{name}.key")

        def run(*a):
            return subprocess.run(
                ["/usr/bin/openssl", *a], check=True, capture_output=True
            ).stdout

        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.private)
        self.pem = run("ec", "-in", self.private, "-pubout")

    def sign(self, message: bytes) -> str:
        out = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", self.private],
            input=message,
            check=True,
            capture_output=True,
        ).stdout
        return base64.b64encode(out).decode()


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    folder = tmp_path_factory.mktemp("keys")
    return SoftKey(folder, "approval"), SoftKey(folder, "channel")


@pytest.fixture
def make(short_dir, keys, token_server):  # noqa: F811
    """Costruisce il servizio come fa `main`: build_app + UnixServer(app_api=...)."""
    opened = []

    def factory(*, registered=True, ceiling=None, modes=None, **gate_kwargs):
        approval, channel = keys
        root = short_dir / str(len(opened))
        for name in ("", "secrets", "state", "etc", "task"):
            (root / name).mkdir(mode=0o700)
        raw = {
            "socket_path": str(root / "s"),
            "allowed_uids": [os.getuid()],
            "secrets_dir": str(root / "secrets"),
            "accounts_file": str(root / "state" / "accounts.json"),
            "accounts": {},
            "providers": {
                "google": {
                    "client_id_name": "google-client-id",
                    "client_secret_name": "google-client-secret",
                },
                "microsoft": {
                    "client_id_name": "microsoft-client-id",
                    "tenant": "consumers",
                },
            },
        }
        if ceiling is not None:
            raw["enabled_tools"] = ceiling
        cfg_path = root / "etc" / "config.json"
        cfg_path.write_text(json.dumps(raw))
        if modes is not None:
            path = root / "state" / "modes.json"
            path.write_text(modes if isinstance(modes, str) else json.dumps(modes))
            os.chmod(path, 0o600)

        mail = hostile_email("http://127.0.0.1:9")
        imap, gm, out = fake_imap(mail), fake_http(mail), fake_http(mail)
        providers = {
            "pec": imap_provider(imap),
            "gmail": http_provider(gmail, gmail.GmailProvider, gm),
            "outlook": http_provider(outlook, outlook.OutlookProvider, out),
        }

        def load():  # le caselle finte più quelle collegate dall'app
            current_raw = json.loads(cfg_path.read_text())
            accounts_file = current_raw["accounts_file"]
            cfg = config.build(current_raw, config.load_accounts_file(accounts_file))
            cfg.accounts = {**providers, **cfg.accounts}
            return cfg

        cfg = load()
        service = MailService(
            cfg.accounts,
            enabled_tools=sorted(cfg.enabled_tools),
            state_dir=str(root / "state"),
            secrets_dir=str(root / "secrets"),
            initial_status={n: "needs_reauth" for n in cfg.missing_secrets},
        )

        def load_keys():
            if not registered:
                raise KeyError_("non registrate")
            return approval.pem, channel.pem

        port = token_server.server_address[1]
        google = dict(
            url=f"http://127.0.0.1:{port}/g",
            hosts=frozenset({("127.0.0.1", port)}),
            loopback=True,
        )
        app = build_app(
            str(cfg_path),
            cfg,
            service,
            load=load,
            load_keys=load_keys,
            setup_kwargs={
                "root_check": lambda p: None,
                "google_kwargs": google,
                "pec_check": lambda *a: True,
            },
            **{"wait": 0.5, **gate_kwargs},
        )
        server = UnixServer(raw["socket_path"], service, [os.getuid()], app_api=app)
        server.bind()
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        proxy = Proxy(
            server.path,
            root / "task",
            launcher=("tests/testproxy.py", "--requester", "bot-a"),
        )

        class World:
            pass

        w = World()
        w.root, w.server, w.proxy, w.app, w.gate, w.service = (
            root,
            server,
            proxy,
            app,
            app.gate,
            service,
        )
        w.imap, w.gmail, w.outlook, w.task = imap, gm, out, root / "task"
        w.attachments, w.approval, w.channel = (
            w.task / "mail-attachments",
            approval,
            channel,
        )
        w.state, w.secrets, w.providers = root / "state", root / "secrets", providers
        opened.append((w, thread, (imap, gm, out)))
        return w

    yield factory
    for w, thread, fakes in opened:
        w.proxy.close()
        w.server.stop()
        thread.join(timeout=5)
        for fake in fakes:
            fake.shutdown()
            fake.server_close()


@pytest.fixture
def w(make):
    return make()


def call(w, op, params, **extra):
    return raw_call(w, {"v": 1, "id": "app", "op": op, "params": params, **extra})


def channel(w, op, args=None, key=None, salt=None, ts=None):
    text = json.dumps(args or {})
    salt, ts = salt or secrets.token_hex(16), int(time.time()) if ts is None else ts
    message = gatemod.channel_message(op, text.encode(), ts, salt)
    return call(
        w,
        op,
        {
            "args": text,
            "ts": ts,
            "salt": salt,
            "signature": (key or w.channel).sign(message),
        },
    )


def admin(w, op, args, key=None, challenge=None, sent=None):
    text = json.dumps(args)
    challenge = challenge or channel(w, "app_challenge")["result"]["challenge"]
    signature = (key or w.approval).sign(
        gatemod.admin_message(op, text.encode(), challenge)
    )
    return call(
        w,
        op,
        {
            "args": text if sent is None else json.dumps(sent),
            "challenge": challenge,
            "signature": signature,
        },
    )


def pending(w):
    return channel(w, "app_status")["result"]["pending"]


def approve(w, item, key=None):
    message = gatemod.approval_message(
        item["requester"],
        item["op"],
        item["details"].encode(),
        item["nonce"],
        item["expires"],
    )
    return call(
        w,
        "app_approve",
        {"nonce": item["nonce"], "signature": (key or w.approval).sign(message)},
    )


def history(w, **args):
    return channel(w, "app_history", args)["result"]["entries"]


def writes(w):
    return [
        c
        for c in w.imap.commands
        if c.split()[0].upper() == "APPEND" or " APPEND " in c.upper()
    ]


def test_defaults_reads_free_writes_ask(w):
    assert channel(w, "app_status")["result"]["modes"] == gatemod.DEFAULT_MODES
    expected_default_listed = [
        t for t in EXPECTED_TOOLS if gatemod.DEFAULT_MODES[t] != gatemod.OFF
    ]
    assert [
        t["name"] for t in w.proxy.rpc("tools/list")["result"]["tools"]
    ] == expected_default_listed
    first_message(w, "pec")  # lettura libera
    assert pending(w) == []


def test_draft_waits_runs_once_for_identical_request(w):
    failed, error = w.proxy.tool("create_draft", **DRAFT)
    assert failed and error["code"] == "APPROVAL_PENDING" and error["retryable"]
    assert writes(w) == []
    [item] = pending(w)
    assert item["requester"] == "bot-a"
    shown = json.loads(item["details"])
    assert shown["params"] == DRAFT and shown["context"]["account_address"]
    assert approve(w, item, key=w.channel)["error"]["code"] == "BAD_SIGNATURE"
    assert approve(w, item) == {"v": 1, "id": "app", "ok": True, "result": {}}
    assert approve(w, item)["error"]["code"] == "ALREADY_DECIDED"
    assert writes(w) == []  # si esegue quando il bot ripete
    # richiesta diversa, o stesso contenuto da un altro richiedente: nuova approvazione
    for extra, params in (
        ({"requester": "bot-a"}, {**DRAFT, "subject": "altro"}),
        ({"requester": "bot-b"}, DRAFT),
    ):
        assert (
            call(w, "create_draft", params, **extra)["error"]["code"]
            == "APPROVAL_PENDING"
        )
    assert writes(w) == []
    failed, done = w.proxy.tool("create_draft", **DRAFT)
    assert not failed, done
    assert len(writes(w)) == 1
    failed, again = w.proxy.tool(
        "create_draft", **DRAFT
    )  # stesso esito, niente seconda bozza
    assert not failed and again == done and len(writes(w)) == 1


def test_waiting_call_returns_result_when_approved(make):
    w = make(wait=20)
    result = {}
    bot = threading.Thread(target=lambda: result.update(r=call_long(w, DRAFT)))
    bot.start()
    state = channel(w, "app_events", {"since": 0})["result"]
    if not state["pending"]:
        state = channel(w, "app_events", {"since": state["version"]})["result"]
    approve(w, state["pending"][0])
    bot.join(timeout=15)
    assert result["r"][0] is False and len(writes(w)) == 1


def call_long(w, params):
    return w.proxy.tool("create_draft", **params)


def test_deny(w):
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    assert channel(w, "app_deny", {"nonce": item["nonce"]})["ok"]
    failed, error = w.proxy.tool("create_draft", **DRAFT)
    assert failed and error["code"] == "APPROVAL_DENIED" and writes(w) == []
    assert approve(w, item)["error"]["code"] == "ALREADY_DECIDED"


@pytest.mark.macos
def test_save_attachment_through_approval(w):
    args = attachment_args(w, "pec")
    failed, error = w.proxy.tool("save_attachment", **args)
    assert failed and error["code"] == "APPROVAL_PENDING"
    assert not w.attachments.exists() or not list(w.attachments.iterdir())
    [item] = pending(w)
    context = json.loads(item["details"])["context"]
    assert {"filename", "sha256", "size_bytes", "mime_type"} <= set(context)
    approve(w, item)
    failed, saved = w.proxy.tool("save_attachment", **args)
    assert not failed, saved
    assert len(list(w.attachments.iterdir())) == 1


def test_content_changed_delivers_nothing(w, monkeypatch):
    args = attachment_args(w, "pec")
    w.proxy.tool("save_attachment", **args)
    [item] = pending(w)
    approve(w, item)
    original = w.service.dispatch
    monkeypatch.setattr(
        w.service,
        "dispatch",
        lambda op, p, **kw: {**original(op, p, **kw), "sha256": "0" * 64},
    )
    failed, error = w.proxy.tool("save_attachment", **args)
    assert failed and error["code"] == "CONTENT_CHANGED"


def test_same_name_other_mailbox_delivers_nothing(w, monkeypatch):
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    approve(w, item)
    monkeypatch.setattr(w.providers["pec"], "address", "altro@example.test")
    failed, error = w.proxy.tool("create_draft", **DRAFT)
    assert failed and error["code"] == "CONTENT_CHANGED" and writes(w) == []


def test_invalid_request_is_not_shown_to_the_user(w):
    for bad in (
        {**DRAFT, "to": ["non-un-indirizzo"]},
        {**DRAFT, "body_text": "a\u2028b"},
        {**DRAFT, "account_id": "ignoto"},
    ):
        response = call(w, "create_draft", bad, requester="bot-x")
        assert response["error"]["code"] in ("INVALID_ARGUMENT", "UNKNOWN_ACCOUNT"), (
            response
        )
    assert pending(w) == []


def test_slow_provider_never_exceeds_wait_and_runs_once(make, monkeypatch):
    w = make(wait=0.5)
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    approve(w, item)
    release, runs = threading.Event(), []
    original = w.service.dispatch

    def slow(op, params, **kwargs):
        runs.append(op)
        release.wait(10)
        return original(op, params, **kwargs)

    monkeypatch.setattr(w.service, "dispatch", slow)
    for _ in range(2):
        started = time.monotonic()
        failed, error = w.proxy.tool("create_draft", **DRAFT)
        assert (
            failed
            and error["code"] == "APPROVAL_PENDING"
            and time.monotonic() - started < 3
        )
    # nemmeno passando a Libero la bozza in corso viene rifatta
    assert admin(w, "app_set_mode", {"tool": "create_draft", "mode": "free"})["ok"]
    release.set()
    failed, done = w.proxy.tool("create_draft", **DRAFT)
    assert not failed, done
    assert runs == ["create_draft"] and len(writes(w)) == 1
    assert gatemod.WAIT_SECONDS < 60


def test_set_mode_requires_approver_and_fresh_challenge(w):
    off = {"tool": "read_message", "mode": "off"}
    assert (
        admin(w, "app_set_mode", off, key=w.channel)["error"]["code"] == "BAD_SIGNATURE"
    )
    assert (
        admin(w, "app_set_mode", off, challenge="0" * 32)["error"]["code"]
        == "UNAUTHORIZED"
    )
    tampered = admin(w, "app_set_mode", off, sent={**off, "mode": "free"})
    assert tampered["error"]["code"] == "BAD_SIGNATURE"
    challenge = channel(w, "app_challenge")["result"]["challenge"]
    assert admin(w, "app_set_mode", off, challenge=challenge)["ok"]
    assert (
        admin(w, "app_set_mode", off, challenge=challenge)["error"]["code"]
        == "UNAUTHORIZED"
    )
    assert (
        call(w, "app_set_mode", {"tool": "read_message", "mode": "free"})["error"][
            "code"
        ]
        == "INVALID_ARGUMENT"
    )
    assert [t["name"] for t in w.proxy.rpc("tools/list")["result"]["tools"]] == [
        t
        for t in EXPECTED_TOOLS
        if gatemod.DEFAULT_MODES[t] != gatemod.OFF
        and t not in ("read_message", "read_thread")
    ]
    response = call(w, "read_message", {"account_id": "pec", "message_id": "x"})
    assert response["error"]["code"] == "TOOL_DISABLED"
    assert os.stat(w.state / "modes.json").st_mode & 0o777 == 0o600
    # riaccendere e passare a Chiedi anche una lettura
    assert admin(w, "app_set_mode", {"tool": "read_message", "mode": "ask"})["ok"]
    assert w.gate.modes()["read_message"] == "ask"
    response = call(w, "search_messages", {"account_id": "pec"})
    assert response["ok"]
    response = call(
        w,
        "read_message",
        {
            "account_id": "pec",
            "message_id": response["result"]["messages"][0]["message_id"],
        },
    )
    assert response["error"]["code"] == "APPROVAL_PENDING"
    assert "message_subject" in json.loads(pending(w)[0]["details"])["context"]


def test_turning_a_tool_off_cancels_its_pending_requests(w):
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    assert admin(w, "app_set_mode", {"tool": "create_draft", "mode": "off"})["ok"]
    assert pending(w) == []
    assert approve(w, item)["error"]["code"] == "UNKNOWN_REQUEST"


def test_root_ceiling_locks_tool(make):
    w = make(ceiling=["list_accounts"])
    assert (
        admin(w, "app_set_mode", {"tool": "create_draft", "mode": "ask"})["error"][
            "code"
        ]
        == "TOOL_LOCKED"
    )
    assert w.gate.modes()["create_draft"] == "off"
    assert "create_draft" in channel(w, "app_status")["result"]["locked"]


def test_set_mode_writes_only_modes_and_ceiling_reload_preserves_modes(w):
    assert admin(w, "app_set_mode", {"tool": "create_draft", "mode": "free"})["ok"]
    assert not (w.state / "settings.json").exists()
    modes_before = (w.state / "modes.json").read_text()
    cfg_path = w.root / "etc" / "config.json"
    raw = json.loads(cfg_path.read_text())
    raw["enabled_tools"] = ["read_message"]
    cfg_path.write_text(json.dumps(raw))
    assert w.app.reload() is True
    w.gate.bump()
    status = channel(w, "app_status")["result"]
    assert status["modes"] == {
        **dict.fromkeys(ALL_TOOLS, "off"),
        "read_message": "free",
    }
    assert set(status["locked"]) == set(ALL_TOOLS) - {"read_message"}
    assert (w.state / "modes.json").read_text() == modes_before


def test_new_tool_mode_survives_legacy_mode_write_and_ceiling_reload(w):
    tool = "read_attachment_text"
    assert admin(w, "app_set_mode", {"tool": "create_draft", "mode": "free"})["ok"]
    assert admin(w, "app_set_mode", {"tool": tool, "mode": "ask"})["ok"]
    assert json.loads((w.state / "modes.json").read_text()) == {
        "modes": {"create_draft": "free"}
    }
    assert w.gate.modes()[tool] == "ask"

    config_path = w.root / "etc" / "config.json"
    raw = json.loads(config_path.read_text())
    raw["enabled_tools"] = ["create_draft"]
    config_path.write_text(json.dumps(raw))
    assert w.app.reload()
    assert w.gate.modes()[tool] == "off"

    raw["read_attachment_text_ceiling"] = ["create_draft"]
    config_path.write_text(json.dumps(raw))
    assert w.app.reload()
    assert w.gate.modes()[tool] == "ask"
    assert w.gate.modes()["create_draft"] == "free"


def test_first_edit_splits_a_combined_modes_file(make):
    tool = "read_attachment_text"
    w = make(modes={"modes": {"read_message": "ask", tool: "free"}})
    assert w.gate.modes()[tool] == "free"
    assert admin(w, "app_set_mode", {"tool": "create_draft", "mode": "off"})["ok"]
    assert json.loads((w.state / "modes.json").read_text()) == {
        "modes": {"read_message": "ask", "create_draft": "off"},
    }
    assert w.gate.modes()[tool] == "free"


def test_migration_keeps_disabled_tools_off(make):
    w = make()
    settings = w.state / "settings.json"
    settings.write_text(
        json.dumps({"enabled_tools": ["list_accounts", "create_draft"]})
    )
    os.chmod(settings, 0o600)
    assert migrate.migrate_settings(str(w.state)) is True
    assert not settings.exists()
    assert w.gate.modes() == {
        **dict.fromkeys(ALL_TOOLS, "off"),
        "list_accounts": "free",
        "create_draft": "ask",
    }


@pytest.mark.parametrize(
    "damage", ["garbage", "shape", "unknown", "world", "link", "dir"]
)
def test_unreadable_modes_close_everything(w, damage):
    path = w.state / "modes.json"
    good = json.dumps({"modes": dict.fromkeys(ALL_TOOLS, "free")})
    if damage == "dir":
        path.mkdir()
    elif damage == "link":
        (w.root / "other.json").write_text(good)
        os.chmod(w.root / "other.json", 0o600)
        path.symlink_to(w.root / "other.json")
    else:
        path.write_text(
            {
                "garbage": "{",
                "shape": "[]",
                "world": good,
                "unknown": '{"modes": {"list_accounts": "libero"}}',
            }[damage]
        )
        os.chmod(path, 0o666 if damage == "world" else 0o600)
    assert set(w.gate.modes().values()) == {"off"}
    for op in ("list_accounts", "create_draft"):
        params = DRAFT if op == "create_draft" else {}
        assert call(w, op, params)["error"]["code"] == "TOOL_DISABLED"
    assert w.proxy.rpc("tools/list")["result"]["tools"] == []


def test_without_registered_keys_ask_and_app_are_closed(make):
    w = make(registered=False)
    free_tools = [
        "list_accounts",
        "list_folders",
        "search_messages",
        "read_message",
        "read_messages",
        "read_thread",
        "list_attachments",
    ]
    assert [
        t["name"] for t in w.proxy.rpc("tools/list")["result"]["tools"]
    ] == free_tools
    assert call(w, "get_capabilities", {})["result"] == {"enabled_tools": free_tools}
    first_message(w, "pec")
    args = attachment_args(w, "pec")
    failed, error = w.proxy.tool("create_draft", **DRAFT)
    assert failed and error["code"] == "APPROVAL_UNAVAILABLE"
    failed, error = w.proxy.tool("save_attachment", **args)
    assert failed and error["code"] == "APPROVAL_UNAVAILABLE"
    assert channel(w, "app_status")["error"]["code"] == "APPROVAL_UNAVAILABLE"
    assert writes(w) == []


def test_app_channel_auth_and_events(w):
    for op in (
        "app_status",
        "app_events",
        "app_history",
        "app_accounts",
        "app_challenge",
    ):
        args = {"since": 0} if op == "app_events" else {}
        assert channel(w, op, args, key=w.approval)["error"]["code"] == "UNAUTHORIZED"
        assert call(w, op, {})["error"]["code"] == "INVALID_ARGUMENT"
    salt = "a" * 32
    assert channel(w, "app_status", salt=salt)["ok"]
    assert channel(w, "app_status", salt=salt)["error"]["code"] == "UNAUTHORIZED"
    assert (
        channel(w, "app_status", ts=int(time.time()) - 120)["error"]["code"]
        == "UNAUTHORIZED"
    )
    version = channel(w, "app_status")["result"]["version"]
    timer = threading.Timer(
        0.3, lambda: call(w, "create_draft", DRAFT, requester="bot-b")
    )
    timer.start()
    started = time.monotonic()
    state = channel(w, "app_events", {"since": version})["result"]
    timer.join()
    assert time.monotonic() - started < 4 and state["version"] != version


def test_requester_is_validated(w):
    for bad in ("A B", "x" * 33, 7, "a\nb"):
        assert (
            call(w, "list_accounts", {}, requester=bad)["error"]["code"]
            == "INVALID_ARGUMENT"
        )
    assert call(w, "list_accounts", {})["ok"]
    assert history(w)[0]["requester"] == "sconosciuto"


def test_pending_limits(w):
    codes = []
    for requester, n in (("a", 3), ("b", 2), ("c", 2), ("d", 1)):
        for i in range(n):
            response = call(
                w,
                "create_draft",
                {**DRAFT, "subject": f"{requester}{i}"},
                requester=requester,
            )
            codes.append(response["error"]["code"])
    assert codes == ["APPROVAL_PENDING"] * 2 + ["RATE_LIMITED"] + [
        "APPROVAL_PENDING"
    ] * 4 + ["RATE_LIMITED"]
    assert len(pending(w)) == 6


def test_expired_approval_is_not_used(make):
    w = make(ttl=2)
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    approve(w, item)
    time.sleep(2.2)
    failed, error = w.proxy.tool("create_draft", **DRAFT)
    assert failed and error["code"] == "APPROVAL_PENDING" and writes(w) == []
    assert "APPROVAL_UNUSED" in [e["outcome"] for e in history(w)]
    [gone] = channel(w, "app_status")["result"]["expired"]
    assert gone["nonce"] == item["nonce"] and gone["approved"] is True


def test_history_has_no_content(w, caplog):
    caplog.set_level(logging.DEBUG, "mailgw")
    secret = {
        **DRAFT,
        "subject": "OGGETTO-CANARINO",
        "body_text": "TESTO-CANARINO",
        "to": ["canarino@example.test"],
    }
    w.proxy.tool("create_draft", **secret)
    [item] = pending(w)
    approve(w, item)
    w.proxy.tool("create_draft", **secret)
    args = attachment_args(w, "pec")
    w.proxy.tool("save_attachment", **args)
    filename = json.loads(pending(w)[0]["details"])["context"]["filename"]
    entries = history(w)
    assert set(entries[0]) == {"id", "ts", "account", "tool", "requester", "outcome"}
    done = [(e["account"], e["tool"], e["requester"], e["outcome"]) for e in entries]
    assert ("pec", "create_draft", "bot-a", "ok") in done
    assert ("pec", "create_draft", "bot-a", "APPROVAL_PENDING") in done
    stored = (w.state / HISTORY_NAME).read_bytes() + caplog.text.encode()
    for text in (
        "CANARINO",
        "canarino",
        filename,
        args["attachment_id"],
        args["message_id"],
        FAKE_SECRET,
    ):
        assert text.encode() not in stored
    assert os.stat(w.state / HISTORY_NAME).st_mode & 0o777 == 0o600
    page = history(w, limit=1, before_id=entries[0]["id"])
    assert page == entries[1:2]


def test_history_keeps_90_days(short_dir):
    now = [1_000_000_000]
    log = History(str(short_dir / "h"), clock=lambda: now[0])
    log.add("pec", "create_draft", "a", "ok")
    now[0] += 89 * 86400
    log.add("pec", "create_draft", "a", "ok")
    assert len(log.page()) == 2
    now[0] += 2 * 86400
    assert len(log.page()) == 1
    (short_dir / "bad").write_text("non è un database " * 100)
    broken = History(str(short_dir / "bad"))
    broken.add("pec", "create_draft", "a", "ok")
    assert broken.page() is None


# ---- caselle ------------------------------------------------------------------------------

PEC = {
    "name": "pec2",
    "address": "due@pec.example.test",
    "host": "imaps.pec.aruba.it",
    "drafts_folder": "INBOX.Drafts",
    "password": "PASSWORD-CANARINO",
}


def pec_form():
    from mailgw.providers.imap_pec import ALLOWED_DRAFTS, ALLOWED_ENDPOINTS

    return {
        **PEC,
        "host": sorted(ALLOWED_ENDPOINTS)[0][0],
        "drafts_folder": sorted(ALLOWED_DRAFTS)[0],
    }


def test_connect_and_remove_pec(w, caplog):
    caplog.set_level(logging.DEBUG, "mailgw")
    assert (
        admin(w, "app_pec_add", pec_form(), key=w.channel)["error"]["code"]
        == "BAD_SIGNATURE"
    )
    assert not (w.secrets / "pec2-pec").exists()
    response = admin(w, "app_pec_add", pec_form())
    assert response["ok"] and response["result"]["ok"], response
    assert os.stat(w.secrets / "pec2-pec").st_mode & 0o777 == 0o400
    listed = channel(w, "app_accounts")["result"]
    expected_pec = pec_form()
    assert {
        "name": "pec2",
        "type": "pec",
        "address": PEC["address"],
        "managed": True,
        "default": False,
        "status": "ready",
        "host": expected_pec["host"],
        "drafts_folder": expected_pec["drafts_folder"],
    } in listed["accounts"]
    assert w.service.has_account("pec2")
    removed = admin(w, "app_account_remove", {"name": "pec2"})
    assert removed["result"]["ok"], removed
    assert not (w.secrets / "pec2-pec").exists() and not w.service.has_account("pec2")
    status = channel(w, "app_status")["result"]["last_account_result"]
    for text in (
        json.dumps([response, removed, listed, status]),
        caplog.text,
        (w.state / "accounts.json").read_text(),
    ):
        assert PEC["password"] not in text


def callback(url_text, query, host=None):
    redirect = parse_qs(urlsplit(url_text).query)["redirect_uri"][0]
    parts = urlsplit(redirect)
    connection = http.client.HTTPConnection("127.0.0.1", parts.port, timeout=5)
    connection.request(
        "GET", f"{parts.path}?{query}", headers={"Host": host} if host else {}
    )
    response = connection.getresponse()
    body = response.read().decode()
    connection.close()
    return response.status, body


def test_connect_gmail_with_loopback_callback(w, token_server, caplog):  # noqa: F811
    caplog.set_level(logging.DEBUG, "mailgw")
    saved = admin(
        w,
        "app_provider_save",
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
    )
    assert saved["result"]["ok"], saved
    form = {"provider": "google", "name": "g2", "address": "me@gmail.com"}
    started = admin(w, "app_oauth_start", form)
    url = started["result"]["auth_url"]
    state = parse_qs(urlsplit(url).query)["state"][0]
    assert callback(url, "state=inventato&code=x")[0] == 400
    assert callback(url, f"state={state}&code=x", host="evil.example")[0] == 404
    status, page = callback(url, f"state={state}&code=CODICE-CANARINO")
    assert (
        status == 200
        and REFRESH not in page
        and "Casella collegata" in page
        and "/style.css" in page
    )
    result = channel(w, "app_status")["result"]["last_account_result"]
    assert result["ok"], result
    assert (w.secrets / "g2-refresh").read_text() == REFRESH and w.service.has_account(
        "g2"
    )
    for text in (json.dumps([saved, started, result]), caplog.text):
        for secret in (CLIENT_SECRET, REFRESH, "CODICE-CANARINO"):
            assert secret not in text
    time.sleep(1.5)  # nessun accesso in sospeso: la porta si chiude
    with pytest.raises(OSError):
        callback(url, f"state={state}&code=x")


def test_oauth_without_confirmed_identity_saves_nothing(w, token_server):  # noqa: F811
    token_server.reply = (200, {**token_server.reply[1], "id_token": "x.e30.y"})
    put(w.root, "google-client-id", CLIENT_ID)
    put(w.root, "google-client-secret", CLIENT_SECRET)
    url = admin(
        w,
        "app_oauth_start",
        {"provider": "google", "name": "g3", "address": "me@gmail.com"},
    )["result"]["auth_url"]
    state = parse_qs(urlsplit(url).query)["state"][0]
    status, page = callback(url, f"state={state}&code=x")
    assert (
        status == 400 and "Collegamento non riuscito" in page and "/style.css" in page
    )
    assert not channel(w, "app_status")["result"]["last_account_result"]["ok"]
    assert not (w.secrets / "g3-refresh").exists()


# ---- 2b ------------------------------------------------------------------------------------------


def test_changing_requester_cannot_flush_decisions_from_history(w, monkeypatch):
    for kind in (history_mod.ROUTINE, history_mod.REQUEST):
        monkeypatch.setitem(history_mod.MAX_ROWS, kind, 5)
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    assert approve(w, item)["ok"]
    assert not w.proxy.tool("create_draft", **DRAFT)[0]
    w.proxy.tool("create_draft", **{**DRAFT, "subject": "da rifiutare"})
    assert channel(w, "app_deny", {"nonce": pending(w)[0]["nonce"]})["ok"]
    assert admin(w, "app_set_mode", {"tool": "read_message", "mode": "ask"})["ok"]
    # letture, richieste non valide e rifiuti per limite, sempre con un nome nuovo
    for i in range(40):
        call(w, "list_accounts", {}, requester=f"r{i}")
        call(w, "create_draft", {"account_id": "pec"}, requester=f"s{i}")
    for i in range(40):  # oltre il limite globale di 60/minuto
        call(w, "list_accounts", {}, requester=f"t{i}")
    rows = history(w, limit=200)
    outcomes = [(r["tool"], r["requester"], r["outcome"]) for r in rows]
    assert ("create_draft", "bot-a", "ok") in outcomes
    assert ("create_draft", "bot-a", "APPROVAL_DENIED") in outcomes
    assert ("read_message", "app", "MODE_ASK") in outcomes
    assert any(o[2] == "RATE_LIMITED" for o in outcomes) and len(rows) <= 5 + 5 + 3


def test_requester_app_is_reserved(w):
    assert (
        call(w, "list_accounts", {}, requester="app")["error"]["code"]
        == "INVALID_ARGUMENT"
    )


def test_approved_request_survives_saturated_limits(w):
    w.proxy.tool("create_draft", **DRAFT)
    [item] = pending(w)
    assert approve(w, item)["ok"]
    assert [a["nonce"] for a in channel(w, "app_status")["result"]["approved"]] == [
        item["nonce"]
    ]
    # un altro processo riempie i due limiti al minuto, anche usando il nome di chi ha chiesto
    codes = {
        call(w, "list_accounts", {}, requester=name).get("error", {}).get("code")
        for name in ["bot-a"] * 40 + [f"x{i}" for i in range(70)]
    }
    assert "RATE_LIMITED" in codes
    failed, done = w.proxy.tool("create_draft", **DRAFT)
    assert not failed, done
    assert len(writes(w)) == 1


@pytest.mark.parametrize("approve_after_hangup", [True, False])
def test_disconnected_bot_gets_the_outcome_already_produced(make, approve_after_hangup):
    w = make(wait=20)
    request = json.dumps(
        {"v": 1, "id": "1", "op": "create_draft", "params": DRAFT, "requester": "bot-a"}
    ).encode()
    connection = socket.socket(socket.AF_UNIX)
    connection.connect(w.server.path)
    frames.send(connection, request)
    deadline = time.monotonic() + 5
    while not pending(w) and time.monotonic() < deadline:
        time.sleep(0.05)
    [item] = pending(w)
    if approve_after_hangup:
        connection.close()
    assert approve(w, item)["ok"]
    deadline = time.monotonic() + 5
    while not writes(w) and time.monotonic() < deadline:
        time.sleep(0.05)
    connection.close()  # chiusa senza mai leggere la risposta
    for _ in range(2):
        failed, done = w.proxy.tool("create_draft", **DRAFT)
        assert not failed, done
    assert len(writes(w)) == 1 and pending(w) == []


def test_finished_results_do_not_fill_the_open_limit(w):
    for i in range(4):
        draft = {**DRAFT, "subject": str(i)}
        w.proxy.tool("create_draft", **draft)
        assert approve(w, pending(w)[0])["ok"]
        assert not w.proxy.tool("create_draft", **draft)[0]


def test_rotating_requesters_hit_global_call_limit_and_bound_windows(w):
    rate_limited = 0
    for i in range(1500):
        resp = call(w, "list_accounts", {"invalid": 1}, requester=f"bot-{i}")
        if resp.get("error", {}).get("code") == "RATE_LIMITED":
            rate_limited += 1
    assert rate_limited > 0
    assert rate_limited == 1500 - gatemod.CALL_LIMIT_TOTAL[0]
    assert len(w.gate._calls._times) <= gatemod.MAX_WINDOW_KEYS
    assert len(w.gate._calls._times) == gatemod.CALL_LIMIT_TOTAL[0]
    # get_capabilities e AppApi restano usabili anche con il limite globale saturo
    assert call(w, "get_capabilities", {}, requester="bot-cap")["ok"]
    assert channel(w, "app_status")["ok"]


def test_single_requester_rate_limit_does_not_exhaust_global_call_limit(w):
    for _ in range(gatemod.CALL_LIMIT[0] + 10):
        call(w, "list_accounts", {"invalid": 1}, requester="bot-spam")
    assert (
        call(w, "list_accounts", {"invalid": 1}, requester="bot-spam")["error"]["code"]
        == "RATE_LIMITED"
    )
    assert call(w, "list_accounts", {}, requester="bot-ok")["ok"]


def test_windows_evicts_expired_and_caps_keys():
    now = [0.0]
    win = gatemod._Windows((2, 10), monotonic=lambda: now[0], max_keys=4)
    for i in range(10):
        win.take(f"k{i}")
        assert len(win._times) <= 4
    assert list(win._times) == ["k6", "k7", "k8", "k9"]
    win.take("k6")
    assert win.full("k6")
    with pytest.raises(GatewayError) as exc:
        win.take("k6")
    assert exc.value.code == "RATE_LIMITED"
    # k6 è stata mossa in fondo, quindi k7 è la più vecchia e viene scartata per prima
    win.take("k10")
    assert list(win._times) == ["k8", "k9", "k6", "k10"]
    now[0] += 10.0
    assert not win.full("k6")
    assert len(win._times) == 0


def _app_channel_direct(w, op, args=None, key=None, salt=None, ts=None):
    text = json.dumps(args or {})
    salt = salt or secrets.token_hex(16)
    ts = int(time.time()) if ts is None else ts
    message = gatemod.channel_message(op, text.encode(), ts, salt)
    return w.app.handle(
        op,
        {
            "args": text,
            "ts": ts,
            "salt": salt,
            "signature": (key or w.channel).sign(message),
        },
    )


def test_app_events_unchanged_heartbeat_skips_state_and_stays_81_bytes(
    make, monkeypatch
):
    w = make(wait=0.2)
    w.app._event_seconds = 0.05

    def framed_size(result):
        payload = json.dumps(
            {"v": 1, "id": "app", "ok": True, "result": result}
        ).encode()
        return 4 + len(payload)

    # 0 pending drafts: idle timeout returns compact 81-byte unchanged frame without modes()/pending()
    calls = {"modes": 0, "pending": 0}
    orig_modes, orig_pending = w.gate.modes, w.gate.pending
    monkeypatch.setattr(
        w.gate,
        "modes",
        lambda: (calls.__setitem__("modes", calls["modes"] + 1), orig_modes())[1],
    )
    monkeypatch.setattr(
        w.gate,
        "pending",
        lambda: (calls.__setitem__("pending", calls["pending"] + 1), orig_pending())[1],
    )

    status = _app_channel_direct(w, "app_status")
    version = status["version"]
    assert version == 0 and calls == {"modes": 1, "pending": 1}

    calls["modes"] = calls["pending"] = 0
    heartbeat = _app_channel_direct(w, "app_events", {"since": version})
    assert heartbeat == {"version": version, "unchanged": True}
    assert framed_size(heartbeat) == 82
    assert calls == {"modes": 0, "pending": 0}

    # Add up to MAX_PENDING_TOTAL (6) 20 KB pending drafts; idle heartbeat stays 82 bytes
    big_body = "a" * 20_000
    for i in range(gatemod.MAX_PENDING_TOTAL):
        with pytest.raises(GatewayError) as exc:
            w.gate.dispatch(
                "create_draft",
                {**DRAFT, "subject": f"draft-{i}", "body_text": big_body},
                requester=f"bot-{i // 2}",
            )
        assert exc.value.code == "APPROVAL_PENDING"
        # Wait until _prepare moves the job to pending and bumps version
        deadline = time.monotonic() + 5
        while len(orig_pending()) <= i and time.monotonic() < deadline:
            time.sleep(0.02)

    status = _app_channel_direct(w, "app_status")
    assert len(status["pending"]) == gatemod.MAX_PENDING_TOTAL
    assert framed_size(status) > 120_000
    version = status["version"]

    calls["modes"] = calls["pending"] = 0
    heartbeat = _app_channel_direct(w, "app_events", {"since": version})
    assert heartbeat == {"version": version, "unchanged": True}
    assert framed_size(heartbeat) == 82
    assert calls == {"modes": 0, "pending": 0}

    # Version bump still returns full state immediately
    w.app._event_seconds = 2.0
    timer = threading.Timer(0.05, w.gate.bump)
    timer.start()
    started = time.monotonic()
    bumped = _app_channel_direct(w, "app_events", {"since": version})
    timer.join()
    assert time.monotonic() - started < 1.5
    assert "unchanged" not in bumped
    assert bumped["version"] == version + 1
    assert len(bumped["pending"]) == gatemod.MAX_PENDING_TOTAL
    assert calls == {"modes": 1, "pending": 1}

    # Channel ECDSA auth is still enforced
    with pytest.raises(GatewayError) as exc:
        _app_channel_direct(
            w, "app_events", {"since": bumped["version"]}, key=w.approval
        )
    assert exc.value.code == "UNAUTHORIZED"


def _make_callback_api(tmp_path):
    from mailgw import accounts, appapi

    for d in ("secrets", "state", "etc"):
        (tmp_path / d).mkdir(mode=0o700, exist_ok=True)
        os.chmod(tmp_path / d, 0o700)
    raw = {
        "socket_path": "/x/s",
        "allowed_uids": [os.getuid()],
        "secrets_dir": str(tmp_path / "secrets"),
        "accounts_file": str(tmp_path / "state" / "accounts.json"),
        "accounts": {},
        "providers": {
            "google": {
                "client_id_name": "google-client-id",
                "client_secret_name": "google-client-secret",
            }
        },
    }
    cfg = tmp_path / "etc" / "config.json"
    cfg.write_text(json.dumps(raw))
    store = accounts.AccountStore(
        str(cfg), root_check=lambda p: None, reload_service=lambda d: True
    )

    class _DummyGate:
        def drop_account(self, name):
            pass

        def bump(self):
            pass

    return appapi.AppApi(_DummyGate(), accounts=store), store


def _drip_until_closed(sock, interval=0.35, max_wait=5.0):
    sock.settimeout(interval)
    started = time.monotonic()
    while time.monotonic() - started < max_wait:
        try:
            sock.sendall(b"a")
        except OSError:
            return time.monotonic() - started
        try:
            if sock.recv(1024) == b"":
                return time.monotonic() - started
        except TimeoutError:
            pass
        except OSError:
            return time.monotonic() - started
    return None


def test_appapi_callback_slowloris_does_not_block_and_hits_total_deadline(
    tmp_path, monkeypatch
):
    from mailgw import accounts, appapi

    assert appapi._Callback.timeout == 5
    assert appapi._Server.max_workers == 8
    monkeypatch.setattr(appapi._Callback, "timeout", 1.8)
    api, store = _make_callback_api(tmp_path)
    store.flows["pending-state"] = accounts.Flow(
        "google",
        "g1",
        "me@gmail.com",
        "consumers",
        "v",
        "http://127.0.0.1/oauth/callback",
        store.clock(),
    )
    with api._admin:
        port = api._listen()
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        sock.sendall(b"GET /oauth/callback?")

        # Concurrent legitimate callback probe must return 400 immediately, not time out.
        t0 = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
        conn.request(
            "GET",
            "/oauth/callback?state=unknown",
            headers={"Host": f"127.0.0.1:{port}"},
        )
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 400
        assert time.monotonic() - t0 < 1.0

        elapsed = _drip_until_closed(sock, interval=0.35, max_wait=5.0)
        assert elapsed is not None, (
            "slow callback connection was not closed at total deadline"
        )
        assert elapsed < 4.0
    finally:
        if sock is not None:
            sock.close()
        with api._admin:
            store.flows.clear()
            if api._listener is not None:
                api._listener.handled = True
        deadline = time.monotonic() + 3.0
        while api._listener is not None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert api._listener is None


def test_appapi_callback_bounded_workers_and_clean_shutdown(tmp_path, monkeypatch):
    from mailgw import accounts, appapi

    monkeypatch.setattr(appapi._Callback, "timeout", 2.0)
    monkeypatch.setattr(appapi._Server, "max_workers", 3)
    api, store = _make_callback_api(tmp_path)
    store.flows["pending-state"] = accounts.Flow(
        "google",
        "g1",
        "me@gmail.com",
        "consumers",
        "v",
        "http://127.0.0.1/oauth/callback",
        store.clock(),
    )
    with api._admin:
        port = api._listen()
        server = api._listener
    stalled = []
    try:
        for _ in range(3):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            s.sendall(b"GET /")
            stalled.append(s)
        deadline = time.monotonic() + 2.0
        while server._workers._value > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server._workers._value == 0

        # Excess connection closes immediately instead of hanging.
        t0 = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
        with pytest.raises((http.client.HTTPException, OSError)):
            conn.request(
                "GET",
                "/oauth/callback?state=unknown",
                headers={"Host": f"127.0.0.1:{port}"},
            )
            conn.getresponse()
        conn.close()
        assert time.monotonic() - t0 < 1.0

        for s in stalled:
            s.close()
        stalled.clear()

        deadline = time.monotonic() + 2.0
        while server._workers._value < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server._workers._value == 3

        # Even with a stalled client still connected, _serve_callbacks must exit cleanly once flows clear.
        stalled.append(socket.create_connection(("127.0.0.1", port), timeout=2.0))
        stalled[-1].sendall(b"GET /")
        with api._admin:
            store.flows.clear()
            server.handled = True
        t0 = time.monotonic()
        while api._listener is not None and time.monotonic() - t0 < 2.0:
            time.sleep(0.05)
        assert api._listener is None and time.monotonic() - t0 < 1.5
    finally:
        for s in stalled:
            s.close()


def test_appapi_callback_request_line_and_header_limits(tmp_path):
    from mailgw import accounts, appapi

    api, store = _make_callback_api(tmp_path)
    store.flows["pending-state"] = accounts.Flow(
        "google",
        "g1",
        "me@gmail.com",
        "consumers",
        "v",
        "http://127.0.0.1/oauth/callback",
        store.clock(),
    )
    with api._admin:
        port = api._listen()
    try:
        # Request line > MAX_REQUEST_LINE -> 414
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                b"GET /" + b"a" * (appapi.MAX_REQUEST_LINE + 16) + b" HTTP/1.0\r\n\r\n"
            )
            resp = s.recv(4096)
        assert b"414" in resp

        # Header line > MAX_HEADER_LINE -> 431
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                b"GET /style.css HTTP/1.0\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                + b"X-Big: "
                + b"b" * (appapi.MAX_HEADER_LINE + 16)
                + b"\r\n\r\n"
            )
            resp = s.recv(4096)
        assert b"431" in resp

        # Header count > MAX_HEADERS -> 431
        headers = "".join(
            f"X-H-{i}: v\r\n" for i in range(appapi.MAX_HEADERS + 2)
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                b"GET /style.css HTTP/1.0\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                + headers
                + b"\r\n"
            )
            resp = s.recv(4096)
        assert b"431" in resp
    finally:
        with api._admin:
            store.flows.clear()
            if api._listener is not None:
                api._listener.handled = True
        deadline = time.monotonic() + 3.0
        while api._listener is not None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert api._listener is None


class _StubService:
    enabled = frozenset(ALL_TOOLS)

    def has_account(self, name):
        return name == "pec"

    def address_of(self, name):
        return "me@pec.example.test"

    def precheck(self, op, params):
        return {"account_address": "me@pec.example.test"}

    def dispatch(self, op, params, *, approved=False):
        return {
            "draft_id": "d_test",
            "account_id": params["account_id"],
            "to": params["to"],
            "cc": params.get("cc", []),
            "note": "ok",
        }


def _unit_gate(tmp_path, keys, *, ttl=gatemod.TTL_SECONDS):
    from mailgw.appapi import AppApi

    approval, channel_key = keys
    wall = [1_700_000_000.0]
    mono = [100.0]
    history_log = History(str(tmp_path / "history.sqlite3"), clock=lambda: wall[0])
    gate = gatemod.Gate(
        _StubService(),
        lambda: (approval.pem, channel_key.pem),
        history_log,
        state_dir=None,
        wait=0,
        ttl=ttl,
        clock=lambda: wall[0],
        monotonic=lambda: mono[0],
    )
    app_api = AppApi(gate)
    return gate, app_api, wall, mono, approval, channel_key


def _open_pending(gate, params=DRAFT, requester="bot-a"):
    with pytest.raises(GatewayError) as exc:
        gate.dispatch("create_draft", params, requester=requester)
    assert exc.value.code == "APPROVAL_PENDING"
    deadline = time.monotonic() + 2.0
    while not gate.pending() and time.monotonic() < deadline:
        time.sleep(0.01)
    items = gate.pending()
    assert len(items) == 1
    return items[0]


def test_gate_extend_renews_dual_clocks_and_invalidates_stale_signature(tmp_path, keys):
    gate, _, wall, mono, approval, _ = _unit_gate(tmp_path, keys, ttl=300)
    item = _open_pending(gate)
    assert item["extensions_left"] == gatemod.MAX_EXTENSIONS
    orig_expires = item["expires"]
    stale_sig = base64.b64decode(
        approval.sign(
            gatemod.approval_message(
                item["requester"],
                item["op"],
                item["details"].encode(),
                item["nonce"],
                orig_expires,
            )
        )
    )

    # Avanza di 250s (oltre metà TTL) ed estende
    wall[0] += 250
    mono[0] += 250
    version_before = gate._version
    res = gate.extend(item["nonce"])
    assert res == {
        "expires": int(wall[0]) + 300,
        "extensions_left": gatemod.MAX_EXTENSIONS - 1,
    }
    assert gate._version > version_before
    [updated] = gate.pending()
    assert updated["expires"] == res["expires"]
    assert updated["extensions_left"] == gatemod.MAX_EXTENSIONS - 1

    # Oltre la scadenza originale (350s totali), ma entro la nuova: ancora pendente
    wall[0] += 100
    mono[0] += 100
    assert len(gate.pending()) == 1

    # Firma calcolata sul vecchio expires: rifiutata con BAD_SIGNATURE
    with pytest.raises(GatewayError) as exc:
        gate.approve(item["nonce"], stale_sig)
    assert exc.value.code == "BAD_SIGNATURE"

    # Firma calcolata sul nuovo expires: accettata
    fresh_sig = base64.b64decode(
        approval.sign(
            gatemod.approval_message(
                updated["requester"],
                updated["op"],
                updated["details"].encode(),
                updated["nonce"],
                updated["expires"],
            )
        )
    )
    gate.approve(updated["nonce"], fresh_sig)
    assert gate.pending() == []
    assert [a["nonce"] for a in gate.approved()] == [updated["nonce"]]


def test_gate_extend_enforces_monotonic_clock_on_wall_rollback(tmp_path, keys):
    gate, _, wall, mono, _, _ = _unit_gate(tmp_path, keys, ttl=300)
    item = _open_pending(gate)
    wall[0] += 100
    mono[0] += 100
    gate.extend(item["nonce"])
    # Orologio di sistema fermo, ma il monotono supera il TTL esteso -> scade
    mono[0] += 300
    with pytest.raises(GatewayError) as exc:
        gate.extend(item["nonce"])
    assert exc.value.code == "UNKNOWN_REQUEST"
    assert gate.pending() == []


def test_gate_extend_cap_and_non_pending_errors(tmp_path, keys):
    gate, _, wall, mono, approval, _ = _unit_gate(tmp_path, keys, ttl=300)
    item = _open_pending(gate)

    for i in range(1, gatemod.MAX_EXTENSIONS + 1):
        wall[0] += 10
        mono[0] += 10
        res = gate.extend(item["nonce"])
        assert res["extensions_left"] == gatemod.MAX_EXTENSIONS - i
        assert res["expires"] == int(wall[0]) + 300

    with pytest.raises(GatewayError) as exc:
        gate.extend(item["nonce"])
    assert exc.value.code == "LIMIT_EXCEEDED"
    assert gate.pending()[0]["extensions_left"] == 0

    # Nonce malformati o sconosciuti
    for bad in ("not-hex", "a" * 31, "A" * 32, 123, None):
        with pytest.raises(GatewayError) as exc:
            gate.extend(bad)
        assert exc.value.code == "INVALID_ARGUMENT"
    with pytest.raises(GatewayError) as exc:
        gate.extend("0" * 32)
    assert exc.value.code == "UNKNOWN_REQUEST"

    # Richiesta già rifiutata -> ALREADY_DECIDED
    gate.deny(item["nonce"])
    with pytest.raises(GatewayError) as exc:
        gate.extend(item["nonce"])
    assert exc.value.code == "ALREADY_DECIDED"

    # Richiesta già approvata -> ALREADY_DECIDED
    item2 = _open_pending(gate, params={**DRAFT, "subject": "seconda"})
    sig2 = base64.b64decode(
        approval.sign(
            gatemod.approval_message(
                item2["requester"],
                item2["op"],
                item2["details"].encode(),
                item2["nonce"],
                item2["expires"],
            )
        )
    )
    gate.approve(item2["nonce"], sig2)
    with pytest.raises(GatewayError) as exc:
        gate.extend(item2["nonce"])
    assert exc.value.code == "ALREADY_DECIDED"


def test_appapi_extend_uses_channel_key(tmp_path, keys):
    gate, app_api, wall, mono, approval, channel_key = _unit_gate(
        tmp_path, keys, ttl=300
    )
    item = _open_pending(gate)

    def send_channel(args, *, key=channel_key):
        raw = json.dumps(args)
        ts = int(wall[0])
        salt = secrets.token_hex(16)
        sig = key.sign(gatemod.channel_message("app_extend", raw.encode(), ts, salt))
        return app_api.handle(
            "app_extend", {"args": raw, "ts": ts, "salt": salt, "signature": sig}
        )

    # Chiave di approvazione rifiutata sul canale
    with pytest.raises(GatewayError) as exc:
        send_channel({"nonce": item["nonce"]}, key=approval)
    assert exc.value.code == "UNAUTHORIZED"

    # Argomenti extra o mancanti rifiutati
    with pytest.raises(GatewayError) as exc:
        send_channel({"nonce": item["nonce"], "extra": 1})
    assert exc.value.code == "INVALID_ARGUMENT"
    with pytest.raises(GatewayError) as exc:
        send_channel({})
    assert exc.value.code == "INVALID_ARGUMENT"

    # Estensione valida con chiave di canale
    wall[0] += 5
    mono[0] += 5
    res = send_channel({"nonce": item["nonce"]})
    assert res == {
        "expires": int(wall[0]) + 300,
        "extensions_left": gatemod.MAX_EXTENSIONS - 1,
    }


def test_channel_auth_rate_limits_invalid_signatures_and_stops_verify(
    short_dir, keys, monkeypatch
):
    from mailgw.appapi import AppApi
    from mailgw.gate import Gate

    approval, channel_key = keys
    now = [1000.0]
    state_dir = short_dir / "chan_rl_state"
    state_dir.mkdir(mode=0o700)
    service = MailService({})
    gate = Gate(
        service,
        lambda: (approval.pem, channel_key.pem),
        History(None),
        state_dir=str(state_dir),
        wait=0.2,
        monotonic=lambda: now[0],
    )
    app = AppApi(gate, accounts=None, event_seconds=0.05)
    server = UnixServer(
        str(short_dir / "chan_rl.sock"),
        service,
        [os.getuid()],
        peer_uid_of=lambda _: os.getuid(),
        app_api=app,
    )
    server.bind()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    verify_calls = 0
    real_verify = gatemod.verify

    def counting_verify(pem, message, signature):
        nonlocal verify_calls
        verify_calls += 1
        return real_verify(pem, message, signature)

    monkeypatch.setattr(gatemod, "verify", counting_verify)

    def send(payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5.0)
            conn.connect(server.path)
            frames.send(conn, json.dumps(payload).encode())
            return json.loads(frames.receive(conn, frames.MAX_RESPONSE_BYTES, 5.0))

    try:
        inert_sig = base64.b64encode(b"\x00" * 64).decode("ascii")
        codes = []
        for i in range(70):
            resp = send(
                {
                    "v": 1,
                    "id": f"req-{i}",
                    "op": "app_status",
                    "params": {
                        "args": "{}",
                        "ts": int(time.time()),
                        "salt": "0" * 32,
                        "signature": inert_sig,
                    },
                }
            )
            assert not resp["ok"]
            codes.append(resp["error"]["code"])

        fail_cap = gatemod.CHANNEL_AUTH_FAIL_LIMIT[0]
        assert codes[:fail_cap] == ["UNAUTHORIZED"] * fail_cap
        assert codes[fail_cap:] == ["RATE_LIMITED"] * (70 - fail_cap)
        assert verify_calls == fail_cap

        # After the failed-auth window expires, the same salt is still usable by the legitimate app
        now[0] += gatemod.CHANNEL_AUTH_FAIL_LIMIT[1] + 1.0
        ts = int(time.time())
        sig = channel_key.sign(
            gatemod.channel_message("app_status", b"{}", ts, "0" * 32)
        )
        ok_resp = send(
            {
                "v": 1,
                "id": "req-ok",
                "op": "app_status",
                "params": {"args": "{}", "ts": ts, "salt": "0" * 32, "signature": sig},
            }
        )
        assert ok_resp["ok"]
        assert verify_calls == fail_cap + 1
    finally:
        server.stop()
        thread.join(timeout=5)


def test_channel_auth_replayed_salt_skips_verify_and_legitimate_polling_succeeds(
    short_dir, keys, monkeypatch
):
    from mailgw.appapi import AppApi
    from mailgw.gate import Gate

    approval, channel_key = keys
    now = [2000.0]
    state_dir = short_dir / "chan_poll_state"
    state_dir.mkdir(mode=0o700)
    service = MailService({})
    gate = Gate(
        service,
        lambda: (approval.pem, channel_key.pem),
        History(str(state_dir / "h.db")),
        state_dir=str(state_dir),
        wait=0.2,
        monotonic=lambda: now[0],
    )
    app = AppApi(gate, accounts=None, event_seconds=0.01)

    verify_calls = 0
    real_verify = gatemod.verify

    def counting_verify(pem, message, signature):
        nonlocal verify_calls
        verify_calls += 1
        return real_verify(pem, message, signature)

    monkeypatch.setattr(gatemod, "verify", counting_verify)

    def signed(op, args=None, *, salt=None, sig_override=None):
        text = json.dumps(args or {})
        salt = salt or secrets.token_hex(16)
        ts = int(time.time())
        sig = sig_override or channel_key.sign(
            gatemod.channel_message(op, text.encode(), ts, salt)
        )
        return app.handle(op, {"args": text, "ts": ts, "salt": salt, "signature": sig})

    # 1. Valid request succeeds and caches the salt
    assert "modes" in signed("app_status", salt="b" * 32)
    assert verify_calls == 1

    # 2. Replaying the already-used salt is rejected BEFORE calling verify()
    with pytest.raises(GatewayError) as exc:
        signed("app_status", salt="b" * 32)
    assert exc.value.code == "UNAUTHORIZED"
    assert verify_calls == 1

    # 3. A failed attempt on a fresh salt does not block a later valid request with that same salt
    bad_sig = base64.b64encode(b"\x00" * 64).decode("ascii")
    with pytest.raises(GatewayError) as exc:
        signed("app_status", salt="c" * 32, sig_override=bad_sig)
    assert exc.value.code == "UNAUTHORIZED"
    assert verify_calls == 2
    assert "modes" in signed("app_status", salt="c" * 32)
    assert verify_calls == 3

    # 4. Normal legitimate app polling stays within the limit (well above CHANNEL_AUTH_FAIL_LIMIT)
    for _ in range(10):
        status = signed("app_status")
        assert "version" in status
        events = signed("app_events", {"since": status["version"] - 1})
        assert events["version"] == status["version"]
        hist = signed("app_history", {"limit": 10})
        assert "entries" in hist

    # 5. Saturating bot call limits does not affect channel authentication
    for i in range(gatemod.CALL_LIMIT_TOTAL[0] + 5):
        try:
            gate.dispatch("list_accounts", {}, requester=f"bot-{i}")
        except GatewayError:
            pass
    assert "modes" in signed("app_status")

    # 6. Exhausting CHANNEL_AUTH_LIMIT rejects without calling verify() and recovers after window
    remaining = gatemod.CHANNEL_AUTH_LIMIT[0] - (3 + 1 + 30 + 1)
    for _ in range(remaining):
        signed("app_status")
    calls_before_limit = verify_calls
    with pytest.raises(GatewayError) as exc:
        signed("app_status")
    assert exc.value.code == "RATE_LIMITED"
    assert verify_calls == calls_before_limit

    now[0] += gatemod.CHANNEL_AUTH_LIMIT[1] + 1.0
    assert "modes" in signed("app_status")
    assert verify_calls == calls_before_limit + 1


def test_history_wal_pragmas_and_file_mode(short_dir):
    path = short_dir / "history.sqlite3"
    disk = History(str(path))
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert disk._db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert disk._db.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    assert disk._db.execute("PRAGMA busy_timeout").fetchone()[0] == 2000
    disk._db.close()

    mem = History(None)
    assert mem._db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "memory"
    assert mem._db.execute("PRAGMA busy_timeout").fetchone()[0] == 2000
    mem._db.close()


def test_history_page_is_read_only_and_add_uses_indexed_pruning(short_dir, monkeypatch):
    monkeypatch.setitem(history_mod.MAX_ROWS, history_mod.ROUTINE, 3)
    monkeypatch.setitem(history_mod.MAX_ROWS, history_mod.REQUEST, 2)
    now = [1_000_000_000]
    h = History(
        str(short_dir / "h.sqlite3"), clock=lambda: now[0], age_purge_interval=60
    )
    statements = []
    h._db.set_trace_callback(statements.append)

    for i in range(5):
        h.add("pec", "list_accounts", f"r{i}", "ok", history_mod.ROUTINE)
    for i in range(3):
        h.add("pec", "create_draft", f"q{i}", "APPROVAL_PENDING", history_mod.REQUEST)
    for i in range(2):
        h.add("pec", "create_draft", f"d{i}", "ok", history_mod.DECISION)

    assert not any("OFFSET" in s.upper() for s in statements)
    deletes = [s for s in statements if s.lstrip().upper().startswith("DELETE")]
    assert len(deletes) == 3  # 2 excess ROUTINE + 1 excess REQUEST
    assert all("ORDER BY id ASC LIMIT" in s for s in deletes)
    assert not any("ts <" in s for s in deletes)  # age purge throttled within interval

    counts = dict(
        h._db.execute("SELECT class, COUNT(*) FROM history GROUP BY class").fetchall()
    )
    assert counts == {
        history_mod.ROUTINE: 3,
        history_mod.REQUEST: 2,
        history_mod.DECISION: 2,
    }

    # Advance past 90 days: page() must exclude old rows without mutating the database
    now[0] += 91 * 86400
    statements.clear()
    assert h.page(limit=50) == []
    assert h.page(limit=50, before_id=999) == []
    assert statements
    assert not any(
        s.lstrip().upper().startswith(("DELETE", "INSERT", "UPDATE", "REPLACE"))
        for s in statements
    )
    assert h._db.execute("SELECT COUNT(*) FROM history").fetchone()[0] == 7

    # Next add() after interval runs age purge and resynchronizes per-class counts
    statements.clear()
    h.add("pec", "list_accounts", "fresh", "ok", history_mod.ROUTINE)
    assert any("DELETE FROM history WHERE ts <" in s for s in statements)
    assert h._db.execute("SELECT COUNT(*) FROM history").fetchone()[0] == 1
    assert h._counts == {history_mod.ROUTINE: 1}
    assert len(h.page(limit=50)) == 1
    h._db.close()


def test_gate_releases_lock_before_history_add(short_dir):
    class FakeService:
        def __init__(self):
            self.enabled = set(ALL_TOOLS)

        def set_enabled_tools(self, names):
            self.enabled = set(names)

        def has_account(self, name):
            return name == "pec"

        def precheck(self, op, params):
            return {"account_address": "a@pec.example.test"}

        def address_of(self, account):
            return "a@pec.example.test"

    class SpyHistory:
        def __init__(self):
            self.gate = None
            self.calls = []

        def add(self, account, tool, requester, outcome, kind=history_mod.ROUTINE):
            # Probe Gate.changed from another thread: acquire(blocking=False) fails iff held
            held = [None]

            def probe():
                got = self.gate.changed.acquire(blocking=False)
                if got:
                    self.gate.changed.release()
                held[0] = not got

            t = threading.Thread(target=probe)
            t.start()
            t.join()
            self.calls.append((outcome, kind, held[0]))

    now = [1_000_000_000.0]
    mono = [100.0]
    spy = SpyHistory()
    gate = gatemod.Gate(
        FakeService(),
        lambda: (b"pub", b"chan"),
        spy,
        state_dir=str(short_dir),
        ttl=10,
        clock=lambda: now[0],
        monotonic=lambda: mono[0],
    )
    spy.gate = gate

    # 1. set_mode
    gate.set_mode("read_message", gatemod.ASK)

    # 2. _prepare
    id1 = ("bot-a", "create_draft", gatemod.canonical({"account_id": "pec"}))
    rec1 = {
        "requester": "bot-a",
        "op": "create_draft",
        "tool": "create_draft",
        "account": "pec",
        "state": "preparing",
        "nonce": "a" * 32,
        "expires": int(now[0]) + 10,
        "deadline": mono[0] + 10,
    }
    with gate.changed:
        gate._jobs[id1] = rec1
    gate._prepare(id1, rec1)

    # 3. deny
    gate.deny(rec1["nonce"])

    # 4. _finish (running -> DECISION, preparing -> ROUTINE)
    id2 = ("bot-a", "create_draft", gatemod.canonical({"account_id": "pec", "n": 2}))
    rec2 = {
        "requester": "bot-a",
        "op": "create_draft",
        "tool": "create_draft",
        "account": "pec",
        "state": "running",
        "nonce": "b" * 32,
        "expires": int(now[0]) + 10,
        "deadline": mono[0] + 10,
    }
    with gate.changed:
        gate._jobs[id2] = rec2
    gate._finish(id2, rec2, "running", result={"draft_id": "1"})
    gate._finish(id2, rec2, "preparing", error=GatewayError("INVALID_ARGUMENT"))

    # 5. _purge (pending -> APPROVAL_EXPIRED, approved -> APPROVAL_UNUSED)
    id3 = ("bot-a", "create_draft", gatemod.canonical({"account_id": "pec", "n": 3}))
    rec3 = {
        "requester": "bot-a",
        "op": "create_draft",
        "tool": "create_draft",
        "account": "pec",
        "state": "pending",
        "nonce": "c" * 32,
        "expires": int(now[0]) + 10,
        "deadline": mono[0] + 10,
        "details": b"{}",
    }
    id4 = ("bot-a", "create_draft", gatemod.canonical({"account_id": "pec", "n": 4}))
    rec4 = {
        "requester": "bot-a",
        "op": "create_draft",
        "tool": "create_draft",
        "account": "pec",
        "state": "approved",
        "nonce": "d" * 32,
        "expires": int(now[0]) + 10,
        "deadline": mono[0] + 10,
        "details": b"{}",
    }
    with gate.changed:
        gate._jobs[id3] = rec3
        gate._jobs[id4] = rec4
    now[0] += 20
    mono[0] += 20
    assert gate.pending() == []

    outcomes = [(outcome, kind) for outcome, kind, _ in spy.calls]
    assert ("MODE_ASK", history_mod.DECISION) in outcomes
    assert ("APPROVAL_PENDING", history_mod.REQUEST) in outcomes
    assert ("APPROVAL_DENIED", history_mod.DECISION) in outcomes
    assert ("ok", history_mod.DECISION) in outcomes
    assert ("INVALID_ARGUMENT", history_mod.ROUTINE) in outcomes
    assert ("APPROVAL_EXPIRED", history_mod.REQUEST) in outcomes
    assert ("APPROVAL_UNUSED", history_mod.DECISION) in outcomes
    assert all(lock_held is False for _, _, lock_held in spy.calls), spy.calls


def test_gateway_error_as_dict_metadata_and_approval_expired():
    base = GatewayError("INTERNAL").as_dict()
    assert base == {"code": "INTERNAL", "message": "errore interno", "retryable": False}

    pending_err = GatewayError(
        "APPROVAL_PENDING", retry_after=5, expires_at=1_700_000_300
    ).as_dict()
    assert pending_err["code"] == "APPROVAL_PENDING"
    assert pending_err["retryable"] is True
    assert pending_err["retry_after"] == 5
    assert pending_err["expires_at"] == 1_700_000_300

    expired_err = GatewayError("APPROVAL_EXPIRED").as_dict()
    assert expired_err["code"] == "APPROVAL_EXPIRED"
    assert expired_err["retryable"] is False
    assert "retry_after" not in expired_err and "expires_at" not in expired_err


def test_gate_ask_returns_retry_metadata_and_terminal_approval_expired(short_dir):
    now = [1_700_000_000.0]
    mono = [100.0]

    class _StubService:
        enabled = frozenset(ALL_TOOLS)

        def has_account(self, name):
            return name == "pec"

        def precheck(self, op, params):
            return {"account_address": "io@pec.example.test"}

        def address_of(self, name):
            return "io@pec.example.test"

    gate = gatemod.Gate(
        _StubService(),
        lambda: (b"k1", b"k2"),
        History(str(short_dir / "h.sqlite3"), clock=lambda: int(now[0])),
        state_dir=None,
        wait=0.05,
        ttl=30,
        clock=lambda: now[0],
        monotonic=lambda: mono[0],
    )

    # First call: wait expires while pending -> APPROVAL_PENDING with retry_after and expires_at
    def _advance_short():
        time.sleep(0.02)
        mono[0] += 0.1
        gate.bump()

    t = threading.Thread(target=_advance_short)
    t.start()
    with pytest.raises(GatewayError) as exc:
        gate.dispatch("create_draft", DRAFT, requester="bot-a")
    t.join()
    err = exc.value.as_dict()
    assert err["code"] == "APPROVAL_PENDING"
    assert err["retryable"] is True
    assert isinstance(err["retry_after"], int) and 1 <= err["retry_after"] <= 5
    assert isinstance(err["expires_at"], int) and err["expires_at"] == int(now[0]) + 30
    assert len(gate.pending()) == 1

    # Second call: job expires mid-wait -> non-retryable APPROVAL_EXPIRED without opening a new job
    def _expire_mid_wait():
        time.sleep(0.02)
        now[0] += 35.0
        mono[0] += 35.0
        gate.bump()

    gate._wait = 2.0
    t2 = threading.Thread(target=_expire_mid_wait)
    t2.start()
    with pytest.raises(GatewayError) as exc2:
        gate.dispatch("create_draft", DRAFT, requester="bot-a")
    t2.join()
    err2 = exc2.value.as_dict()
    assert err2["code"] == "APPROVAL_EXPIRED"
    assert err2["retryable"] is False
    assert gate.pending() == []

    # Third case: job cancelled mid-wait via drop_account -> non-retryable APPROVAL_EXPIRED
    def _cancel_mid_wait():
        time.sleep(0.05)
        gate.drop_account("pec")

    t3 = threading.Thread(target=_cancel_mid_wait)
    t3.start()
    with pytest.raises(GatewayError) as exc3:
        gate.dispatch("create_draft", DRAFT, requester="bot-a")
    t3.join()
    err3 = exc3.value.as_dict()
    assert err3["code"] == "APPROVAL_EXPIRED"
    assert err3["retryable"] is False
    assert gate.pending() == []


def test_modes_cache_hits_and_invalidates_on_fs_changes(short_dir, monkeypatch):
    state_dir = short_dir / "modes_cache_state"
    state_dir.mkdir(mode=0o700)
    modes_path = state_dir / gatemod.MODES_NAME

    reads = 0
    real_read = config.read_state_file

    def counting_read(path, what):
        nonlocal reads
        reads += what == gatemod.MODES_NAME  # il file di estensione si conta a parte
        return real_read(path, what)

    monkeypatch.setattr(config, "read_state_file", counting_read)

    # state_dir=None never touches disk
    mem_gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=None
    )
    assert mem_gate.modes() == gatemod.DEFAULT_MODES
    assert reads == 0

    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )

    # Absent modes.json: reads once, then serves from cache; returned dict is a copy
    first = gate.modes()
    assert first == gatemod.DEFAULT_MODES
    assert reads == 1
    first["read_message"] = gatemod.OFF
    for _ in range(10):
        assert gate.modes() == gatemod.DEFAULT_MODES
    assert reads == 1

    # External file creation invalidates cache
    config.write_json_atomic(
        str(modes_path),
        {"modes": {**gatemod.DEFAULT_MODES, "read_message": gatemod.ASK}},
    )
    assert gate.modes()["read_message"] == gatemod.ASK
    assert reads == 2
    assert gate.modes()["read_message"] == gatemod.ASK
    assert reads == 2

    # External edit invalidates cache
    config.write_json_atomic(
        str(modes_path),
        {"modes": {**gatemod.DEFAULT_MODES, "read_message": gatemod.OFF}},
    )
    assert gate.modes()["read_message"] == gatemod.OFF
    assert reads == 3
    assert gate.modes()["read_message"] == gatemod.OFF
    assert reads == 3

    # set_mode refreshes cache so an immediate modes() call does not re-read from disk
    gate.set_mode("read_message", gatemod.FREE)
    reads = 3  # la scrittura rilegge da disco: si conta da qui
    assert gate.modes()["read_message"] == gatemod.FREE
    assert reads == 3

    # File permission tamper fails closed and is NOT cached
    os.chmod(modes_path, 0o644)
    assert set(gate.modes().values()) == {gatemod.OFF}
    assert reads == 4
    assert set(gate.modes().values()) == {gatemod.OFF}
    assert reads == 5
    os.chmod(modes_path, 0o600)
    assert gate.modes()["read_message"] == gatemod.FREE
    assert reads == 6
    assert gate.modes()["read_message"] == gatemod.FREE
    assert reads == 6

    # Symlink replacement fails closed
    other = short_dir / "other_modes.json"
    config.write_json_atomic(
        str(other), {"modes": dict.fromkeys(ALL_TOOLS, gatemod.FREE)}
    )
    modes_path.unlink()
    modes_path.symlink_to(other)
    assert set(gate.modes().values()) == {gatemod.OFF}
    assert reads == 7

    # Deletion after valid file returns to defaults and caches them
    modes_path.unlink()
    assert gate.modes() == gatemod.DEFAULT_MODES
    assert reads == 8
    assert gate.modes() == gatemod.DEFAULT_MODES
    assert reads == 8

    # State directory permission tamper invalidates cached defaults and fails closed
    os.chmod(state_dir, 0o755)
    assert set(gate.modes().values()) == {gatemod.OFF}
    assert reads == 9
    os.chmod(state_dir, 0o700)
    assert gate.modes() == gatemod.DEFAULT_MODES
    assert reads == 10

    # Directory swap (new directory or symlink) invalidates cache
    alt_dir = short_dir / "alt_modes_state"
    alt_dir.mkdir(mode=0o700)
    config.write_json_atomic(
        str(alt_dir / gatemod.MODES_NAME),
        {"modes": {**gatemod.DEFAULT_MODES, "list_accounts": gatemod.OFF}},
    )
    backup_dir = short_dir / "backup_modes_state"
    state_dir.rename(backup_dir)
    alt_dir.rename(state_dir)
    assert gate.modes()["list_accounts"] == gatemod.OFF
    assert reads == 11

    state_dir.rename(alt_dir)
    state_dir.symlink_to(alt_dir)
    assert set(gate.modes().values()) == {gatemod.OFF}
    assert reads == 12


def test_set_mode_releases_changed_lock_during_atomic_write_and_serializes_writers(
    short_dir, monkeypatch
):
    state_dir = short_dir / "set_mode_lock_state"
    state_dir.mkdir(mode=0o700)
    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )

    changed_held = []
    write_lock_held = []
    real_write = config.write_json_atomic

    def probing_write(path, data):
        probe_res = [None, None]

        def probe():
            got_changed = gate.changed.acquire(blocking=False)
            if got_changed:
                gate.changed.release()
            got_write = gate._modes_write_lock.acquire(blocking=False)
            if got_write:
                gate._modes_write_lock.release()
            probe_res[0] = not got_changed
            probe_res[1] = not got_write

        t = threading.Thread(target=probe)
        t.start()
        t.join()
        changed_held.append(probe_res[0])
        write_lock_held.append(probe_res[1])
        return real_write(path, data)

    monkeypatch.setattr(config, "write_json_atomic", probing_write)
    gate.set_mode("read_message", gatemod.ASK)
    assert changed_held == [False]
    assert write_lock_held == [True]
    assert gate.modes()["read_message"] == gatemod.ASK

    # Concurrent set_mode calls on distinct tools must serialize without losing either update
    entered = threading.Event()
    proceed = threading.Event()
    first_call = [True]

    def slow_first_write(path, data):
        if first_call[0]:
            first_call[0] = False
            entered.set()
            proceed.wait(timeout=5.0)
        return real_write(path, data)

    monkeypatch.setattr(config, "write_json_atomic", slow_first_write)
    errors = []

    def run_set(tool, mode):
        try:
            gate.set_mode(tool, mode)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=run_set, args=("list_accounts", gatemod.OFF))
    t2 = threading.Thread(target=run_set, args=("list_folders", gatemod.OFF))
    t1.start()
    assert entered.wait(timeout=5.0)
    t2.start()
    time.sleep(0.05)
    proceed.set()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert errors == []
    modes = gate.modes()
    assert modes["list_accounts"] == gatemod.OFF
    assert modes["list_folders"] == gatemod.OFF

    # OSError during write_json_atomic raises INTERNAL without dropping jobs or bumping _version
    job_id = ("bot-a", "create_draft", gatemod.canonical({"account_id": "pec"}))
    record = {
        "requester": "bot-a",
        "op": "create_draft",
        "tool": "create_draft",
        "account": "pec",
        "state": "pending",
        "nonce": "e" * 32,
        "expires": int(time.time()) + 60,
        "deadline": time.monotonic() + 60,
        "details": b"{}",
    }
    with gate.changed:
        gate._jobs[job_id] = record
        version_before = gate._version

    def failing_write(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(config, "write_json_atomic", failing_write)
    with pytest.raises(GatewayError) as exc:
        gate.set_mode("create_draft", gatemod.OFF)
    assert exc.value.code == "INTERNAL"
    assert exc.value.message == "modo non salvato"
    with gate.changed:
        assert gate._jobs.get(job_id) is record
        assert gate._version == version_before


def test_modes_cache_reduces_read_calls_and_latency(short_dir, monkeypatch):
    state_dir = short_dir / "modes_bench_state"
    state_dir.mkdir(mode=0o700)
    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )
    gate.set_mode("read_message", gatemod.ASK)

    reads = 0
    real_read = config.read_state_file

    def counting_read(path, what):
        nonlocal reads
        reads += what == gatemod.MODES_NAME  # il file di estensione si conta a parte
        return real_read(path, what)

    monkeypatch.setattr(config, "read_state_file", counting_read)

    # Clear cache so the first call measures a cold miss and subsequent calls hit cache
    gate._invalidate_modes_cache()
    iterations = 200
    t0 = time.perf_counter()
    for _ in range(iterations):
        assert gate.modes()["read_message"] == gatemod.ASK
    cached_elapsed = time.perf_counter() - t0
    assert reads == 1

    # Compare against uncached read_state_file calls
    reads = 0
    t1 = time.perf_counter()
    for _ in range(iterations):
        gate._invalidate_modes_cache()
        assert gate.modes()["read_message"] == gatemod.ASK
    uncached_elapsed = time.perf_counter() - t1
    assert reads == iterations
    assert cached_elapsed < uncached_elapsed


def test_app_oauth_extend_status_loopback_survival_and_expired_callback_hint(
    w,
    token_server,  # noqa: F811
):
    from mailgw import accounts as accounts_mod

    mono = [10_000.0]
    wall = [1_700_000_000.0]
    w.app._store.clock = lambda: mono[0]
    w.app._store.wall_clock = lambda: wall[0]

    saved = admin(
        w,
        "app_provider_save",
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
    )
    assert saved["result"]["ok"], saved

    started = admin(
        w,
        "app_oauth_start",
        {"provider": "google", "name": "g_ext", "address": "me@gmail.com"},
    )
    assert started["ok"] and started["result"]["ok"], started
    res = started["result"]
    assert "auth_url" in res and "flow_id" in res and "expires_at" in res
    flow_id = res["flow_id"]
    url = res["auth_url"]
    state = parse_qs(urlsplit(url).query)["state"][0]

    # app_status exposes oauth_flows without state or PKCE verifier
    status = channel(w, "app_status")["result"]
    assert len(status["oauth_flows"]) == 1
    flow_info = status["oauth_flows"][0]
    assert flow_info["flow_id"] == flow_id
    assert flow_info["provider"] == "google"
    assert flow_info["name"] == "g_ext"
    assert flow_info["address"] == "me@gmail.com"
    assert flow_info["expires_epoch"] == res["expires_at"]
    assert flow_info["extensions_remaining"] == accounts_mod.MAX_FLOW_EXTENSIONS
    assert "state" not in flow_info and "verifier" not in flow_info

    # app_oauth_extend requires channel key (approval key is rejected)
    assert (
        channel(w, "app_oauth_extend", {"flow_id": flow_id}, key=w.approval)["error"][
            "code"
        ]
        == "UNAUTHORIZED"
    )

    # Extend flow once via channel key
    extended = channel(w, "app_oauth_extend", {"flow_id": flow_id})
    assert extended["ok"], extended
    assert extended["result"] == {
        "flow_id": flow_id,
        "expires_epoch": res["expires_at"] + accounts_mod.FLOW_SECONDS,
        "extensions_remaining": accounts_mod.MAX_FLOW_EXTENSIONS - 1,
    }
    after_ext = channel(w, "app_status")["result"]["oauth_flows"][0]
    assert after_ext["expires_epoch"] == extended["result"]["expires_epoch"]
    assert after_ext["extensions_remaining"] == accounts_mod.MAX_FLOW_EXTENSIONS - 1

    # Advance past original 300s timeout: loopback listener stays alive and callback succeeds
    mono[0] += accounts_mod.FLOW_SECONDS + 30
    wall[0] += accounts_mod.FLOW_SECONDS + 30
    time.sleep(0.4)  # allow _serve_callbacks to iterate with advanced clock
    cb_status, cb_body = callback(url, f"state={state}&code=FINTO-code")
    assert cb_status == 200 and "Casella collegata" in cb_body
    assert channel(w, "app_status")["result"]["oauth_flows"] == []

    # Start another flow to test expired callback recovery hint and expiry bump in _serve_callbacks
    started2 = admin(
        w,
        "app_oauth_start",
        {"provider": "google", "name": "g_exp", "address": "me@gmail.com"},
    )
    url2 = started2["result"]["auth_url"]
    flow_id2 = started2["result"]["flow_id"]
    bad_status, bad_body = callback(url2, "state=expired-or-unknown&code=x")
    assert bad_status == 400
    assert "Accesso scaduto o non riconosciuto" in bad_body
    assert "<p class='hint'>" in bad_body and "Caselle" in bad_body

    # Advance past expiry: _serve_callbacks prunes flow and bumps state version
    version_before = channel(w, "app_status")["result"]["version"]
    mono[0] += accounts_mod.FLOW_SECONDS + 10
    wall[0] += accounts_mod.FLOW_SECONDS + 10
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        st = channel(w, "app_status")["result"]
        if not st["oauth_flows"] and st["version"] > version_before:
            break
        time.sleep(0.05)
    st = channel(w, "app_status")["result"]
    assert st["oauth_flows"] == [] and st["version"] > version_before
    # solo il flusso davvero scaduto è dichiarato tale: quello completato nel browser no
    assert st["expired_oauth_flows"] == [flow_id2]
    assert (
        channel(w, "app_oauth_extend", {"flow_id": flow_id2})["error"]["code"]
        == "UNKNOWN_REQUEST"
    )


def test_modes_cache_follows_attachment_text_mode_file(short_dir):
    """La revoca scritta nel file di estensione non deve restare nascosta dietro la cache."""
    state_dir = short_dir / "ext_mode_state"
    state_dir.mkdir(mode=0o700)
    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )
    gate.set_mode("read_attachment_text", gatemod.FREE)
    assert gate.modes()["read_attachment_text"] == gatemod.FREE
    extension = state_dir / gatemod.ATTACHMENT_TEXT_MODE_NAME
    config.write_json_atomic(str(extension), {"mode": gatemod.OFF})
    assert gate.modes()["read_attachment_text"] == gatemod.OFF
    gate.set_mode("read_attachment_text", gatemod.ASK)
    assert gate.modes()["read_attachment_text"] == gatemod.ASK
    os.chmod(extension, 0o644)
    assert gate.modes()["read_attachment_text"] == gatemod.OFF
    assert gate.modes()["read_message"] == gatemod.FREE
    os.chmod(extension, 0o600)
    assert gate.modes()["read_attachment_text"] == gatemod.ASK


def test_modes_cache_follows_the_set_aside_file(short_dir):
    """Anche una modifica sul posto, che non tocca la cartella, deve valere subito."""
    state_dir = short_dir / "aside_mode_state"
    state_dir.mkdir(mode=0o700)
    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )
    assert gate.modes()["read_messages"] == gatemod.FREE
    aside = state_dir / config.SET_ASIDE_NAME
    content = {"modes": {"read_messages": "off"}, "fields": {}, "accounts": {}}
    config.write_json_atomic(str(aside), content)
    assert gate.modes()["read_messages"] == gatemod.OFF
    aside.write_text(json.dumps({**content, "modes": {"read_messages": "ask"}}))
    assert gate.modes()["read_messages"] == gatemod.ASK
    aside.write_text("null")
    assert set(gate.modes().values()) == {gatemod.OFF}


@pytest.mark.parametrize(
    "name", [gatemod.MODES_NAME, gatemod.ATTACHMENT_TEXT_MODE_NAME]
)
def test_null_state_file_is_not_an_absent_one(short_dir, name):
    state_dir = short_dir / "null_state"
    state_dir.mkdir(mode=0o700)
    config.write_json_atomic(str(state_dir / name), None)
    gate = gatemod.Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(state_dir)
    )
    modes = gate.modes()
    assert modes["read_attachment_text"] == gatemod.OFF
    if name == gatemod.MODES_NAME:
        assert set(modes.values()) == {gatemod.OFF}
