"""Concorrenza di AppApi._admin, isolamento messaggi, callback OAuth e probe PEC leggero."""

import base64
import http.client
import json
import os
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from mailgw import accounts, config, consent
from mailgw.appapi import AppApi
from mailgw.providers.imap_pec import (
    ALLOWED_DRAFTS,
    ALLOWED_ENDPOINTS,
    GuardedIMAP4,
    ImapPecProvider,
)
from mailgw.service import MailService

CLIENT_ID = "FINTO-client-id"
CLIENT_SECRET = "FINTO-client-secret"
REFRESH = "FINTO-refresh-token"
G_SCOPE = " ".join((*consent.GOOGLE_SCOPES, "openid", "email"))


def _id_token(email: str) -> str:
    body = (
        base64.urlsafe_b64encode(json.dumps({"email": email}).encode())
        .decode()
        .rstrip("=")
    )
    return f"x.{body}.y"


class _DummyHistory:
    def __init__(self):
        self.rows = []
        self._lock = threading.Lock()

    def add(self, *args):
        with self._lock:
            self.rows.append(args)


class _DummyGate:
    def __init__(self):
        self.service = MailService({})
        self.history = _DummyHistory()
        self.dropped = []
        self.bumps = 0
        self._lock = threading.Lock()

    def bump(self):
        with self._lock:
            self.bumps += 1

    def drop_account(self, name: str):
        with self._lock:
            self.dropped.append(name)


def _put_secret(root, name: str, value: str) -> None:
    path = root / "secrets" / name
    path.write_text(value)
    os.chmod(path, 0o400)


def _http_get(port: int, path: str, host: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        body = resp.read().decode()
        return resp.status, body
    finally:
        conn.close()


def _callback_from_url(url_text: str, code: str = "CODICE-1"):
    redirect = parse_qs(urlsplit(url_text).query)["redirect_uri"][0]
    state = parse_qs(urlsplit(url_text).query)["state"][0]
    parts = urlsplit(redirect)
    return _http_get(parts.port, f"{parts.path}?state={state}&code={code}")


@pytest.fixture
def env(tmp_path):
    for d in ("secrets", "state"):
        (tmp_path / d).mkdir(mode=0o700)
        os.chmod(tmp_path / d, 0o700)
    (tmp_path / "etc").mkdir()
    raw = {
        "socket_path": "/x/s",
        "allowed_uids": [501],
        "secrets_dir": str(tmp_path / "secrets"),
        "accounts_file": str(tmp_path / "state" / "accounts.json"),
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
    cfg = tmp_path / "etc" / "config.json"
    cfg.write_text(json.dumps(raw))
    _put_secret(tmp_path, "google-client-id", CLIENT_ID)
    _put_secret(tmp_path, "google-client-secret", CLIENT_SECRET)
    _put_secret(tmp_path, "microsoft-client-id", "MS-APP-ID")
    return tmp_path, cfg, raw


@pytest.fixture
def token_server():
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            with self.server.lock:
                self.server.forms.append((self.path, form))
                hook = self.server.hook
                status, reply = self.server.reply
            if hook is not None:
                custom = hook(self.path, form)
                if custom is not None:
                    status, reply = custom
            data = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    class _Srv(ThreadingHTTPServer):
        daemon_threads = True

    server = _Srv(("127.0.0.1", 0), _Handler)
    server.lock = threading.Lock()
    server.forms = []
    server.hook = None
    server.reply = (
        200,
        {
            "refresh_token": REFRESH,
            "scope": G_SCOPE,
            "id_token": _id_token("me@gmail.com"),
        },
    )
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    yield server
    server.shutdown()
    server.server_close()


def _make_api(env, token_server, pec_check=None):
    _root, cfg, _ = env
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    app = accounts.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        google_kwargs={
            "url": f"http://127.0.0.1:{port}/g",
            "hosts": hosts,
            "loopback": True,
        },
        microsoft_kwargs={
            "url": f"http://127.0.0.1:{port}/m",
            "hosts": hosts,
            "loopback": True,
        },
        revoke_kwargs={
            "url": f"http://127.0.0.1:{port}/revoke",
            "hosts": hosts,
            "loopback": True,
        },
        pec_check=pec_check or (lambda *a: True),
    )
    gate = _DummyGate()
    api = AppApi(gate, accounts=app)
    return api, app, gate


def _pec_args(name="pec1", address="me@pec.example.test"):
    return {
        "name": name,
        "address": address,
        "host": sorted(ALLOWED_ENDPOINTS)[0][0],
        "drafts_folder": sorted(ALLOWED_DRAFTS)[0],
        "password": "FINTA-PASSWORD",
    }


# The slow side holds until it is released, 5 s at most: a call that waited for it would take that
# long. Anything well below that proves it was not blocked, also on a busy CI runner.
NOT_BLOCKED_S = 2.0


def _wait_listener_closed(api: AppApi, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while api._listener is not None and time.monotonic() < deadline:
        time.sleep(0.05)


def test_slow_pec_check_does_not_block_oauth_provider_or_callback(env, token_server):
    entered = threading.Event()
    release = threading.Event()
    lock_held_during_probe = []

    def slow_pec(item, secrets_dir, probe):
        lock_held_during_probe.append(api._admin.locked())
        entered.set()
        release.wait(timeout=5)
        return True

    api, app, _ = _make_api(env, token_server, pec_check=slow_pec)

    # Avvia un flusso OAuth prima del PEC lento per testare anche il callback concorrente
    pre = api._oauth_start(
        {"provider": "google", "name": "g1", "address": "me@gmail.com"}
    )
    assert pre["ok"]

    pec_result = {}

    def run_pec():
        pec_result["value"] = api._pec_add(_pec_args("pec1"))

    t = threading.Thread(target=run_pec)
    t.start()
    assert entered.wait(timeout=2)
    try:
        assert lock_held_during_probe == [False]

        t0 = time.monotonic()
        r_oauth = api._oauth_start(
            {"provider": "google", "name": "g2", "address": "two@gmail.com"}
        )
        dt_oauth = time.monotonic() - t0
        assert r_oauth["ok"] and dt_oauth < NOT_BLOCKED_S

        t0 = time.monotonic()
        r_prov = api._provider_save(
            {
                "provider": "microsoft",
                "client_id": "MS-NEW",
                "replace": "yes",
            }
        )
        dt_prov = time.monotonic() - t0
        assert r_prov["ok"] and dt_prov < NOT_BLOCKED_S

        t0 = time.monotonic()
        status, _ = _callback_from_url(pre["auth_url"], code="C1")
        dt_cb = time.monotonic() - t0
        assert status == 200 and dt_cb < NOT_BLOCKED_S
    finally:
        release.set()
        t.join(timeout=5)

    assert pec_result["value"]["ok"]
    with api._admin:
        app.flows.clear()
    _wait_listener_closed(api)


def test_slow_google_revoke_does_not_block_oauth_or_callback(env, token_server):
    api, _app, _ = _make_api(env, token_server)

    # Collega prima gmail1 da scollegare
    first = api._oauth_start(
        {"provider": "google", "name": "gmail1", "address": "me@gmail.com"}
    )
    assert _callback_from_url(first["auth_url"])[0] == 200
    _wait_listener_closed(api)

    # Prepara un secondo flusso OAuth il cui callback arriverà durante la revoca lenta
    second = api._oauth_start(
        {"provider": "google", "name": "gmail2", "address": "two@gmail.com"}
    )
    assert second["ok"]

    entered = threading.Event()
    release = threading.Event()
    lock_held_during_revoke = []

    def hook(path, form):
        if path == "/revoke":
            lock_held_during_revoke.append(api._admin.locked())
            entered.set()
            release.wait(timeout=5)
            return (200, {})
        return (
            200,
            {
                "refresh_token": "R2",
                "scope": G_SCOPE,
                "id_token": _id_token("two@gmail.com"),
            },
        )

    token_server.hook = hook
    rem_result = {}
    t = threading.Thread(
        target=lambda: rem_result.setdefault(
            "v", api._account_remove({"name": "gmail1"})
        )
    )
    t.start()
    assert entered.wait(timeout=2)
    try:
        assert lock_held_during_revoke == [False]

        t0 = time.monotonic()
        r_prov = api._provider_save(
            {"provider": "microsoft", "client_id": "MS-2", "replace": "yes"}
        )
        assert r_prov["ok"] and (time.monotonic() - t0) < NOT_BLOCKED_S

        t0 = time.monotonic()
        status, _ = _callback_from_url(second["auth_url"], code="C2")
        assert status == 200 and (time.monotonic() - t0) < NOT_BLOCKED_S
    finally:
        release.set()
        t.join(timeout=5)

    assert rem_result["v"]["ok"]
    accounts = config.load_accounts_file(str(env[0] / "state" / "accounts.json"))
    assert "gmail1" not in accounts and "gmail2" in accounts
    _wait_listener_closed(api)


def test_slow_oauth_exchange_does_not_block_concurrent_callback_or_admin_and_keeps_listener_alive(
    env, token_server
):
    api, app, _ = _make_api(env, token_server)

    f1 = api._oauth_start(
        {"provider": "google", "name": "g1", "address": "one@gmail.com"}
    )
    f2 = api._oauth_start(
        {"provider": "google", "name": "g2", "address": "two@gmail.com"}
    )
    assert f1["ok"] and f2["ok"]

    entered = threading.Event()
    release = threading.Event()
    lock_held_during_exchange = []

    def hook(path, form):
        if form.get("code") == "SLOW":
            lock_held_during_exchange.append(api._admin.locked())
            entered.set()
            release.wait(timeout=5)
            return (
                200,
                {
                    "refresh_token": "R1",
                    "scope": G_SCOPE,
                    "id_token": _id_token("one@gmail.com"),
                },
            )
        return (
            200,
            {
                "refresh_token": "R2",
                "scope": G_SCOPE,
                "id_token": _id_token("two@gmail.com"),
            },
        )

    token_server.hook = hook

    cb1 = {}
    t = threading.Thread(
        target=lambda: cb1.setdefault(
            "r", _callback_from_url(f1["auth_url"], code="SLOW")
        )
    )
    t.start()
    assert entered.wait(timeout=2)
    try:
        assert lock_held_during_exchange == [False]

        # Il secondo callback (su ThreadingHTTPServer) completa subito mentre il primo è in volo
        t0 = time.monotonic()
        status2, _ = _callback_from_url(f2["auth_url"], code="FAST")
        assert status2 == 200 and (time.monotonic() - t0) < NOT_BLOCKED_S

        # Ora app.flows è vuoto, ma il primo callback è ancora in volo: il listener deve restare vivo
        time.sleep(1.2)
        with api._admin:
            assert app.flows == {}
            assert api._active_callbacks == 1
            assert api._listener is not None
        port = urlsplit(
            parse_qs(urlsplit(f1["auth_url"]).query)["redirect_uri"][0]
        ).port
        probe_status, _ = _http_get(port, "/oauth/callback?state=unknown")
        assert probe_status == 400
    finally:
        release.set()
        t.join(timeout=5)

    assert cb1["r"][0] == 200
    accounts = config.load_accounts_file(str(env[0] / "state" / "accounts.json"))
    assert set(accounts) == {"g1", "g2"}

    _wait_listener_closed(api)
    assert api._listener is None


def test_concurrent_finish_callback_same_state_succeeds_at_most_once(env, token_server):
    api, _app, _ = _make_api(env, token_server)
    started = api._oauth_start(
        {"provider": "google", "name": "g1", "address": "me@gmail.com"}
    )
    state = parse_qs(urlsplit(started["auth_url"]).query)["state"][0]

    barrier = threading.Barrier(2)
    outcomes = []
    lock = threading.Lock()

    def worker():
        barrier.wait(timeout=2)
        outcome = api.finish_callback({"state": state, "code": "CODE-ONCE"})
        with lock:
            outcomes.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert sorted(outcomes) == [(False, False), (True, True)]
    assert len(token_server.forms) == 1
    _wait_listener_closed(api)


def test_concurrent_admin_actions_isolate_messages_and_preserve_accounts_json(
    env, token_server
):
    api, app, _ = _make_api(env, token_server)

    # Crea una casella gmail1 da rimuovere in parallelo all'aggiunta PEC e al salvataggio provider
    started = api._oauth_start(
        {"provider": "google", "name": "gmail1", "address": "me@gmail.com"}
    )
    assert _callback_from_url(started["auth_url"])[0] == 200
    _wait_listener_closed(api)

    barrier = threading.Barrier(3)
    results = {}

    def slow_pec(item, secrets_dir, probe):
        barrier.wait(timeout=3)
        return True

    def hook(path, form):
        if path == "/revoke":
            barrier.wait(timeout=3)
            return (200, {})
        return None

    app.pec_check = slow_pec
    token_server.hook = hook

    def run_pec():
        results["pec"] = api._pec_add(_pec_args("pec1"))

    def run_remove():
        results["remove"] = api._account_remove({"name": "gmail1"})

    def run_provider():
        barrier.wait(timeout=3)
        results["provider"] = api._provider_save(
            {
                "provider": "microsoft",
                "client_id": "MS-ISOLATED",
                "replace": "yes",
            }
        )

    threads = [
        threading.Thread(target=run_pec),
        threading.Thread(target=run_remove),
        threading.Thread(target=run_provider),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert results["pec"]["ok"] and len(results["pec"]["messages"]) == 1
    assert "Casella pec1" in results["pec"]["messages"][0]
    assert "gmail1" not in results["pec"]["messages"][0]
    assert "Outlook" not in results["pec"]["messages"][0]

    assert results["remove"]["ok"] and len(results["remove"]["messages"]) == 1
    assert "Casella gmail1 scollegata" in results["remove"]["messages"][0]
    assert "pec1" not in results["remove"]["messages"][0]

    assert results["provider"]["ok"] and len(results["provider"]["messages"]) == 1
    assert "Outlook / Hotmail (Microsoft)" in results["provider"]["messages"][0]
    assert "pec1" not in results["provider"]["messages"][0]

    assert app.flash == []
    accounts = config.load_accounts_file(str(env[0] / "state" / "accounts.json"))
    assert set(accounts) == {"pec1"}
    assert accounts["pec1"]["type"] == "pec"


def test_concurrent_same_name_different_type_commit_rejected_under_secrets_lock(
    env, token_server
):
    pec_entered = threading.Event()
    pec_release = threading.Event()

    def gated_pec(item, secrets_dir, probe):
        pec_entered.set()
        pec_release.wait(timeout=5)
        return True

    api, _app, _ = _make_api(env, token_server, pec_check=gated_pec)

    # Entrambi passano la validazione iniziale sullo stesso nome "shared" prima di ogni commit
    oauth_started = api._oauth_start(
        {"provider": "google", "name": "shared", "address": "me@gmail.com"}
    )
    assert oauth_started["ok"]

    pec_result = {}
    t = threading.Thread(
        target=lambda: pec_result.setdefault("v", api._pec_add(_pec_args("shared")))
    )
    t.start()
    assert pec_entered.wait(timeout=2)
    try:
        # Gmail completa il commit mentre PEC è fermo nel probe
        assert _callback_from_url(oauth_started["auth_url"])[0] == 200
    finally:
        pec_release.set()
        t.join(timeout=5)

    assert not pec_result["v"]["ok"]
    assert any("già usato" in m for m in pec_result["v"]["messages"])
    accounts = config.load_accounts_file(str(env[0] / "state" / "accounts.json"))
    assert accounts["shared"]["type"] == "gmail"
    assert not (env[0] / "secrets" / "shared-pec").exists()
    _wait_listener_closed(api)


def test_pec_probe_runs_four_commands_and_transfers_under_1kb_on_large_mailbox(
    tmp_path, monkeypatch
):
    uids_line = "* SEARCH " + " ".join(str(i) for i in range(1, 5001))
    big_body = b"From: a@pec.test\r\nSubject: Big\r\n\r\n" + (b"X" * 200 * 1024)

    class _CountingImapHandler(socketserver.StreamRequestHandler):
        def _send(self, data: bytes):
            self.server.bytes_sent += len(data)
            self.wfile.write(data)

        def send_line(self, line: str):
            self._send(line.encode("ascii") + b"\r\n")

        def handle(self):
            self.send_line("* OK ready")
            while raw_line := self.rfile.readline():
                self.server.bytes_received += len(raw_line)
                text = raw_line.decode("ascii").rstrip("\r\n")
                tag, command = text.split(" ", 1)
                verb = command.split()[0]
                self.server.commands.append(verb)
                if verb == "CAPABILITY":
                    self.send_line("* CAPABILITY IMAP4rev1")
                elif verb == "LOGIN":
                    pass
                elif verb == "EXAMINE":
                    self.send_line("* 5000 EXISTS")
                    self.send_line("* OK [UIDVALIDITY 42] ok")
                elif command.startswith("UID SEARCH"):
                    self.send_line(uids_line)
                elif command.startswith("UID FETCH"):
                    if "RFC822.SIZE" in command:
                        self.send_line(
                            f"* 5000 FETCH (UID 5000 RFC822.SIZE {len(big_body)} "
                            'INTERNALDATE " 7-Dec-2026 10:00:00 +0100")'
                        )
                    else:
                        self._send(
                            b"* 5000 FETCH (UID 5000 BODY[] {%d}\r\n" % len(big_body)
                            + big_body
                            + b")\r\n"
                        )
                elif verb == "LOGOUT":
                    self.send_line("* BYE")
                    self.send_line(f"{tag} OK")
                    return
                self.send_line(f"{tag} OK done")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _CountingImapHandler)
    server.daemon_threads = True
    server.commands = []
    server.bytes_sent = 0
    server.bytes_received = 0
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    try:
        host, port = server.server_address

        def fake_build(name, item, secrets_dir):
            return ImapPecProvider(
                address="me@pec.example.test",
                host=host,
                port=port,
                drafts_folder="Bozze",
                password=lambda: "FINTA-PASSWORD",
                allowed_endpoints=frozenset({(host, port)}),
                connect=GuardedIMAP4,
            )

        monkeypatch.setattr(config, "build_account", fake_build)
        assert (
            accounts.AccountStore._pec_check({"type": "pec"}, str(tmp_path), "probe")
            is True
        )
        assert server.commands == ["CAPABILITY", "LOGIN", "EXAMINE", "LOGOUT"]
        assert (server.bytes_sent + server.bytes_received) < 1024
    finally:
        server.shutdown()
        server.server_close()
