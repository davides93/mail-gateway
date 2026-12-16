"""Rinnovo OAuth contro endpoint finti su 127.0.0.1. Nessuna credenziale reale."""

import json
import logging
import socket
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from fakes import _serve
from mailgw import config
from mailgw.errors import ConfigError, GatewayError
from mailgw.providers import gmail, oauth, outlook
from mailgw.providers.http import HttpTransport
from mailgw.server import UnixServer
from mailgw.service import MailService

SECRETS = ("FINTO-client-id", "FINTO-client-secret", "FINTO-refresh")


class _Handler(BaseHTTPRequestHandler):
    """Fa sia da endpoint del token sia da API: l'API accetta solo `server.valid`."""

    def log_message(self, *args):
        pass

    def _reply(self, status, data):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/altrove")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s = self.server
        if self.path.endswith("/token"):
            time.sleep(s.delay)
            s.forms.append({k: v[0] for k, v in parse_qs(body.decode()).items()})
            s.token_paths.append(self.path)
            if s.fail:
                return self._reply(*s.fail)
            number = len(s.forms)
            if not s.keep_rejecting:
                s.valid = f"FINTO-access-{number}"
            reply = {"access_token": f"FINTO-access-{number}", "expires_in": s.lifetime}
            if s.rotate:
                reply["refresh_token"] = f"FINTO-refresh-ruotato-{number}"
            return self._reply(200, reply)
        self._api(201)

    def do_GET(self):
        self._api(200)

    def _api(self, status):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        self.server.api.append((self.command, token))
        if token != self.server.valid:
            return self._reply(401, {})
        self._reply(status, {})


@pytest.fixture
def fake():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.forms, server.token_paths, server.api = [], [], []
    server.fail, server.valid, server.delay, server.lifetime = None, "", 0, 3600
    server.rotate = server.keep_rejecting = False
    _serve(server)
    yield server
    server.shutdown()
    server.server_close()


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def source(port, **kwargs):
    kwargs.setdefault("client_secret", lambda: SECRETS[1])
    kwargs.setdefault("refresh_token", lambda: SECRETS[2])
    return oauth.OAuthToken(
        f"http://127.0.0.1:{port}/token",
        frozenset({("127.0.0.1", port)}),
        lambda: SECRETS[0],
        allow_loopback_http=True,
        **kwargs,
    )


def transport(fake, tokens, module=gmail):
    port = fake.server_address[1]
    return HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        module.ROUTES,
        tokens.token,
        allow_loopback_http=True,
        refresh=tokens.refresh,
    )


LIST = "/gmail/v1/users/me/messages"


def code_of(call):
    with pytest.raises(GatewayError) as caught:
        call()
    return caught.value.code


def test_cache_and_expiry(fake):
    clock = Clock()
    tokens = source(fake.server_address[1], clock=clock)
    api = transport(fake, tokens)
    api.request("GET", LIST)
    api.request("GET", LIST)
    assert len(fake.forms) == 1
    assert fake.forms[0] == {
        "grant_type": "refresh_token",
        "client_id": SECRETS[0],
        "client_secret": SECRETS[1],
        "refresh_token": SECRETS[2],
    }
    clock.now += 3600 - oauth.EXPIRY_MARGIN
    api.request("GET", LIST)
    assert len(fake.forms) == 2
    assert [t for _, t in fake.api] == ["FINTO-access-1"] * 2 + ["FINTO-access-2"]


@pytest.mark.parametrize(
    "method,module,path",
    [
        ("GET", gmail, LIST),
        ("POST", gmail, "/gmail/v1/users/me/drafts"),
        ("GET", outlook, "/v1.0/me/mailFolders/inbox/messages"),
        ("POST", outlook, "/v1.0/me/messages"),
    ],
)
def test_401_refreshes_once_and_retries(fake, method, module, path):
    api = transport(fake, source(fake.server_address[1]), module)
    api.request(method, path)
    fake.valid = "revocato"
    api.request(method, path)
    assert len(fake.forms) == 2 and len(fake.api) == 3


def test_persistent_401_stops_after_one_retry(fake):
    fake.keep_rejecting = True
    api = transport(fake, source(fake.server_address[1]))
    assert code_of(lambda: api.request("GET", LIST)) == "AUTH_REQUIRED"
    assert len(fake.forms) == 2 and len(fake.api) == 2


@pytest.mark.parametrize(
    "status,reply,code",
    [
        (
            400,
            {"error": "invalid_grant", "error_description": "FINTO-refresh"},
            "AUTH_REQUIRED",
        ),
        (400, b"non json", "AUTH_REQUIRED"),
        (401, {"error": "invalid_client"}, "AUTH_REQUIRED"),
        (403, {}, "AUTH_REQUIRED"),
        (400, {"error": "temporarily_unavailable"}, "PROVIDER_UNAVAILABLE"),
        (429, {}, "RATE_LIMITED"),
        (500, {}, "PROVIDER_UNAVAILABLE"),
        (503, b"<html>", "PROVIDER_UNAVAILABLE"),
        (302, {}, "PROVIDER_UNAVAILABLE"),
        (200, b"non json", "PROVIDER_UNAVAILABLE"),
        (200, {"access_token": "con\r\nInjection: 1"}, "PROVIDER_UNAVAILABLE"),
        (200, {"access_token": "ok", "expires_in": "mai"}, "PROVIDER_UNAVAILABLE"),
    ],
)
def test_token_errors(fake, status, reply, code):
    fake.fail = (status, reply)
    api = transport(fake, source(fake.server_address[1]))
    # Anche in creazione bozza: se manca il token nulla è partito.
    assert code_of(lambda: api.request("POST", "/gmail/v1/users/me/drafts")) == code
    assert fake.api == [] and len(fake.token_paths) == 1


def test_network_error_and_timeout(fake):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    assert code_of(source(port).token) == "PROVIDER_UNAVAILABLE"
    fake.delay = 0.5
    assert (
        code_of(source(fake.server_address[1], timeout=0.1).token)
        == "PROVIDER_UNAVAILABLE"
    )


def run_together(call, count=8):
    barrier, results = threading.Barrier(count), []

    def work():
        barrier.wait()
        try:
            results.append(call())
        except GatewayError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=work) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    return results


def test_concurrent_refresh_calls_endpoint_once(fake):
    fake.delay = 0.3
    tokens = source(fake.server_address[1])
    assert run_together(tokens.token) == ["FINTO-access-1"] * 8
    assert (
        run_together(lambda: tokens.refresh("FINTO-access-1")) == ["FINTO-access-2"] * 8
    )
    assert len(fake.forms) == 2


def test_concurrent_failure_is_shared_then_retried(fake):
    fake.delay, fake.fail = 0.3, (400, {"error": "invalid_grant"})
    tokens = source(fake.server_address[1])
    assert run_together(tokens.token) == ["AUTH_REQUIRED"] * 8
    assert len(fake.forms) == 1
    fake.fail = None  # Davide ha ricollegato l'account: la richiesta dopo riprova
    assert tokens.token() == "FINTO-access-2"


def test_rotated_refresh_token(fake):
    fake.rotate = True
    stored = ["FINTO-refresh"]
    tokens = source(
        fake.server_address[1], refresh_token=lambda: stored[0], client_secret=None
    )
    tokens.token()
    tokens.refresh("FINTO-access-1")
    stored[0] = (
        "FINTO-refresh-nuovo"  # sostituito nel file del segreto: ha la precedenza
    )
    tokens.refresh("FINTO-access-2")
    assert [f["refresh_token"] for f in fake.forms] == [
        "FINTO-refresh",
        "FINTO-refresh-ruotato-1",
        "FINTO-refresh-nuovo",
    ]
    assert all("client_secret" not in f for f in fake.forms)


def test_rotated_token_dropped_only_on_invalid_grant(fake):
    fake.rotate = True
    tokens = source(fake.server_address[1])
    tokens.token()
    for error in ("interaction_required", "invalid_grant"):
        fake.fail = (400, {"error": error})
        assert code_of(lambda: tokens.refresh("FINTO-access-1")) == "AUTH_REQUIRED"
    fake.fail = None
    tokens.token()
    assert [f["refresh_token"] for f in fake.forms[1:]] == [
        "FINTO-refresh-ruotato-1",
        "FINTO-refresh-ruotato-1",
        "FINTO-refresh",
    ]


@pytest.mark.parametrize(
    "scope,allowed",
    [
        ("Mail.ReadWrite offline_access", True),
        ("Mail.ReadWrite Mail.Send", False),
        ("https://graph.microsoft.com/Mail.Send.Shared", False),
    ],
)
def test_outlook_send_scope_is_refused(fake, scope, allowed):
    fake.fail = (200, {"access_token": "FINTO-a", "scope": scope})
    tokens = source(fake.server_address[1], forbid_send_scope=True)
    if allowed:
        assert tokens.token() == "FINTO-a"
    else:
        assert code_of(tokens.token) == "AUTH_REQUIRED"


def test_unreadable_secret(fake, tmp_path):
    folder = tmp_path / "secrets"
    folder.mkdir(mode=0o700)
    bad = folder / "x"
    bad.write_bytes(b"\xffFINTO")
    bad.chmod(0o400)
    loose = folder / "y"
    loose.write_text("FINTO")
    loose.chmod(0o644)  # leggibile da altri: rifiutato
    link = folder / "z"
    link.symlink_to(bad)  # link: rifiutato (O_NOFOLLOW)
    for name in ("x", "y", "z", "assente"):
        read = config.file_secret(str(folder), name)
        assert (
            code_of(source(fake.server_address[1], refresh_token=read).token)
            == "AUTH_REQUIRED"
        )
    assert (
        code_of(source(fake.server_address[1], refresh_token=lambda: "").token)
        == "AUTH_REQUIRED"
    )
    assert fake.forms == []


def test_file_secret_reads_and_strips_newline(tmp_path):
    folder = tmp_path / "secrets"
    folder.mkdir(mode=0o700)
    ok = folder / "ok"
    ok.write_text("FINTO-valore\n")
    ok.chmod(0o400)
    assert config.file_secret(str(folder), "ok")() == "FINTO-valore"
    open_dir = tmp_path / "aperta"
    open_dir.mkdir()
    open_dir.chmod(0o755)
    with pytest.raises(ConfigError):
        config.require_secrets_dir(str(open_dir))
    config.require_secrets_dir(str(folder))


def test_no_secret_in_logs_or_errors(fake, short_dir, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    port = fake.server_address[1]
    provider = gmail.GmailProvider("io@example.test", transport(fake, source(port)))
    server = UnixServer(
        str(short_dir / "s"),
        MailService({"g": provider}),
        [501],
        peer_uid_of=lambda _: 501,
    )
    server.bind()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    seen = []
    try:
        for status in (400, 500):
            fake.fail = (
                status,
                {"error": "invalid_grant", "error_description": " ".join(SECRETS)},
            )
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(server.path)
                request = json.dumps(
                    {
                        "v": 1,
                        "id": "1",
                        "op": "search_messages",
                        "params": {"account_id": "g"},
                    }
                ).encode()
                client.sendall(len(request).to_bytes(4, "big") + request)
                seen.append(
                    b"".join(iter(lambda: client.recv(4096), b"")).decode("latin-1")
                )
            try:
                source(port).token()
            except GatewayError:
                seen.append(traceback.format_exc())
    finally:
        server.stop()
        thread.join(timeout=5)
    assert "AUTH_REQUIRED" in seen[0] and "PROVIDER_UNAVAILABLE" in seen[2]
    out, err = capfd.readouterr()
    assert "esito=AUTH_REQUIRED" in caplog.text
    for text in (*seen, caplog.text, out, err):
        assert "FINTO" not in text


@pytest.mark.parametrize(
    "url,hosts,loopback",
    [
        ("https://evil.example/token", oauth.GOOGLE_HOSTS, False),
        ("https://oauth2.googleapis.com:8443/token", oauth.GOOGLE_HOSTS, False),
        ("https://oauth2.googleapis.com.evil.example/token", oauth.GOOGLE_HOSTS, False),
        ("https://a@oauth2.googleapis.com/token", oauth.GOOGLE_HOSTS, False),
        ("https://oauth2.googleapis.com/token?x=1", oauth.GOOGLE_HOSTS, False),
        ("http://oauth2.googleapis.com/token", oauth.GOOGLE_HOSTS, True),
        ("http://127.0.0.1:80/token", oauth.GOOGLE_HOSTS, True),
        ("http://127.0.0.1:80/token", frozenset({("127.0.0.1", 80)}), False),
    ],
)
def test_token_endpoint_allowlist(url, hosts, loopback):
    with pytest.raises(ConfigError):
        oauth.OAuthToken(
            url, hosts, lambda: "a", lambda: "b", allow_loopback_http=loopback
        )


def test_production_config_has_fixed_endpoints():
    base = {"socket_path": "/x/s", "allowed_uids": [501], "secrets_dir": "/x/s"}
    names = {
        "address": "io@example.test",
        "client_id_name": "id",
        "refresh_token_name": "refresh",
        "token_url": "http://127.0.0.1:1/token",
        "base_url": "http://127.0.0.1:1",
    }
    accounts = config.build(
        {
            **base,
            "accounts": {
                "g": {**names, "type": "gmail", "client_secret_name": "secret"},
                "o": {**names, "type": "outlook", "tenant": "consumers"},
            },
        }
    ).accounts
    for name, host, path, api in (
        ("g", "oauth2.googleapis.com", "/token", "gmail.googleapis.com"),
        (
            "o",
            "login.microsoftonline.com",
            "/consumers/oauth2/v2.0/token",
            "graph.microsoft.com",
        ),
    ):
        http = accounts[name]._http
        tokens = http._token.__self__
        assert tokens._endpoint == ("https", host, 443) and tokens._path == path
        assert tokens._forbid_send == (name == "o")
        assert (http._scheme, http._host, http._port) == ("https", api, 443)
    for bad in (
        {**names, "type": "gmail"},  # manca client_secret_name
        {**names, "type": "outlook"},  # manca tenant
        *(
            {**names, "type": "outlook", "tenant": t}
            for t in ("..", "a/b", "a@evil", "x?y", "a\n", "")
        ),
    ):
        with pytest.raises(ConfigError):
            config.build({**base, "accounts": {"a": bad}})
