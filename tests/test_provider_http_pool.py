"""Test per riuso SSLContext e connection pool HTTP/1.1 di HttpTransport."""

import http.client
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from fakes import _serve
from mailgw import config
from mailgw.errors import GatewayError
from mailgw.providers import gmail
from mailgw.providers import http as http_mod
from mailgw.providers.base import Criteria
from mailgw.providers.http import HttpTransport, open_connection

ROUTES = (
    ("GET", r"/items(?:/[A-Za-z0-9_-]+)?"),
    ("POST", r"/drafts"),
)


class _KeepAliveServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler_cls):
        super().__init__(("127.0.0.1", 0), handler_cls)
        self.lock = threading.Lock()
        self.accepted_connections = 0
        self.active_sockets: list = []
        self.requests: list[tuple[str, str, int]] = []
        self.delay = 0.0
        self.send_close_header = False
        self.drop_next_get = False
        self.drop_all_gets = False
        self.drop_post = False
        self.oversized_bytes = 0
        self.require_token: str | None = None

    def get_request(self):
        sock, addr = super().get_request()
        with self.lock:
            self.accepted_connections += 1
            self.active_sockets.append(sock)
        return sock, addr

    def close_active_sockets(self):
        with self.lock:
            sockets = list(self.active_sockets)
            self.active_sockets.clear()
        for sock in sockets:
            try:
                sock.shutdown(2)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


class _KeepAliveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _reply(self, status: int, body: bytes, close: bool = False):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close or self.server.send_close_header:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        s = self.server
        peer_port = self.client_address[1]
        with s.lock:
            s.requests.append(("GET", self.path, peer_port))
            should_drop = s.drop_all_gets or s.drop_next_get
            if s.drop_next_get:
                s.drop_next_get = False
        if should_drop:
            self.close_connection = True
            return
        if s.delay:
            time.sleep(s.delay)
        if s.require_token is not None:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {s.require_token}":
                return self._reply(401, b"{}")
        if self.path == "/items/big" and s.oversized_bytes:
            return self._reply(200, b"x" * s.oversized_bytes)
        payload = json.dumps({"path": self.path, "peer_port": peer_port}).encode()
        self._reply(200, payload)

    def do_POST(self):
        s = self.server
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        peer_port = self.client_address[1]
        with s.lock:
            s.requests.append(("POST", self.path, peer_port))
            should_drop = s.drop_post
        if should_drop:
            self.close_connection = True
            return
        self._reply(201, json.dumps({"created": True, "peer_port": peer_port}).encode())


class _Http10Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def keepalive_server():
    server = _KeepAliveServer(_KeepAliveHandler)
    _serve(server)
    yield server
    server.close_active_sockets()
    server.shutdown()
    server.server_close()


def _make_transport(server, **kwargs):
    port = server.server_address[1]
    return HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        ROUTES,
        kwargs.pop("token", lambda: "tok"),
        allow_loopback_http=True,
        **kwargs,
    )


def test_keep_alive_reuses_single_tcp_connection(keepalive_server):
    transport = _make_transport(keepalive_server)
    try:
        for i in range(50):
            reply = transport.json("GET", f"/items/{i}")
            assert reply["path"] == f"/items/{i}"
        assert keepalive_server.accepted_connections == 1
        assert len(transport._pool) == 1
    finally:
        transport.close()
    assert len(transport._pool) == 0


def test_default_ssl_context_cached_and_thread_safe(monkeypatch):
    created = []
    passed_contexts = []

    def fake_create_default_context():
        ctx = object()
        created.append(ctx)
        return ctx

    class DummyHTTPSConnection:
        def __init__(self, host, port, timeout=None, context=None):
            passed_contexts.append(context)

    monkeypatch.setattr(http_mod, "_SSL_CONTEXT", None)
    monkeypatch.setattr(ssl, "create_default_context", fake_create_default_context)
    monkeypatch.setattr(http.client, "HTTPSConnection", DummyHTTPSConnection)

    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        open_connection("https", "gmail.googleapis.com", 443)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert len(created) == 1
    assert len(passed_contexts) == 8
    assert all(ctx is created[0] for ctx in passed_contexts)

    custom = object()
    open_connection("https", "gmail.googleapis.com", 443, context=custom)
    assert len(created) == 1
    assert passed_contexts[-1] is custom


def test_stale_get_connection_retries_once_on_fresh_socket(keepalive_server):
    transport = _make_transport(keepalive_server)
    try:
        first = transport.json("GET", "/items/1")
        assert keepalive_server.accepted_connections == 1
        assert len(transport._pool) == 1

        # Il server chiude il socket inattivo prima della seconda GET.
        keepalive_server.close_active_sockets()
        time.sleep(0.05)

        second = transport.json("GET", "/items/2")
        assert second["path"] == "/items/2"
        assert second["peer_port"] != first["peer_port"]
        assert keepalive_server.accepted_connections == 2

        # Se anche la connessione nuova fallisce, GET fallisce senza loop infiniti.
        keepalive_server.drop_all_gets = True
        with pytest.raises(GatewayError) as exc:
            transport.json("GET", "/items/3")
        assert exc.value.code == "PROVIDER_UNAVAILABLE"
    finally:
        transport.close()


def test_post_uses_fresh_connection_and_never_retries_on_drop(keepalive_server):
    transport = _make_transport(keepalive_server)
    try:
        first_get = transport.json("GET", "/items/1")
        assert keepalive_server.accepted_connections == 1
        assert len(transport._pool) == 1

        # POST deve aprire una connessione nuova invece di riusare quella in pool.
        post_reply = transport.json("POST", "/drafts", payload={"subject": "ciao"})
        assert post_reply["created"] is True
        assert post_reply["peer_port"] != first_get["peer_port"]
        assert keepalive_server.accepted_connections == 2

        # Se la connessione cade durante POST: DRAFT_STATE_UNKNOWN, nessun retry.
        keepalive_server.drop_post = True
        before_posts = sum(1 for m, _, _ in keepalive_server.requests if m == "POST")
        with pytest.raises(GatewayError) as exc:
            transport.request("POST", "/drafts", payload={"subject": "bozza"})
        assert exc.value.code == "DRAFT_STATE_UNKNOWN"
        after_posts = sum(1 for m, _, _ in keepalive_server.requests if m == "POST")
        assert after_posts == before_posts + 1
    finally:
        transport.close()


def test_concurrent_gets_thread_safety_and_bounded_pool(keepalive_server):
    keepalive_server.delay = 0.05
    transport = _make_transport(keepalive_server, max_connections=4)
    barrier = threading.Barrier(8)
    results = []
    errors = []

    def worker(idx: int):
        barrier.wait()
        try:
            reply = transport.json("GET", f"/items/{idx}")
            results.append((idx, reply["path"]))
        except (GatewayError, OSError, ValueError, RuntimeError, KeyError) as exc:
            errors.append(exc)

    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert errors == []
        assert sorted(results) == [(i, f"/items/{i}") for i in range(8)]
        assert len(transport._pool) <= 4

        conns_before = keepalive_server.accepted_connections
        for i in range(4):
            assert (
                transport.json("GET", f"/items/reuse{i}")["path"] == f"/items/reuse{i}"
            )
        assert keepalive_server.accepted_connections == conns_before
    finally:
        transport.close()


def test_connection_disposal_on_connection_close(keepalive_server):
    keepalive_server.send_close_header = True
    transport = _make_transport(keepalive_server)
    try:
        transport.json("GET", "/items/1")
        assert len(transport._pool) == 0
        transport.json("GET", "/items/2")
        assert len(transport._pool) == 0
        assert keepalive_server.accepted_connections == 2
    finally:
        transport.close()


def test_connection_disposal_on_http10():
    server = _KeepAliveServer(_Http10Handler)
    _serve(server)
    transport = _make_transport(server)
    try:
        assert transport.json("GET", "/items/1") == {"ok": True}
        assert len(transport._pool) == 0
        assert transport.json("GET", "/items/2") == {"ok": True}
        assert len(transport._pool) == 0
        assert server.accepted_connections == 2
    finally:
        transport.close()
        server.shutdown()
        server.server_close()


def test_oversized_response_disposes_connection(keepalive_server, monkeypatch):
    monkeypatch.setattr(http_mod, "MAX_RESPONSE_BYTES", 64)
    keepalive_server.oversized_bytes = 256
    transport = _make_transport(keepalive_server)
    try:
        with pytest.raises(GatewayError) as exc:
            transport.request("GET", "/items/big")
        assert exc.value.code == "LIMIT_EXCEEDED"
        assert len(transport._pool) == 0

        # La richiesta successiva apre un socket pulito senza byte residui.
        reply = transport.json("GET", "/items/ok")
        assert reply["path"] == "/items/ok"
        assert keepalive_server.accepted_connections == 2
    finally:
        transport.close()


def test_idle_ttl_evicts_expired_connections_and_close_drains_pool(keepalive_server):
    now = [100.0]
    transport = _make_transport(keepalive_server, idle_ttl=30.0, clock=lambda: now[0])
    try:
        transport.json("GET", "/items/1")
        assert keepalive_server.accepted_connections == 1
        assert len(transport._pool) == 1

        # Entro il TTL: riusa.
        now[0] = 129.0
        transport.json("GET", "/items/2")
        assert keepalive_server.accepted_connections == 1

        # Oltre il TTL: chiude la vecchia connessione e ne apre una nuova.
        now[0] = 160.0
        transport.json("GET", "/items/3")
        assert keepalive_server.accepted_connections == 2
        assert len(transport._pool) == 1
    finally:
        transport.close()

    assert len(transport._pool) == 0
    # Dopo close(), nuove richieste non rimettono connessioni nel pool.
    transport.json("GET", "/items/4")
    assert len(transport._pool) == 0


def test_401_refresh_preserves_single_retry_with_keep_alive(keepalive_server):
    keepalive_server.require_token = "fresh-token"
    tokens = ["stale-token"]
    refreshes = []

    def refresh(stale: str) -> str:
        refreshes.append(stale)
        tokens[0] = "fresh-token"
        return tokens[0]

    transport = _make_transport(
        keepalive_server, token=lambda: tokens[0], refresh=refresh
    )
    try:
        reply = transport.json("GET", "/items/auth")
        assert reply["path"] == "/items/auth"
        assert refreshes == ["stale-token"]
        assert keepalive_server.accepted_connections == 1
    finally:
        transport.close()


class _GmailKeepAliveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _reply(self, payload: dict):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/gmail/v1/users/me/messages":
            messages = [{"id": f"m{i}"} for i in range(self.server.message_count)]
            return self._reply({"messages": messages})
        if self.server.delay:
            time.sleep(self.server.delay)
        msg_id = path.rsplit("/", 1)[-1]
        self._reply(
            {
                "id": msg_id,
                "internalDate": "1796634000000",
                "sizeEstimate": 512,
                "snippet": f"Snippet {msg_id}",
                "payload": {
                    "headers": [
                        {"name": "Subject", "value": f"Subject {msg_id}"},
                        {"name": "From", "value": f"Sender <{msg_id}@example.test>"},
                        {"name": "To", "value": "me@example.test"},
                    ]
                },
            }
        )


@pytest.mark.parametrize("limit", [20, 50])
def test_gmail_consecutive_searches_reuse_all_pooled_connections(limit):
    server = _KeepAliveServer(_GmailKeepAliveHandler)
    server.message_count = limit
    server.delay = 0.02
    _serve(server)
    port = server.server_address[1]
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        gmail.ROUTES,
        lambda: "tok",
        allow_loopback_http=True,
    )
    provider = gmail.GmailProvider("me@example.test", transport)
    try:
        deltas = []
        previous = 0
        for _ in range(3):
            results, _ = provider.search(Criteria(), limit=limit, cursor=None)
            assert len(results) == limit
            current = server.accepted_connections
            deltas.append(current - previous)
            previous = current
        assert deltas == [gmail.MAX_METADATA_WORKERS, 0, 0]
        assert len(transport._pool) == gmail.MAX_METADATA_WORKERS
    finally:
        provider.close()
        server.close_active_sockets()
        server.shutdown()
        server.server_close()


def test_oauth_account_wires_gmail_pool_cap_to_metadata_workers(tmp_path, monkeypatch):
    secrets_dir = str(tmp_path)
    gmail_item = {
        "type": "gmail",
        "address": "me@example.test",
        "client_id_name": "google_cid",
        "client_secret_name": "google_csec",
        "refresh_token_name": "gmail_rt",
    }
    outlook_item = {
        "type": "outlook",
        "address": "me@outlook.test",
        "tenant": "consumers",
        "client_id_name": "ms_cid",
        "refresh_token_name": "ms_rt",
    }

    gmail_provider = config.oauth_account("gmail", gmail_item, secrets_dir)
    outlook_provider = config.oauth_account("outlook", outlook_item, secrets_dir)
    assert gmail_provider._http._max_connections == gmail.MAX_METADATA_WORKERS
    assert outlook_provider._http._max_connections == 8

    # Verify oauth_account explicitly tracks gmail.MAX_METADATA_WORKERS for Gmail only.
    monkeypatch.setattr(gmail, "MAX_METADATA_WORKERS", 12)
    gmail_provider_custom = config.oauth_account("gmail", gmail_item, secrets_dir)
    outlook_provider_default = config.oauth_account(
        "outlook", outlook_item, secrets_dir
    )
    assert gmail_provider_custom._http._max_connections == 12
    assert outlook_provider_default._http._max_connections == 8
