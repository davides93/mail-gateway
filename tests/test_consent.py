"""Consenso Google contro endpoint finti su 127.0.0.1. Nessuna credenziale reale."""

import base64
import hashlib
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from mailgw.http_hardening import (
    MAX_HEADER_LINE,
    MAX_HEADERS,
    MAX_HTTP_WORKERS,
    MAX_REQUEST_LINE,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import google_consent as gc

from fakes import _serve
from mailgw.errors import ConfigError

CLIENT = ("FINTO-id", "FINTO-secret")
OK_SCOPE = " ".join(gc.SCOPES)


class _Token(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.forms.append({k: v[0] for k, v in parse_qs(body.decode()).items()})
        status, reply = self.server.reply
        data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def token_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Token)
    server.daemon_threads, server.forms = True, []
    server.reply = (200, {"refresh_token": "FINTO-refresh", "scope": OK_SCOPE})
    _serve(server)
    yield server
    server.shutdown()
    server.server_close()


def drive(token_server, tamper_state=False, extra_query=""):
    """Esegue run() con un "browser" finto; ritorna (esito, stampato, appunti)."""
    shown, clip, errors = [], [], []

    def show(text=""):
        shown.append(text)
        if text.startswith(gc.AUTH_URL):
            query = parse_qs(urlsplit(text).query)
            assert query["scope"] == [OK_SCOPE] and query["code_challenge_method"] == [
                "S256"
            ]
            assert query["access_type"] == ["offline"]
            state = "sbagliato" if tamper_state else query["state"][0]
            target = (
                query["redirect_uri"][0]
                + f"?state={state}&code=FINTO-code"
                + extra_query
            )
            threading.Thread(
                target=lambda: urllib.request.urlopen(target).read()
            ).start()
            drive.challenge = query["code_challenge"][0]

    def run():
        try:
            gc.run(
                read_secret=lambda prompt: CLIENT[0 if "ID" in prompt else 1],
                show=show,
                wait_enter=lambda prompt: None,
                copy=clip.append,
                timeout=5,
                exchange_kwargs={
                    "url": f"http://127.0.0.1:{token_server.server_address[1]}/token",
                    "hosts": frozenset({("127.0.0.1", token_server.server_address[1])}),
                    "loopback": True,
                },
            )
        except gc.ConsentError as exc:
            errors.append(str(exc))

    run()
    return errors, "\n".join(shown), clip


def test_full_flow_puts_token_only_in_clipboard_then_clears_it(token_server):
    errors, out, clip = drive(token_server)
    assert errors == []
    assert clip == ["FINTO-refresh", ""]
    assert (
        "FINTO-refresh" not in out and CLIENT[1] not in out
    )  # né token né secret nell'output
    assert "FINTO-code" not in out
    form = token_server.forms[0]
    assert form["grant_type"] == "authorization_code" and form["code"] == "FINTO-code"
    digest = hashlib.sha256(form["code_verifier"].encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == drive.challenge
    assert form["redirect_uri"].startswith("http://127.0.0.1:")


def test_wrong_state_is_rejected_before_any_exchange(token_server):
    shown, clip, errors, statuses = [], [], [], []

    def show(text=""):
        shown.append(text)
        if text.startswith(gc.AUTH_URL):
            query = parse_qs(urlsplit(text).query)
            base = query["redirect_uri"][0]
            real_state = query["state"][0]

            def browser():
                try:
                    urllib.request.urlopen(
                        base + "?state=sbagliato&code=FINTO-evil"
                    ).read()
                except urllib.error.HTTPError as exc:
                    statuses.append(exc.code)
                else:
                    statuses.append(200)
                assert token_server.forms == [] and clip == []
                with urllib.request.urlopen(
                    base + f"?state={real_state}&code=FINTO-code"
                ) as resp:
                    statuses.append(resp.status)

            threading.Thread(target=browser, daemon=True).start()

    try:
        gc.run(
            read_secret=lambda prompt: CLIENT[0 if "ID" in prompt else 1],
            show=show,
            wait_enter=lambda prompt: None,
            copy=clip.append,
            timeout=5,
            exchange_kwargs={
                "url": f"http://127.0.0.1:{token_server.server_address[1]}/token",
                "hosts": frozenset({("127.0.0.1", token_server.server_address[1])}),
                "loopback": True,
            },
        )
    except gc.ConsentError as exc:
        errors.append(str(exc))

    assert errors == []
    assert statuses == [400, 200]
    assert (
        len(token_server.forms) == 1 and token_server.forms[0]["code"] == "FINTO-code"
    )
    assert clip == ["FINTO-refresh", ""]


def _raw_http(port: int, request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
        sock.sendall(request)
        chunks = []
        while chunk := sock.recv(4096):
            chunks.append(chunk)
        return b"".join(chunks)


def test_invalid_host_is_rejected_and_listener_stays_open():
    server = gc.listen()
    port = server.server_address[1]
    result, errors = [], []

    def run_wait():
        try:
            result.append(
                gc.wait_for_redirect(server, state="stato-valido", timeout=2.0)
            )
        except gc.ConsentError as exc:
            errors.append(str(exc))

    worker = threading.Thread(target=run_wait, daemon=True)
    worker.start()

    bad_requests = [
        b"GET /callback?state=stato-valido&code=evil HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
        f"GET /callback?state=stato-valido&code=evil HTTP/1.1\r\nHost: 127.0.0.1:{port + 1}\r\nConnection: close\r\n\r\n".encode(),
        b"GET /callback?state=stato-valido&code=evil HTTP/1.0\r\n\r\n",
    ]
    for req in bad_requests:
        resp = _raw_http(port, req)
        assert resp.startswith(b"HTTP/1.0 421 ")

    ok_req = (
        f"GET /callback?state=stato-valido&code=FINTO-ok HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    ).encode()
    ok_resp = _raw_http(port, ok_req)
    assert ok_resp.startswith(b"HTTP/1.0 200 ")

    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert errors == []
    assert result == ["FINTO-ok"]


def test_stalled_connection_does_not_hang_past_timeout():
    server = gc.listen()
    port = server.server_address[1]
    stalled = socket.create_connection(("127.0.0.1", port), timeout=1.0)
    try:
        stalled.sendall(b"G")
        started = time.monotonic()
        with pytest.raises(gc.ConsentError, match="tempo scaduto"):
            gc.wait_for_redirect(server, state="stato-timeout", timeout=0.3)
        elapsed = time.monotonic() - started
        assert elapsed < 1.0
    finally:
        stalled.close()


def test_stalled_connection_does_not_block_concurrent_valid_callback():
    server = gc.listen()
    port = server.server_address[1]
    stalled = socket.create_connection(("127.0.0.1", port), timeout=1.0)
    result, errors = [], []
    try:
        stalled.sendall(b"G")

        def run_wait():
            try:
                result.append(
                    gc.wait_for_redirect(server, state="stato-valido", timeout=2.0)
                )
            except gc.ConsentError as exc:
                errors.append(str(exc))

        worker = threading.Thread(target=run_wait, daemon=True)
        worker.start()

        started = time.monotonic()
        ok_req = (
            f"GET /callback?state=stato-valido&code=FINTO-concurrent HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode()
        ok_resp = _raw_http(port, ok_req)
        assert ok_resp.startswith(b"HTTP/1.0 200 ")

        worker.join(timeout=2.0)
        elapsed = time.monotonic() - started
        assert not worker.is_alive()
        assert elapsed < 1.0
        assert errors == []
        assert result == ["FINTO-concurrent"]
    finally:
        stalled.close()


def test_user_denied_consent(token_server):
    errors, _, clip = drive(token_server, extra_query="&error=access_denied")
    assert errors == ["consenso negato o incompleto"] and clip == []


@pytest.mark.parametrize(
    "reply,message",
    [
        (
            (400, {"error": "invalid_client", "error_description": "FINTO-secret"}),
            "rifiutato lo scambio",
        ),
        ((200, {"scope": OK_SCOPE}), "token di rinnovo"),
        (
            (200, {"refresh_token": "FINTO-r", "scope": gc.SCOPES[0]}),
            "permessi mancanti",
        ),
        (
            (
                200,
                {
                    "refresh_token": "FINTO-r",
                    "scope": OK_SCOPE + " https://mail.google.com/",
                },
            ),
            "più ampi",
        ),
        (
            (
                200,
                {
                    "refresh_token": "FINTO-r",
                    "scope": OK_SCOPE + " https://www.googleapis.com/auth/gmail.send",
                },
            ),
            "più ampi",
        ),
        ((200, {"refresh_token": "a\nb", "scope": OK_SCOPE}), "token di rinnovo"),
        ((200, {"refresh_token": "", "scope": OK_SCOPE}), "token di rinnovo"),
        ((200, {"refresh_token": "a" * 8001, "scope": OK_SCOPE}), "token di rinnovo"),
        ((200, b"[" * 2000 + b"]" * 2000), "rifiutato lo scambio"),
    ],
)
def test_bad_token_replies_never_reach_the_clipboard(token_server, reply, message):
    token_server.reply = reply
    errors, out, clip = drive(token_server)
    assert errors and message in errors[0] and clip == []
    assert "FINTO-secret" not in errors[0] + out


def test_harmless_identity_scopes_are_accepted(token_server):
    token_server.reply = (
        200,
        {
            "refresh_token": "FINTO-r",
            "scope": OK_SCOPE
            + " openid https://www.googleapis.com/auth/userinfo.email",
        },
    )
    assert drive(token_server)[0] == []


def test_timeout_without_browser(token_server):
    with pytest.raises(gc.ConsentError, match="tempo scaduto"):
        gc.wait_for_redirect(gc.listen(), "x", 0.2)


def test_empty_client_values():
    with pytest.raises(gc.ConsentError):
        gc.run(read_secret=lambda prompt: "", show=lambda *_: None)


def test_production_endpoint_is_fixed_to_google():
    for url in ("https://evil.example/token", "http://oauth2.googleapis.com/token"):
        with pytest.raises(ConfigError):
            gc.exchange("c", "v", "r", "i", "s", url=url)


def test_stalled_connections_cap_worker_threads():
    server = gc.listen()
    port = server.server_address[1]
    result, errors = [], []

    def run_wait():
        try:
            result.append(
                gc.wait_for_redirect(server, state="stato-flood", timeout=5.0)
            )
        except gc.ConsentError as exc:
            errors.append(str(exc))

    worker = threading.Thread(target=run_wait, daemon=True)
    worker.start()

    sockets = []
    try:
        baseline = threading.active_count()
        sockets = [
            socket.create_connection(("127.0.0.1", port), timeout=2.0)
            for _ in range(32)
        ]
        for s in sockets:
            try:
                s.sendall(b"GET /callback HTTP/1.0\r\nX-Pad: ")
            except OSError:
                pass
        time.sleep(0.4)
        assert threading.active_count() - baseline <= MAX_HTTP_WORKERS
        assert server._workers._value == 0

        for s in sockets:
            s.close()
        sockets.clear()

        deadline = time.monotonic() + 2.0
        while server._workers._value < MAX_HTTP_WORKERS and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server._workers._value == MAX_HTTP_WORKERS

        ok_req = (
            f"GET /callback?state=stato-flood&code=FINTO-after-flood HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode()
        ok_resp = _raw_http(port, ok_req)
        assert ok_resp.startswith(b"HTTP/1.0 200 ")

        worker.join(timeout=2.0)
        assert not worker.is_alive()
        assert errors == []
        assert result == ["FINTO-after-flood"]
    finally:
        for s in sockets:
            s.close()
        server.done.set()
        worker.join(timeout=2.0)


def test_slow_header_trickle_hits_cumulative_deadline_without_do_get(monkeypatch):
    assert gc._Catcher.timeout == 5
    do_get_called = []
    orig_do_get = gc._Catcher.do_GET

    def tracked_do_get(self):
        do_get_called.append(True)
        return orig_do_get(self)

    monkeypatch.setattr(gc._Catcher, "do_GET", tracked_do_get)

    server = gc.listen()
    port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    slow = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    try:
        slow.sendall(b"GET /callback?state=wrong HTTP/1.0\r\nX-Slow: ")
        disconnected = False
        resp = b""
        try:
            for _ in range(4):
                time.sleep(1.5)
                slow.sendall(b"a")
            slow.sendall(b"\r\n\r\n")
            resp = slow.recv(4096)
        except OSError:
            disconnected = True
        assert disconnected or resp == b""
        assert not do_get_called
    finally:
        slow.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_oversized_request_line_and_headers_rejected_before_do_get(monkeypatch):
    do_get_calls = 0
    orig_do_get = gc._Catcher.do_GET

    def tracked_do_get(self):
        nonlocal do_get_calls
        do_get_calls += 1
        return orig_do_get(self)

    monkeypatch.setattr(gc._Catcher, "do_GET", tracked_do_get)

    server = gc.listen()
    port = server.server_address[1]
    result, errors = [], []

    def run_wait():
        try:
            result.append(
                gc.wait_for_redirect(server, state="stato-limits", timeout=3.0)
            )
        except gc.ConsentError as exc:
            errors.append(str(exc))

    worker = threading.Thread(target=run_wait, daemon=True)
    worker.start()
    try:
        # Request line > MAX_REQUEST_LINE -> 414
        resp = _raw_http(
            port,
            b"GET /" + b"a" * (MAX_REQUEST_LINE + 16) + b" HTTP/1.0\r\n\r\n",
        )
        assert b"414" in resp
        assert do_get_calls == 0

        # Header line > MAX_HEADER_LINE -> 431
        resp = _raw_http(
            port,
            b"GET /callback HTTP/1.0\r\n"
            + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
            + b"X-Big: "
            + b"b" * (MAX_HEADER_LINE + 16)
            + b"\r\n\r\n",
        )
        assert b"431" in resp
        assert do_get_calls == 0

        # Header count > MAX_HEADERS -> 431
        headers = "".join(f"X-H-{i}: v\r\n" for i in range(MAX_HEADERS + 2)).encode(
            "ascii"
        )
        resp = _raw_http(
            port,
            b"GET /callback HTTP/1.0\r\n"
            + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
            + headers
            + b"\r\n",
        )
        assert b"431" in resp
        assert do_get_calls == 0

        # Listener remains usable for a legitimate callback
        ok_req = (
            f"GET /callback?state=stato-limits&code=FINTO-limits-ok HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode()
        ok_resp = _raw_http(port, ok_req)
        assert ok_resp.startswith(b"HTTP/1.0 200 ")
        assert do_get_calls == 1

        worker.join(timeout=2.0)
        assert not worker.is_alive()
        assert errors == []
        assert result == ["FINTO-limits-ok"]
    finally:
        server.done.set()
        worker.join(timeout=2.0)
