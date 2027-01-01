"""Test del trasporto Streamable HTTP su loopback per mailgw_proxy."""

import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from mailgw import frames
from mailgw.service import DEFAULT_MAX_ATTACHMENT_BYTES
from mailgw_proxy import http_transport
from mailgw_proxy.__main__ import main as proxy_main
from mailgw_proxy.attachments import AttachmentStore
from mailgw_proxy.client import GatewayClient
from mailgw_proxy.http_transport import (
    MAX_HEADER_LINE,
    MAX_HEADERS,
    MAX_REQUEST_LINE,
    StreamableHttpServer,
    load_auth_token,
    validate_loopback_host,
)
from mailgw_proxy.mcp import McpProxy

TEST_TOKEN = "test-secret-bearer-token-9f8e7d6c"
SIX_TOOLS = [
    "list_accounts",
    "search_messages",
    "read_message",
    "list_attachments",
    "save_attachment",
    "create_draft",
]


class StubClient:
    def __init__(self, handler=None):
        self.calls: list[tuple[str, dict]] = []
        self._handler = handler

    def call(self, operation: str, params: dict) -> dict:
        self.calls.append((operation, params))
        if self._handler is not None:
            return self._handler(operation, params)
        if operation == "get_capabilities":
            return {"enabled_tools": list(SIX_TOOLS)}
        if operation == "list_accounts":
            return {"accounts": []}
        raise AssertionError(f"operazione inattesa: {operation}")


class FakeUnixGateway:
    """Servizio Unix socket minimale che parla il protocollo a frame di mailgw."""

    def __init__(self, socket_path: str):
        self.socket_path = socket_path
        self.calls: list[tuple[str, dict]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(socket_path)
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _handle_op(self, op: str, params: dict) -> dict:
        self.calls.append((op, params))
        if op == "get_capabilities":
            return {"enabled_tools": list(SIX_TOOLS)}
        if op == "list_accounts":
            return {
                "accounts": [
                    {
                        "account_id": "pec1",
                        "provider": "pec",
                        "address": "utente@pec.test",
                        "status": "ready",
                    }
                ]
            }
        if op == "search_messages":
            return {
                "messages": [
                    {
                        "message_id": "msg_1",
                        "received_at": "2026-12-07T10:00:00Z",
                        "size_bytes": 120,
                        "has_attachments": True,
                        "untrusted_content": {
                            "source": "email",
                            "notice": "Dati non fidati",
                            "subject": "Oggetto riservato test",
                            "from": "mittente@example.test",
                            "to": ["utente@pec.test"],
                            "snippet": "Anteprima",
                        },
                    }
                ],
                "next_cursor": None,
            }
        if op == "read_message":
            return {
                "message_id": params["message_id"],
                "received_at": "2026-12-07T10:00:00Z",
                "total_chars": 15,
                "truncated": False,
                "next_offset": None,
                "body_source": "message",
                "untrusted_content": {
                    "source": "email",
                    "notice": "Dati non fidati",
                    "subject": "Oggetto riservato test",
                    "from": "mittente@example.test",
                    "to": ["utente@pec.test"],
                    "cc": [],
                    "date_header": "Mon, 7 Dec 2026 10:00:00 +0000",
                    "body_text": "Corpo riservato",
                },
            }
        if op == "list_attachments":
            return {
                "attachments": [
                    {
                        "attachment_id": "att_1",
                        "size_bytes": 5,
                        "downloadable": True,
                        "untrusted_content": {
                            "source": "email",
                            "notice": "Dati non fidati",
                            "filename": "nota.txt",
                            "mime_type": "text/plain",
                        },
                    }
                ],
                "truncated": False,
            }
        if op == "fetch_attachment":
            raw = b"hello"
            return {
                "filename": "nota.txt",
                "mime_type": "text/plain",
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "data_base64": base64.b64encode(raw).decode("ascii"),
            }
        if op == "create_draft":
            return {
                "draft_id": "d_test_1",
                "account_id": params["account_id"],
                "to": params["to"],
                "cc": params.get("cc", []),
                "note": "Bozza non inviata.",
            }
        return {}

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    raw = frames.receive(conn, frames.MAX_REQUEST_BYTES, 5)
                    req = json.loads(raw.decode("utf-8"))
                    result = self._handle_op(req["op"], req.get("params", {}))
                    reply = {"v": 1, "id": req["id"], "ok": True, "result": result}
                    frames.send(conn, json.dumps(reply).encode("utf-8"))
                except (OSError, ValueError):
                    pass

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=5)


def _start_http_server(
    proxy: McpProxy,
    host: str = "127.0.0.1",
    token: str = TEST_TOKEN,
    **server_kwargs,
):
    server = StreamableHttpServer((host, 0), proxy, token, **server_kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_http_server(server: StreamableHttpServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _http_request(
    port: int,
    method: str,
    path: str = "/mcp",
    body: bytes | dict | None = None,
    *,
    host_header: str | None = None,
    origin: str | None = None,
    token: str | None = TEST_TOKEN,
    auth_header: str | None = None,
    session_id: str | None = None,
    content_type: str | None = "application/json",
    extra_headers: dict[str, str] | None = None,
    connect_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    headers: dict[str, str] = {}
    if host_header is not None:
        headers["Host"] = host_header
    else:
        headers["Host"] = f"127.0.0.1:{port}"
    if origin is not None:
        headers["Origin"] = origin
    if auth_header is not None:
        headers["Authorization"] = auth_header
    elif token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
    payload: bytes | None = None
    if isinstance(body, dict):
        payload = json.dumps(body).encode("utf-8")
    elif isinstance(body, bytes):
        payload = body
    if payload is not None and content_type is not None:
        headers["Content-Type"] = content_type
    if extra_headers:
        headers.update(extra_headers)

    conn = http.client.HTTPConnection(connect_host, port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for key, value in headers.items():
            conn.putheader(key, value)
        if payload is not None and "Content-Length" not in headers:
            conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders(payload)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


# ---- Validazione CLI e configurazione ----


def test_cli_refuses_non_loopback_host(monkeypatch, capsys):
    monkeypatch.setenv("MAILGW_HTTP_TOKEN", TEST_TOKEN)
    for bad_host in ("0.0.0.0", "192.168.1.10", "example.com", "::"):
        rc = proxy_main(
            ["--transport", "streamable-http", "--host", bad_host, "--port", "0"]
        )
        assert rc != 0
        captured = capsys.readouterr()
        assert TEST_TOKEN not in captured.err
        assert TEST_TOKEN not in captured.out


def test_cli_refuses_missing_or_empty_token(monkeypatch, capsys):
    monkeypatch.delenv("MAILGW_HTTP_TOKEN", raising=False)
    rc = proxy_main(
        ["--transport", "streamable-http", "--host", "127.0.0.1", "--port", "0"]
    )
    assert rc != 0
    assert "MAILGW_HTTP_TOKEN" in capsys.readouterr().err

    monkeypatch.setenv("MAILGW_HTTP_TOKEN", "   \n")
    rc = proxy_main(
        ["--transport", "streamable-http", "--host", "127.0.0.1", "--port", "0"]
    )
    assert rc != 0


def test_cli_rejects_raw_token_flag():
    with pytest.raises(SystemExit) as exc:
        proxy_main(["--transport", "streamable-http", "--token", "secret"])
    assert exc.value.code != 0


def test_cli_subprocess_exits_nonzero_for_bad_host_and_missing_token():
    root = Path(__file__).resolve().parents[1]
    base_env = {"PYTHONPATH": str(root / "src"), "PYTHONDONTWRITEBYTECODE": "1"}

    res_missing = subprocess.run(
        [
            sys.executable,
            "tests/testproxy.py",
            "--transport",
            "streamable-http",
            "--port",
            "0",
        ],
        cwd=root,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert res_missing.returncode != 0

    res_bad_host = subprocess.run(
        [
            sys.executable,
            "tests/testproxy.py",
            "--transport",
            "streamable-http",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
        ],
        cwd=root,
        env={**base_env, "MAILGW_HTTP_TOKEN": TEST_TOKEN},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert res_bad_host.returncode != 0
    assert TEST_TOKEN not in res_bad_host.stderr


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o620, 0o602])
def test_load_auth_token_refuses_a_file_open_to_others(tmp_path, mode):
    token_file = tmp_path / "token"
    token_file.write_text("file-token-123\n", encoding="utf-8")
    token_file.chmod(mode)
    with pytest.raises(ValueError, match="chmod 600") as refused:
        load_auth_token(str(token_file), "env-token-456")
    assert "file-token-123" not in str(refused.value)


def test_load_auth_token_from_file_and_precedence(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("file-token-123\n", encoding="utf-8")
    token_file.chmod(0o600)
    assert load_auth_token(str(token_file), "env-token-456") == "file-token-123"
    assert load_auth_token(None, "  env-token-456  ") == "env-token-456"

    empty_file = tmp_path / "empty"
    empty_file.write_text("   \n", encoding="utf-8")
    empty_file.chmod(0o600)
    with pytest.raises(ValueError):
        load_auth_token(str(empty_file), "env-token-456")

    with pytest.raises(ValueError):
        load_auth_token(str(tmp_path / "missing"), "env-token-456")

    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("LOCALHOST") == "localhost"
    assert validate_loopback_host("::1") == "::1"
    with pytest.raises(ValueError):
        validate_loopback_host("10.0.0.1")


# ---- End-to-end contro servizio Unix socket ----


def test_end_to_end_streamable_http_all_six_tools_over_unix_socket(monkeypatch, capsys):
    if sys.platform != "darwin":
        monkeypatch.setattr("mailgw_proxy.client.peer_uid", lambda _sock: os.getuid())
        monkeypatch.setattr("mailgw_proxy.attachments._quarantine", lambda _fd: None)

    with tempfile.TemporaryDirectory(prefix="mgw-http-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        sock_path = os.path.join(tmpdir, "mailgw.sock")
        att_root = os.path.join(tmpdir, "att-root")
        os.mkdir(att_root, 0o700)

        gateway = FakeUnixGateway(sock_path)
        proxy = McpProxy(
            GatewayClient(sock_path, os.getuid(), requester="http-test"),
            AttachmentStore(att_root, DEFAULT_MAX_ATTACHMENT_BYTES),
        )
        server, thread = _start_http_server(proxy)
        try:
            port = server.bound_port

            # 1. initialize (Origin assente -> ammesso)
            status, headers, body = _http_request(
                port,
                "POST",
                body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                },
            )
            assert status == 200
            assert headers["content-type"].startswith("application/json")
            session_id = headers.get("mcp-session-id")
            assert session_id and len(session_id) >= 20
            init_resp = json.loads(body)
            assert init_resp["result"]["serverInfo"]["name"] == "mailgw"
            assert init_resp["result"]["protocolVersion"] == "2025-06-18"

            # 2. notifica -> 202 Accepted con corpo vuoto
            status, headers, body = _http_request(
                port,
                "POST",
                body={"jsonrpc": "2.0", "method": "notifications/initialized"},
                session_id=session_id,
                origin=f"http://127.0.0.1:{port}",
            )
            assert status == 202
            assert body == b""

            # 3. tools/list (Origin localhost loopback -> ammesso)
            status, _, body = _http_request(
                port,
                "POST",
                body={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                session_id=session_id,
                origin=f"http://localhost:{port}",
            )
            assert status == 200
            tools = json.loads(body)["result"]["tools"]
            assert [t["name"] for t in tools] == SIX_TOOLS

            # 4. Tutti e sei i tool tramite tools/call
            tool_calls = [
                ("list_accounts", {}),
                ("search_messages", {"account_id": "pec1", "text": "test"}),
                ("read_message", {"account_id": "pec1", "message_id": "msg_1"}),
                ("list_attachments", {"account_id": "pec1", "message_id": "msg_1"}),
                (
                    "save_attachment",
                    {
                        "account_id": "pec1",
                        "message_id": "msg_1",
                        "attachment_id": "att_1",
                    },
                ),
                (
                    "create_draft",
                    {
                        "account_id": "pec1",
                        "to": ["dest@example.test"],
                        "subject": "Oggetto bozza riservato",
                        "body_text": "Corpo bozza riservato",
                    },
                ),
            ]
            for idx, (tool_name, arguments) in enumerate(tool_calls, start=10):
                status, _, body = _http_request(
                    port,
                    "POST",
                    body={
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    },
                    session_id=session_id,
                )
                assert status == 200, (tool_name, body)
                rpc_resp = json.loads(body)
                assert rpc_resp["id"] == idx
                assert rpc_resp["result"]["isError"] is False, (tool_name, rpc_resp)
                payload = json.loads(rpc_resp["result"]["content"][0]["text"])
                assert rpc_resp["result"]["structuredContent"] == payload
                if tool_name == "save_attachment":
                    saved = os.path.join(att_root, payload["relative_path"])
                    assert os.path.isfile(saved)
                    assert Path(saved).read_bytes() == b"hello"
                elif tool_name == "create_draft":
                    assert payload["draft_id"] == "d_test_1"

            # 5. Risorse account in sola lettura via Streamable HTTP
            status, _, body = _http_request(
                port,
                "POST",
                body={"jsonrpc": "2.0", "id": 30, "method": "resources/templates/list"},
                session_id=session_id,
            )
            assert status == 200
            assert (
                json.loads(body)["result"]["resourceTemplates"][0]["uriTemplate"]
                == "mailgw://accounts/{account_id}"
            )

            status, _, body = _http_request(
                port,
                "POST",
                body={"jsonrpc": "2.0", "id": 31, "method": "resources/list"},
                session_id=session_id,
            )
            assert status == 200
            assert [r["uri"] for r in json.loads(body)["result"]["resources"]] == [
                "mailgw://accounts",
                "mailgw://accounts/pec1",
            ]

            status, _, body = _http_request(
                port,
                "POST",
                body={
                    "jsonrpc": "2.0",
                    "id": 32,
                    "method": "resources/read",
                    "params": {"uri": "mailgw://accounts/pec1"},
                },
                session_id=session_id,
            )
            assert status == 200
            content_item = json.loads(body)["result"]["contents"][0]
            assert content_item["mimeType"] == "application/json"
            assert json.loads(content_item["text"])["account_id"] == "pec1"

            # Nessun token o contenuto email su stderr/stdout
            captured = capsys.readouterr()
            for secret in (
                TEST_TOKEN,
                "Oggetto riservato test",
                "Corpo riservato",
                "Oggetto bozza riservato",
            ):
                assert secret not in captured.err
                assert secret not in captured.out
        finally:
            _stop_http_server(server, thread)
            gateway.close()


# ---- Sicurezza: Host, Origin, Bearer token, body limit ----


def test_security_rejections_never_contact_gateway():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port
        req_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

        # Invalid Host -> 421
        for bad_host in (
            "evil.example:8765",
            f"127.0.0.1:{port + 1}",
            "127.0.0.1.evil.test:8765",
        ):
            status, _, _ = _http_request(
                port, "POST", body=req_body, host_header=bad_host
            )
            assert status == 421, bad_host

        # Invalid Origin -> 403
        for bad_origin in (
            "https://evil.example",
            "http://evil.example",
            f"http://127.0.0.1:{port + 1}",
            "null",
        ):
            status, _, _ = _http_request(port, "POST", body=req_body, origin=bad_origin)
            assert status == 403, bad_origin

        # Missing or invalid Bearer token -> 401
        status, headers, _ = _http_request(port, "POST", body=req_body, token=None)
        assert status == 401
        assert headers.get("www-authenticate") == "Bearer"

        status, _, _ = _http_request(port, "POST", body=req_body, token="wrong-token")
        assert status == 401

        status, _, _ = _http_request(
            port, "POST", body=req_body, auth_header=f"Basic {TEST_TOKEN}"
        )
        assert status == 401

        # Oversized body (> MAX_REQUEST_BYTES) -> 413
        oversized_len = frames.MAX_REQUEST_BYTES + 1
        status, _, _ = _http_request(
            port,
            "POST",
            body=b"",
            extra_headers={"Content-Length": str(oversized_len)},
        )
        assert status == 413

        # Il gateway non deve essere mai stato contattato
        assert client.calls == []
    finally:
        _stop_http_server(server, thread)


# ---- Metodi HTTP, Content-Type, JSON non valido, ciclo di vita sessioni ----


def test_http_methods_and_session_lifecycle():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port

        # GET /mcp -> 405 Method Not Allowed
        status, headers, _ = _http_request(port, "GET", path="/mcp")
        assert status == 405
        assert "POST" in headers.get("allow", "")
        assert "DELETE" in headers.get("allow", "")

        # PUT /mcp -> 405
        status, _, _ = _http_request(port, "PUT", path="/mcp")
        assert status == 405

        # Percorso sconosciuto -> 404
        status, _, _ = _http_request(
            port,
            "POST",
            path="/other",
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert status == 404

        # Content-Type non JSON -> 415
        status, _, _ = _http_request(
            port, "POST", body=b"{}", content_type="text/plain"
        )
        assert status == 415

        # JSON non valido -> 400 con errore JSON-RPC -32700
        status, _, body = _http_request(port, "POST", body=b"{non-valido")
        assert status == 400
        assert json.loads(body)["error"]["code"] == -32700

        # Inizializza sessione
        status, headers, _ = _http_request(
            port,
            "POST",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            },
        )
        assert status == 200
        sid = headers["mcp-session-id"]

        # Richiesta senza Mcp-Session-Id con sessione attiva -> 400
        status, _, _ = _http_request(
            port, "POST", body={"jsonrpc": "2.0", "id": 2, "method": "ping"}
        )
        assert status == 400

        # Richiesta con Mcp-Session-Id sconosciuto -> 404
        status, _, _ = _http_request(
            port,
            "POST",
            body={"jsonrpc": "2.0", "id": 3, "method": "ping"},
            session_id="unknown-session",
        )
        assert status == 404

        # Richiesta con Mcp-Session-Id valido -> 200
        status, _, body = _http_request(
            port,
            "POST",
            body={"jsonrpc": "2.0", "id": 4, "method": "ping"},
            session_id=sid,
        )
        assert status == 200
        assert json.loads(body)["result"] == {}

        # DELETE senza Mcp-Session-Id -> 400
        status, _, _ = _http_request(port, "DELETE")
        assert status == 400

        # DELETE con Mcp-Session-Id sconosciuto -> 404
        status, _, _ = _http_request(port, "DELETE", session_id="unknown-session")
        assert status == 404

        # DELETE con Mcp-Session-Id attivo -> 204
        status, _, body = _http_request(port, "DELETE", session_id=sid)
        assert status == 204
        assert body == b""

        # Richieste successive con la sessione terminata -> 404 e nessuna chiamata al gateway
        status, _, _ = _http_request(
            port,
            "POST",
            body={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
            session_id=sid,
        )
        assert status == 404
        assert client.calls == []
    finally:
        _stop_http_server(server, thread)


# ---- Concorrenza limitata da McpProxy._max_inflight ----


def test_http_bounds_inflight_gateway_calls_and_keeps_ping_responsive():
    lock = threading.Lock()
    active = 0
    peak = 0
    two_running = threading.Barrier(3, timeout=5)
    release = threading.Event()

    def handler(op, params):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            if params.get("text") in ("0", "1"):
                two_running.wait()
                assert release.wait(timeout=5)
            else:
                time.sleep(0.02)
            return {"messages": [], "next_cursor": None}
        finally:
            with lock:
                active -= 1

    proxy = McpProxy(
        StubClient(handler), AttachmentStore(None, 1024), max_workers=2, max_inflight=2
    )
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port
        results: list[tuple[int, dict]] = []
        errors: list[Exception] = []

        def run_call(idx: int) -> None:
            try:
                status, _, body = _http_request(
                    port,
                    "POST",
                    body={
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {
                            "name": "search_messages",
                            "arguments": {"account_id": "pec", "text": str(idx)},
                        },
                    },
                )
                results.append((status, json.loads(body)))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        workers = [threading.Thread(target=run_call, args=(i,)) for i in range(4)]
        for w in workers:
            w.start()

        # Aspetta che entrambi gli slot inflight siano occupati.
        two_running.wait()

        # ping locale non deve bloccarsi dietro gli slot inflight occupati.
        t0 = time.monotonic()
        status, _, body = _http_request(
            port, "POST", body={"jsonrpc": "2.0", "id": "ping", "method": "ping"}
        )
        elapsed = time.monotonic() - t0
        assert status == 200
        assert json.loads(body)["result"] == {}
        assert elapsed < 0.5

        release.set()
        for w in workers:
            w.join(timeout=5)

        assert not errors
        assert len(results) == 4
        assert all(st == 200 for st, _ in results)
        assert peak == 2
    finally:
        release.set()
        _stop_http_server(server, thread)


# ---- Supporto loopback IPv6 ::1 ----


def test_ipv6_loopback_binding_and_host_origin_validation():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    try:
        server, thread = _start_http_server(proxy, host="::1")
    except OSError:
        pytest.skip("IPv6 loopback non disponibile in questo ambiente")
    try:
        port = server.bound_port
        status, _, body = _http_request(
            port,
            "POST",
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            host_header=f"[::1]:{port}",
            origin=f"http://[::1]:{port}",
            connect_host="::1",
        )
        assert status == 200
        assert json.loads(body)["result"] == {}

        status, _, _ = _http_request(
            port,
            "POST",
            body={"jsonrpc": "2.0", "id": 2, "method": "ping"},
            host_header=f"127.0.0.1:{port}",
            connect_host="::1",
        )
        assert status == 421

        # GET /health su IPv6 loopback senza token
        status, headers, body = _http_request(
            port,
            "GET",
            path="/health",
            token=None,
            host_header=f"[::1]:{port}",
            origin=f"http://[::1]:{port}",
            connect_host="::1",
        )
        assert status == 200
        assert json.loads(body) == {"status": "healthy"}
        assert headers.get("cache-control") == "no-store"
    finally:
        _stop_http_server(server, thread)


# ---- Sonda di liveness /health ----


def test_health_endpoint_loopback_security_and_mcp_isolation(capsys):
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port

        # GET /health senza Authorization -> 200 JSON con Cache-Control: no-store
        status, headers, body = _http_request(port, "GET", path="/health", token=None)
        assert status == 200
        assert headers["content-type"].startswith("application/json")
        assert headers.get("cache-control") == "no-store"
        assert headers.get("x-content-type-options") == "nosniff"
        assert json.loads(body) == {"status": "healthy"}

        # GET /health con Origin loopback valido -> 200
        status, _, body = _http_request(
            port, "GET", path="/health", token=None, origin=f"http://localhost:{port}"
        )
        assert status == 200
        assert json.loads(body) == {"status": "healthy"}

        # HEAD /health senza Authorization -> 200 corpo vuoto e Cache-Control: no-store
        status, headers, body = _http_request(port, "HEAD", path="/health", token=None)
        assert status == 200
        assert headers.get("cache-control") == "no-store"
        assert body == b""

        # Host non valido su /health -> 421
        for bad_host in ("evil.example:8765", f"127.0.0.1:{port + 1}"):
            status, _, _ = _http_request(
                port, "GET", path="/health", token=None, host_header=bad_host
            )
            assert status == 421, bad_host
            status, _, _ = _http_request(
                port, "HEAD", path="/health", token=None, host_header=bad_host
            )
            assert status == 421, bad_host

        # Origin non valido su /health -> 403
        for bad_origin in ("https://evil.example", "http://evil.example", "null"):
            status, _, _ = _http_request(
                port, "GET", path="/health", token=None, origin=bad_origin
            )
            assert status == 403, bad_origin
            status, _, _ = _http_request(
                port, "HEAD", path="/health", token=None, origin=bad_origin
            )
            assert status == 403, bad_origin

        # GET /mcp resta 405 e POST /mcp senza token resta 401
        status, headers, _ = _http_request(port, "GET", path="/mcp")
        assert status == 405
        assert "POST" in headers.get("allow", "")

        status, headers, _ = _http_request(
            port,
            "POST",
            path="/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            token=None,
        )
        assert status == 401
        assert headers.get("www-authenticate") == "Bearer"

        # /health non contatta mai il gateway e non espone segreti
        assert client.calls == []
        captured = capsys.readouterr()
        assert TEST_TOKEN not in captured.out
        assert TEST_TOKEN not in captured.err
    finally:
        _stop_http_server(server, thread)


# ---- Hardening: worker cap, header bounds, Slowloris deadlines, keep-alive ----


def _wait_active_workers(
    server: StreamableHttpServer, target: int, timeout: float = 3.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with server._workers_lock:
            if server._active_workers == target:
                return
        time.sleep(0.01)


def _read_http_status_line(sock: socket.socket, timeout: float = 2.0) -> bytes:
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(4096)
        except ConnectionResetError:
            break
        if not data:
            break
        chunks.append(data)
        if b"\r\n\r\n" in b"".join(chunks):
            break
    return b"".join(chunks)


def test_worker_cap_rejects_excess_unauthenticated_connections_without_unbounded_threads():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024), max_workers=2, max_inflight=2)
    server, thread = _start_http_server(proxy, max_workers=16, request_timeout=5.0)
    sockets: list[socket.socket] = []
    try:
        assert server.max_workers > proxy._max_inflight
        port = server.bound_port
        baseline_threads = threading.active_count()
        peak_threads = baseline_threads
        partial_req = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode(
            "ascii"
        )

        total_conns = 48
        for _ in range(total_conns):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            sockets.append(s)
            try:
                s.sendall(partial_req)
            except OSError:
                pass
            peak_threads = max(peak_threads, threading.active_count())

        # Give the accept loop a moment to process and reject excess connections.
        deadline = time.monotonic() + 2.0
        closed_count = 0
        while time.monotonic() < deadline:
            peak_threads = max(peak_threads, threading.active_count())
            with server._workers_lock:
                assert server._active_workers <= server.max_workers
            closed_count = 0
            for s in sockets:
                s.settimeout(0.01)
                try:
                    data = s.recv(12, socket.MSG_PEEK)
                    if data == b"" or data.startswith(b"HTTP/1.1 503"):
                        closed_count += 1
                except TimeoutError:
                    pass
                except OSError:
                    closed_count += 1
            if closed_count >= total_conns - server.max_workers:
                break
            time.sleep(0.02)

        assert closed_count >= total_conns - server.max_workers
        busy_threads = http_transport.MAX_BUSY_REPLIES
        assert peak_threads - baseline_threads <= server.max_workers + busy_threads
        with server._workers_lock:
            assert server._active_workers <= server.max_workers

        # Closing the stalled sockets frees all workers for legitimate traffic.
        for s in sockets:
            s.close()
        sockets.clear()
        _wait_active_workers(server, 0)

        status, _, body = _http_request(
            port, "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )
        assert status == 200
        assert json.loads(body)["result"] == {}
        assert client.calls == []
    finally:
        for s in sockets:
            s.close()
        _stop_http_server(server, thread)


def test_oversized_request_line_and_header_limits_fail_cleanly():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port

        # 1. Oversized request line -> 414
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            long_path = "/mcp?" + ("a" * (MAX_REQUEST_LINE + 64))
            req = f"POST {long_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(
                "ascii"
            )
            try:
                s.sendall(req)
            except OSError:
                pass
            resp = _read_http_status_line(s)
            assert resp.startswith(b"HTTP/1.1 414 ")
            assert b"Connection: close" in resp

        # 2. Oversized header line -> 431
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            long_header = "X-Big: " + ("b" * (MAX_HEADER_LINE + 64)) + "\r\n"
            req = (
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{long_header}\r\n"
            ).encode("ascii")
            try:
                s.sendall(req)
            except OSError:
                pass
            resp = _read_http_status_line(s)
            assert resp.startswith(b"HTTP/1.1 431 ")
            assert b"Connection: close" in resp

        # 3. Too many headers -> 431
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            extra = "".join(f"X-H-{i}: v\r\n" for i in range(MAX_HEADERS + 2))
            req = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n".encode(
                "ascii"
            )
            try:
                s.sendall(req)
            except OSError:
                pass
            resp = _read_http_status_line(s)
            assert resp.startswith(b"HTTP/1.1 431 ")
            assert b"Connection: close" in resp

        assert client.calls == []
    finally:
        _stop_http_server(server, thread)


def test_slowloris_partial_headers_times_out_at_cumulative_deadline():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy, request_timeout=0.35)
    try:
        port = server.bound_port
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode("ascii")
            )
            closed = False
            for i in range(20):
                time.sleep(0.08)
                try:
                    s.sendall(f"X-Slow-{i}: a\r\n".encode("ascii"))
                except OSError:
                    closed = True
                    break
                s.settimeout(0.01)
                try:
                    if s.recv(16) == b"":
                        closed = True
                        break
                except TimeoutError:
                    pass
                except OSError:
                    closed = True
                    break
            elapsed = time.monotonic() - t0
            assert closed
            assert elapsed < 0.85

        _wait_active_workers(server, 0)
        with server._workers_lock:
            assert server._active_workers == 0
        assert client.calls == []
    finally:
        _stop_http_server(server, thread)


def test_slow_body_trickle_times_out_at_cumulative_deadline():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy, request_timeout=0.35)
    try:
        port = server.bound_port
        body_len = 64
        headers = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {TEST_TOKEN}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {body_len}\r\n"
            f"\r\n"
        ).encode("ascii")

        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(headers)
            closed = False
            for _ in range(body_len):
                time.sleep(0.08)
                try:
                    s.sendall(b" ")
                except OSError:
                    closed = True
                    break
                s.settimeout(0.01)
                try:
                    if s.recv(16) == b"":
                        closed = True
                        break
                except TimeoutError:
                    pass
                except OSError:
                    closed = True
                    break
            elapsed = time.monotonic() - t0
            assert closed
            assert elapsed < 0.85

        _wait_active_workers(server, 0)
        with server._workers_lock:
            assert server._active_workers == 0
        assert client.calls == []
    finally:
        _stop_http_server(server, thread)


def test_http_keepalive_reuse_max_requests_idle_timeout_and_worker_pressure():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024), max_workers=2, max_inflight=2)
    server, thread = _start_http_server(
        proxy,
        max_workers=4,
        request_timeout=2.0,
        keepalive_idle_timeout=0.25,
        max_keepalive_requests=3,
    )
    stalled: list[socket.socket] = []
    try:
        port = server.bound_port
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(
            "utf-8"
        )
        req_headers = {
            "Host": f"127.0.0.1:{port}",
            "Authorization": f"Bearer {TEST_TOKEN}",
            "Content-Type": "application/json",
            "Content-Length": str(len(payload)),
        }

        # 1. Reuse one HTTP/1.1 connection up to max_keepalive_requests, then server closes.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            local_ports: list[int] = []
            for idx in range(3):
                conn.request("POST", "/mcp", body=payload, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read()
                assert resp.status == 200
                assert json.loads(data)["result"] == {}
                if idx < 2:
                    assert (resp.getheader("Connection") or "").lower() != "close"
                    assert conn.sock is not None
                    local_ports.append(conn.sock.getsockname()[1])
                else:
                    assert (resp.getheader("Connection") or "").lower() == "close"
            assert len(set(local_ports)) == 1
        finally:
            conn.close()

        # 2. Idle keep-alive connection closes at keepalive_idle_timeout (<< request_timeout).
        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            conn2.request("POST", "/mcp", body=payload, headers=req_headers)
            resp = conn2.getresponse()
            resp.read()
            assert resp.status == 200
            assert conn2.sock is not None
            t0 = time.monotonic()
            conn2.sock.settimeout(1.5)
            try:
                assert conn2.sock.recv(16) == b""
            except ConnectionResetError:
                pass
            elapsed = time.monotonic() - t0
            assert elapsed < 0.8
        finally:
            conn2.close()

        # 3. Under worker pressure (>= max_workers // 2), responses send Connection: close.
        partial_req = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode(
            "ascii"
        )
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            s.sendall(partial_req)
            stalled.append(s)
        _wait_active_workers(server, 2)

        status, resp_headers, body = _http_request(
            port, "POST", body={"jsonrpc": "2.0", "id": 9, "method": "ping"}
        )
        assert status == 200
        assert json.loads(body)["result"] == {}
        assert resp_headers.get("connection", "").lower() == "close"
    finally:
        for s in stalled:
            s.close()
        _stop_http_server(server, thread)


def test_mute_unauthenticated_connections_do_not_block_a_valid_request():
    proxy = McpProxy(StubClient(), AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    mute: list[socket.socket] = []
    try:
        for _ in range(32):
            mute.append(
                socket.create_connection(("127.0.0.1", server.bound_port), timeout=2.0)
            )
        time.sleep(0.2)
        status, _, _ = _http_request(
            server.bound_port,
            "POST",
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert status == 200
    finally:
        for s in mute:
            s.close()
        _stop_http_server(server, thread)


def test_burst_of_valid_calls_is_served_like_without_a_cap():
    proxy = McpProxy(StubClient(), AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    conns = []
    statuses: list[int | str] = []
    try:
        for _ in range(40):
            conn = http.client.HTTPConnection(
                "127.0.0.1", server.bound_port, timeout=5.0
            )
            conn.connect()
            conns.append(conn)
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        headers = {
            "Authorization": f"Bearer {TEST_TOKEN}",
            "Content-Type": "application/json",
        }
        for conn in conns:
            try:
                conn.request("POST", "/mcp", body=payload, headers=headers)
                response = conn.getresponse()
                response.read()
                statuses.append(response.status)
            except OSError as exc:
                statuses.append(type(exc).__name__)
        assert statuses == [200] * 40
    finally:
        for conn in conns:
            conn.close()
        _stop_http_server(server, thread)


def test_connection_over_the_cap_gets_503_with_retry_after():
    client = StubClient()
    proxy = McpProxy(client, AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy, max_workers=1)
    holder = None
    try:
        holder = socket.create_connection(("127.0.0.1", server.bound_port), timeout=2.0)
        _wait_active_workers(server, 1)
        for _ in range(3):
            status, headers, body = _http_request(
                server.bound_port,
                "POST",
                body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert status == 503
            assert {k.lower(): v for k, v in headers.items()}["retry-after"] == "1"
            assert not body
        assert client.calls == []
    finally:
        if holder is not None:
            holder.close()
        _stop_http_server(server, thread)


def test_headers_have_a_short_deadline_before_authentication(monkeypatch):
    monkeypatch.setattr(http_transport, "HEADER_TIMEOUT", 0.3, raising=False)
    proxy = McpProxy(StubClient(), AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port
        for partial in (
            b"",
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode(),
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
                s.sendall(partial)
                assert s.recv(16) == b""
    finally:
        _stop_http_server(server, thread)


def test_short_header_deadline_does_not_apply_to_an_authenticated_body(monkeypatch):
    monkeypatch.setattr(http_transport, "HEADER_TIMEOUT", 0.3, raising=False)
    proxy = McpProxy(StubClient(), AttachmentStore(None, 1024))
    server, thread = _start_http_server(proxy)
    try:
        port = server.bound_port
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
        head = (
            f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {TEST_TOKEN}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(head)
            time.sleep(0.6)
            s.sendall(payload)
            assert _read_http_status_line(s).startswith(b"HTTP/1.1 200 ")
    finally:
        _stop_http_server(server, thread)
