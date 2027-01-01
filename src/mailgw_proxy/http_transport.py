"""Trasporto MCP Streamable HTTP solo su loopback (libreria standard, endpoint /mcp)."""

import hmac
import http.client
import io
import json
import os
import secrets
import socket
import threading
import time
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from mailgw import frames

from .mcp import McpProxy, _error, _is_gateway_request

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MCP_PATH = "/mcp"
HEALTH_PATH = "/health"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_SESSIONS = 1024
CLIENT_SOCKET_TIMEOUT = 30.0
# Request line and headers arrive before the token can be checked: give them much less time.
HEADER_TIMEOUT = 3.0
KEEPALIVE_IDLE_TIMEOUT = 5.0
MAX_KEEPALIVE_REQUESTS = 100
MAX_HTTP_WORKERS = 64
MAX_BUSY_REPLIES = 32
BUSY_LINGER = 1.0
_BUSY_RESPONSE = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Retry-After: 1\r\n"
    b"Content-Length: 0\r\n"
    b"Cache-Control: no-store\r\n"
    b"X-Content-Type-Options: nosniff\r\n"
    b"Connection: close\r\n\r\n"
)
MAX_REQUEST_LINE = 8192
MAX_HEADER_LINE = 8192
MAX_HEADERS = 50


class _DeadlineReader(io.RawIOBase):
    """Wraps a socket with a strict monotonic deadline across all recv calls."""

    def __init__(self, sock: socket.socket, deadline: float):
        self._sock = sock
        self._deadline = deadline

    def set_deadline(self, deadline: float) -> None:
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, b):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        self._sock.settimeout(remaining)
        return self._sock.recv_into(b)


class _HeaderLimitFile:
    """Bounds header line length and header count during HTTP header parsing."""

    def __init__(self, rfile, max_line: int, max_headers: int):
        self._rfile = rfile
        self._max_line = max_line
        self._max_headers = max_headers
        self._count = 0

    def readline(self, size: int = -1) -> bytes:
        limit = self._max_line + 1 if size < 0 else min(size, self._max_line + 1)
        line = self._rfile.readline(limit)
        if len(line) > self._max_line:
            raise http.client.LineTooLong("header line")
        if line not in (b"\r\n", b"\n", b""):
            self._count += 1
            if self._count > self._max_headers:
                raise http.client.HTTPException(
                    f"got more than {self._max_headers} headers"
                )
        return line


def validate_loopback_host(host: str) -> str:
    """Consente solo indirizzi di loopback (127.0.0.1, localhost, ::1)."""
    normalized = host.strip().lower()
    if normalized not in LOOPBACK_HOSTS:
        raise ValueError(
            "host non di loopback: consentiti solo 127.0.0.1, localhost o ::1"
        )
    return normalized


def load_auth_token(token_file: str | None, env_token: str | None) -> str:
    """Carica il token Bearer da file (prioritario) o variabile d'ambiente."""
    if token_file is not None:
        try:
            with open(token_file, encoding="utf-8") as handle:
                shared = os.fstat(handle.fileno()).st_mode & 0o077
                raw = "" if shared else handle.read()
        except OSError as exc:
            raise ValueError(
                f"impossibile leggere --auth-token-file: {exc.strerror or exc}"
            ) from None
        if shared:
            raise ValueError(
                "--auth-token-file accessibile ad altri utenti: esegui chmod 600 sul file"
            )
        token = raw.strip()
        if not token or "\n" in token or "\r" in token:
            raise ValueError("token Bearer assente o non valido in --auth-token-file")
        return token
    token = (env_token or "").strip()
    if not token or "\n" in token or "\r" in token:
        raise ValueError(
            "token Bearer mancante: imposta MAILGW_HTTP_TOKEN o --auth-token-file"
        )
    return token


def allowed_hosts_and_origins(
    host: str, port: int
) -> tuple[frozenset[str], frozenset[str]]:
    """Calcola gli header Host e Origin ammessi per l'indirizzo di loopback legato."""
    normalized = validate_loopback_host(host)
    names: tuple[str, ...]
    if normalized == "127.0.0.1":
        names = ("127.0.0.1", "localhost")
    elif normalized == "::1":
        names = ("[::1]", "localhost")
    else:
        names = ("localhost", "127.0.0.1", "[::1]")
    hosts = {f"{name}:{port}" for name in names}
    if port == 80:
        hosts.update(names)
    origins = {f"http://{h}" for h in hosts}
    return frozenset(hosts), frozenset(origins)


class StreamableHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        proxy: McpProxy,
        auth_token: str,
        *,
        max_workers: int | None = None,
        request_timeout: float = CLIENT_SOCKET_TIMEOUT,
        header_timeout: float | None = None,
        keepalive_idle_timeout: float = KEEPALIVE_IDLE_TIMEOUT,
        max_keepalive_requests: int = MAX_KEEPALIVE_REQUESTS,
    ):
        host, port = server_address
        normalized_host = validate_loopback_host(host)
        if not auth_token or "\n" in auth_token or "\r" in auth_token:
            raise ValueError("token Bearer mancante o non valido")
        if max_workers is None:
            resolved_workers = max(proxy._max_inflight + 4, MAX_HTTP_WORKERS)
        else:
            if max_workers < 1:
                raise ValueError("max_workers deve essere >= 1")
            resolved_workers = max_workers
        if request_timeout <= 0:
            raise ValueError("request_timeout deve essere > 0")
        if header_timeout is None:
            header_timeout = min(HEADER_TIMEOUT, request_timeout)
        if header_timeout <= 0:
            raise ValueError("header_timeout deve essere > 0")
        if keepalive_idle_timeout <= 0:
            raise ValueError("keepalive_idle_timeout deve essere > 0")
        if max_keepalive_requests < 1:
            raise ValueError("max_keepalive_requests deve essere >= 1")

        self.max_workers = resolved_workers
        self.request_timeout = request_timeout
        self.header_timeout = header_timeout
        self.keepalive_idle_timeout = keepalive_idle_timeout
        self.max_keepalive_requests = max_keepalive_requests
        self._workers = threading.BoundedSemaphore(self.max_workers)
        self._workers_lock = threading.Lock()
        self._active_workers = 0
        self._busy_replies = threading.BoundedSemaphore(MAX_BUSY_REPLIES)
        self.address_family = (
            socket.AF_INET6 if normalized_host == "::1" else socket.AF_INET
        )
        super().__init__((normalized_host, port), McpHttpRequestHandler)
        self.proxy = proxy
        self.bound_host = normalized_host
        self.bound_port = self.server_address[1]
        self.auth_token_bytes = auth_token.encode("utf-8")
        self.allowed_hosts, self.allowed_origins = allowed_hosts_and_origins(
            normalized_host, self.bound_port
        )
        self.inflight = threading.BoundedSemaphore(proxy._max_inflight)
        self._sessions_lock = threading.Lock()
        self._sessions: OrderedDict[str, bool] = OrderedDict()

    def process_request(self, request, client_address) -> None:
        if not self._workers.acquire(blocking=False):
            self._reject_busy(request)
            return
        with self._workers_lock:
            self._active_workers += 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._workers_lock:
                self._active_workers -= 1
            self._workers.release()
            raise

    def _reject_busy(self, request) -> None:
        """Answer 503 outside the accept loop; past MAX_BUSY_REPLIES just close."""
        if not self._busy_replies.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            threading.Thread(
                target=self._send_busy, args=(request,), daemon=True
            ).start()
        except BaseException:
            self._busy_replies.release()
            self.shutdown_request(request)
            raise

    def _send_busy(self, request) -> None:
        try:
            deadline = time.monotonic() + BUSY_LINGER
            request.settimeout(BUSY_LINGER)
            request.sendall(_BUSY_RESPONSE)
            request.shutdown(socket.SHUT_WR)
            # Closing with unread input resets the connection and can destroy the reply.
            while (remaining := deadline - time.monotonic()) > 0:
                request.settimeout(remaining)
                if not request.recv(65536):
                    break
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self._busy_replies.release()

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._workers_lock:
                self._active_workers -= 1
            self._workers.release()

    def is_under_worker_pressure(self) -> bool:
        with self._workers_lock:
            return self._active_workers >= max(1, self.max_workers // 2)

    def create_session(self) -> str:
        session_id = secrets.token_urlsafe(32)
        with self._sessions_lock:
            self._sessions[session_id] = True
            while len(self._sessions) > MAX_SESSIONS:
                self._sessions.popitem(last=False)
        return session_id

    def has_active_sessions(self) -> bool:
        with self._sessions_lock:
            return bool(self._sessions)

    def is_valid_session(self, session_id: str) -> bool:
        with self._sessions_lock:
            if session_id not in self._sessions:
                return False
            self._sessions.move_to_end(session_id)
            return True

    def delete_session(self, session_id: str) -> bool:
        with self._sessions_lock:
            return self._sessions.pop(session_id, False)


class McpHttpRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: StreamableHttpServer
    max_request_line = MAX_REQUEST_LINE
    max_header_line = MAX_HEADER_LINE
    max_headers = MAX_HEADERS

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self._requests_handled = 0
        self._deadline_reader = _DeadlineReader(
            self.connection,
            time.monotonic() + self.server.request_timeout,
        )
        self.rfile = io.BufferedReader(self._deadline_reader)

    def log_message(self, format: str, *args) -> None:
        # Mai loggare token, intestazioni, oggetti o parametri di richiesta.
        return

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        self.close_connection = True
        self.connection.settimeout(self.server.request_timeout)
        super().send_error(code, message, explain)

    def _should_close_connection(self) -> bool:
        return (
            self._requests_handled >= self.server.max_keepalive_requests
            or self.server.is_under_worker_pressure()
        )

    def parse_request(self) -> bool:
        rfile: Any = self.rfile
        self.rfile: Any = _HeaderLimitFile(
            rfile, self.max_header_line, self.max_headers
        )
        try:
            return super().parse_request()
        finally:
            self.rfile = rfile

    def handle_one_request(self) -> None:
        try:
            if self._requests_handled > 0:
                self._deadline_reader.set_deadline(
                    time.monotonic() + self.server.keepalive_idle_timeout
                )
            else:
                self._deadline_reader.set_deadline(
                    time.monotonic() + self.server.header_timeout
                )
            self.raw_requestline = self.rfile.readline(self.max_request_line + 1)
            if len(self.raw_requestline) > self.max_request_line:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.close_connection = True
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if self._requests_handled > 0:
                self._deadline_reader.set_deadline(
                    time.monotonic() + self.server.header_timeout
                )
            self._requests_handled += 1
            if not self.parse_request():
                self.close_connection = True
                return
            # Headers are in: only an authenticated request goes on to read a body.
            self._deadline_reader.set_deadline(
                time.monotonic() + self.server.request_timeout
            )
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.close_connection = True
                self.send_error(HTTPStatus.NOT_IMPLEMENTED, "Unsupported method")
                return
            getattr(self, mname)()
            self.wfile.flush()
        except TimeoutError:
            self.close_connection = True
            return
        except OSError:
            self.close_connection = True
            return

    def _send_empty(
        self, status: int, headers: dict[str, str] | None = None, close: bool = False
    ) -> None:
        should_close = close or self.close_connection or self._should_close_connection()
        if should_close:
            self.close_connection = True
        self.connection.settimeout(self.server.request_timeout)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if should_close:
            self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def _send_json(
        self,
        status: int,
        payload: dict,
        headers: dict[str, str] | None = None,
        close: bool = False,
    ) -> None:
        data = json.dumps(payload).encode("utf-8")
        should_close = close or self.close_connection or self._should_close_connection()
        if should_close:
            self.close_connection = True
        self.connection.settimeout(self.server.request_timeout)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if should_close:
            self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host")
        if not hosts or len(hosts) != 1:
            return False
        return hosts[0].strip().lower() in self.server.allowed_hosts

    def _origin_ok(self) -> bool:
        origins = self.headers.get_all("Origin")
        if not origins:
            return True
        if len(origins) != 1:
            return False
        return origins[0].strip().lower() in self.server.allowed_origins

    def _auth_ok(self) -> bool:
        auths = self.headers.get_all("Authorization")
        if not auths or len(auths) != 1:
            return False
        parts = auths[0].split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        return hmac.compare_digest(
            parts[1].encode("utf-8"), self.server.auth_token_bytes
        )

    def _check_loopback_headers(self) -> bool:
        if not self._host_ok():
            self._send_json(421, {"error": "Host non valido"}, close=True)
            return False
        if not self._origin_ok():
            self._send_json(403, {"error": "Origin non valido"}, close=True)
            return False
        return True

    def _check_security_and_path(self) -> bool:
        if not self._check_loopback_headers():
            return False
        if not self._auth_ok():
            self._send_json(
                401,
                {"error": "Autenticazione richiesta"},
                headers={"WWW-Authenticate": "Bearer"},
                close=True,
            )
            return False
        if urlsplit(self.path).path != MCP_PATH:
            self._send_json(404, {"error": "Non trovato"}, close=True)
            return False
        return True

    def _method_not_allowed(self) -> None:
        if not self._check_security_and_path():
            return
        self._send_json(
            405,
            {"error": "Metodo non consentito"},
            headers={"Allow": "POST, DELETE"},
        )

    def do_GET(self) -> None:
        if urlsplit(self.path).path == HEALTH_PATH:
            if not self._check_loopback_headers():
                return
            self._send_json(200, {"status": "healthy"})
            return
        self._method_not_allowed()

    def do_HEAD(self) -> None:
        if urlsplit(self.path).path == HEALTH_PATH:
            if not self._check_loopback_headers():
                return
            self._send_empty(200)
            return
        if not self._check_security_and_path():
            return
        self._send_empty(405, headers={"Allow": "POST, DELETE"})

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        if not self._check_security_and_path():
            return
        session_headers = self.headers.get_all("Mcp-Session-Id")
        if (
            not session_headers
            or len(session_headers) != 1
            or not session_headers[0].strip()
        ):
            self._send_json(400, {"error": "Mcp-Session-Id mancante"})
            return
        session_id = session_headers[0].strip()
        if not self.server.delete_session(session_id):
            self._send_json(404, {"error": "Sessione non trovata"})
            return
        self._send_empty(204)

    def do_POST(self) -> None:
        if not self._check_security_and_path():
            return
        content_type = (
            (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        )
        if content_type != "application/json":
            self._send_json(
                415, {"error": "Content-Type deve essere application/json"}, close=True
            )
            return
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._send_json(411, {"error": "Content-Length mancante"}, close=True)
            return
        try:
            length = int(raw_length)
        except ValueError:
            self._send_json(411, {"error": "Content-Length non valido"}, close=True)
            return
        if length < 0:
            self._send_json(400, {"error": "Content-Length non valido"}, close=True)
            return
        if length > frames.MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "Richiesta troppo grande"}, close=True)
            return
        try:
            raw_body = self.rfile.read(length)
        except TimeoutError:
            self.close_connection = True
            return
        except OSError:
            self._send_json(400, {"error": "Lettura richiesta fallita"}, close=True)
            return
        if len(raw_body) != length:
            self._send_json(400, {"error": "Corpo incompleto"}, close=True)
            return
        try:
            message = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send_json(400, _error(None, -32700, "JSON non valido"))
            return

        is_initialize = (
            isinstance(message, dict)
            and message.get("method") == "initialize"
            and "id" in message
        )
        session_headers = self.headers.get_all("Mcp-Session-Id")
        if session_headers and len(session_headers) > 1:
            self._send_json(400, {"error": "Mcp-Session-Id duplicato"})
            return
        provided_session = session_headers[0].strip() if session_headers else None

        if not is_initialize:
            if provided_session is not None:
                if not self.server.is_valid_session(provided_session):
                    self._send_json(404, {"error": "Sessione non valida o terminata"})
                    return
            elif self.server.has_active_sessions():
                self._send_json(400, {"error": "Mcp-Session-Id mancante"})
                return

        if _is_gateway_request(message):
            with self.server.inflight:
                response = self.server.proxy.handle(message)
        else:
            response = self.server.proxy.handle(message)

        if response is None:
            self._send_empty(202)
            return

        extra_headers: dict[str, str] = {}
        if is_initialize and "result" in response:
            extra_headers["Mcp-Session-Id"] = self.server.create_session()
        status = 400 if not isinstance(message, dict) else 200
        self._send_json(status, response, headers=extra_headers)
