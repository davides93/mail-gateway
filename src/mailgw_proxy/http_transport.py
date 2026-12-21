"""Trasporto MCP Streamable HTTP solo su loopback (libreria standard, endpoint /mcp)."""
from collections import OrderedDict
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import socket
import threading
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


def validate_loopback_host(host: str) -> str:
    """Consente solo indirizzi di loopback (127.0.0.1, localhost, ::1)."""
    normalized = host.strip().lower()
    if normalized not in LOOPBACK_HOSTS:
        raise ValueError("host non di loopback: consentiti solo 127.0.0.1, localhost o ::1")
    return normalized


def load_auth_token(token_file: str | None, env_token: str | None) -> str:
    """Carica il token Bearer da file (prioritario) o variabile d'ambiente."""
    if token_file is not None:
        try:
            with open(token_file, "r", encoding="utf-8") as handle:
                raw = handle.read()
        except OSError as exc:
            raise ValueError(f"impossibile leggere --auth-token-file: {exc.strerror or exc}") from None
        token = raw.strip()
        if not token or "\n" in token or "\r" in token:
            raise ValueError("token Bearer assente o non valido in --auth-token-file")
        return token
    token = (env_token or "").strip()
    if not token or "\n" in token or "\r" in token:
        raise ValueError("token Bearer mancante: imposta MAILGW_HTTP_TOKEN o --auth-token-file")
    return token


def allowed_hosts_and_origins(host: str, port: int) -> tuple[frozenset[str], frozenset[str]]:
    """Calcola gli header Host e Origin ammessi per l'indirizzo di loopback legato."""
    normalized = validate_loopback_host(host)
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
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        proxy: McpProxy,
        auth_token: str,
    ):
        host, port = server_address
        normalized_host = validate_loopback_host(host)
        if not auth_token or "\n" in auth_token or "\r" in auth_token:
            raise ValueError("token Bearer mancante o non valido")
        self.address_family = socket.AF_INET6 if normalized_host == "::1" else socket.AF_INET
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

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(CLIENT_SOCKET_TIMEOUT)

    def log_message(self, format: str, *args) -> None:
        # Mai loggare token, intestazioni, oggetti o parametri di richiesta.
        return

    def _send_empty(self, status: int, headers: dict[str, str] | None = None, close: bool = False) -> None:
        if close:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if close:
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
        if close:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if close:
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
        return hmac.compare_digest(parts[1].encode("utf-8"), self.server.auth_token_bytes)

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
        if not session_headers or len(session_headers) != 1 or not session_headers[0].strip():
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
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._send_json(415, {"error": "Content-Type deve essere application/json"}, close=True)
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
