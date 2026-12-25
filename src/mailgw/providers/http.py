"""Trasporto HTTP minimo con doppia allowlist: host/porta e metodo/percorso.

Usa http.client: non segue redirect e ignora le variabili d'ambiente dei proxy.
"""

import collections
import contextlib
import http.client
import json
import re
import ssl
import threading
import time
from collections.abc import Callable
from urllib.parse import urlencode, urlsplit

from ..errors import ConfigError, GatewayError

MAX_RESPONSE_BYTES = 40 * 1024 * 1024
_STATUS = {401: "AUTH_REQUIRED", 404: "NOT_FOUND", 429: "RATE_LIMITED"}

_SSL_CONTEXT_LOCK = threading.Lock()
_SSL_CONTEXT: ssl.SSLContext | None = None


def _default_ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT  # noqa: PLW0603
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def check_endpoint(url: str, allowed_hosts: frozenset, allow_loopback_http: bool):
    """Host/porta in allowlist e HTTPS; HTTP solo su 127.0.0.1 e solo nei test."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if (parts.hostname, port) not in allowed_hosts:
        raise ConfigError("host HTTP non in allowlist")
    if parts.scheme != "https" and not (
        allow_loopback_http and parts.scheme == "http" and parts.hostname == "127.0.0.1"
    ):
        raise ConfigError("è richiesto HTTPS")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("credenziali nell'URL non ammesse")
    return parts, port


def open_connection(
    scheme: str,
    host: str,
    port: int,
    timeout: float = 30,
    context: ssl.SSLContext | None = None,
):
    if scheme == "https":
        return http.client.HTTPSConnection(
            host,
            port,
            timeout=timeout,
            context=_default_ssl_context() if context is None else context,
        )
    return http.client.HTTPConnection(host, port, timeout=timeout)


def post_form(
    scheme: str,
    host: str,
    port: int,
    path: str,
    body: dict | bytes,
    max_bytes: int,
    timeout: float = 30,
) -> tuple[int, bytes]:
    """POST application/x-www-form-urlencoded verso un endpoint già verificato.

    Non segue redirect, legge al massimo `max_bytes` e chiude sempre la connessione.
    """
    payload = body if isinstance(body, bytes) else urlencode(body).encode()
    conn = open_connection(scheme, host, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            path,
            body=payload,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        response = conn.getresponse()  # nessun redirect seguito
        return response.status, response.read(max_bytes)
    finally:
        conn.close()


def _lost(method: str) -> str:
    # Un POST senza risposta chiara potrebbe aver creato la bozza.
    return "DRAFT_STATE_UNKNOWN" if method == "POST" else "PROVIDER_UNAVAILABLE"


class HttpTransport:
    def __init__(
        self,
        base_url: str,
        allowed_hosts: frozenset,
        routes: tuple,
        token: Callable[[], str],
        allow_loopback_http: bool = False,
        refresh: Callable[[str], str] | None = None,
        max_connections: int = 8,
        idle_ttl: float = 30.0,
        timeout: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        url, port = check_endpoint(base_url, allowed_hosts, allow_loopback_http)
        if url.path not in ("", "/") or url.query:
            raise ConfigError("base_url deve contenere solo schema, host e porta")
        self._scheme, self._host, self._port = url.scheme, url.hostname, port
        self._routes = tuple((method, re.compile(path)) for method, path in routes)
        self._token, self._refresh = token, refresh
        self._max_connections = max_connections
        self._idle_ttl = idle_ttl
        self._timeout = timeout
        self._clock = clock
        self._pool: collections.deque[tuple[http.client.HTTPConnection, float]] = (
            collections.deque()
        )
        self._pool_lock = threading.Lock()
        self._closed = False

    @property
    def max_connections(self) -> int:
        return self._max_connections

    @staticmethod
    def _close_conn(conn: http.client.HTTPConnection) -> None:
        with contextlib.suppress(Exception):
            conn.close()

    def _acquire(self) -> tuple[http.client.HTTPConnection, bool]:
        expired: list[http.client.HTTPConnection] = []
        conn: http.client.HTTPConnection | None = None
        now = self._clock()
        with self._pool_lock:
            while self._pool and now - self._pool[0][1] >= self._idle_ttl:
                expired.append(self._pool.popleft()[0])
            while self._pool:
                candidate, last_used = self._pool.pop()
                if now - last_used >= self._idle_ttl or candidate.sock is None:
                    expired.append(candidate)
                else:
                    conn = candidate
                    break
        for old in expired:
            self._close_conn(old)
        if conn is not None:
            return conn, True
        return open_connection(
            self._scheme, self._host, self._port, timeout=self._timeout
        ), False

    def _release(self, conn: http.client.HTTPConnection) -> None:
        discard: list[http.client.HTTPConnection] = []
        now = self._clock()
        with self._pool_lock:
            if self._closed or self._max_connections <= 0:
                discard.append(conn)
            else:
                while self._pool and now - self._pool[0][1] >= self._idle_ttl:
                    discard.append(self._pool.popleft()[0])
                if len(self._pool) >= self._max_connections:
                    discard.append(self._pool.popleft()[0])
                self._pool.append((conn, now))
        for old in discard:
            self._close_conn(old)

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            idle = list(self._pool)
            self._pool.clear()
        for conn, _ in idle:
            self._close_conn(conn)

    def request(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        payload: dict | None = None,
    ) -> bytes:
        if not any(m == method and p.fullmatch(path) for m, p in self._routes):
            raise GatewayError("INTERNAL", "chiamata API non consentita")
        target = path + ("?" + urlencode(params, doseq=True) if params else "")
        headers = {}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        token = self._token()
        status, data = self._send(method, target, body, headers, token)
        # Un 401 è un rifiuto certo (nulla è stato creato): un solo nuovo tentativo.
        if status == 401 and self._refresh:
            status, data = self._send(
                method, target, body, headers, self._refresh(token)
            )
        if not 200 <= status < 300:
            if status >= 500:
                raise GatewayError(_lost(method))
            raise GatewayError(_STATUS.get(status, "PROVIDER_UNAVAILABLE"))
        if len(data) > MAX_RESPONSE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        return data

    def _send(self, method, target, body, headers, token) -> tuple[int, bytes]:
        req_headers = {**headers, "Authorization": f"Bearer {token}"}
        if method == "GET":
            conn, reused = self._acquire()
        else:
            conn, reused = (
                open_connection(
                    self._scheme, self._host, self._port, timeout=self._timeout
                ),
                False,
            )
        while True:
            reusable = False
            retry = False
            try:
                conn.request(method, target, body=body, headers=req_headers)
                response = conn.getresponse()
                data = response.read(MAX_RESPONSE_BYTES + 1)
                reusable = (
                    conn.sock is not None
                    and not response.will_close
                    and response.isclosed()
                    and len(data) <= MAX_RESPONSE_BYTES
                )
                return response.status, data
            except (OSError, http.client.HTTPException):
                if reused and method == "GET":
                    retry = True
                else:
                    raise GatewayError(_lost(method)) from None
            finally:
                if reusable:
                    self._release(conn)
                else:
                    self._close_conn(conn)
            if retry:
                conn = open_connection(
                    self._scheme, self._host, self._port, timeout=self._timeout
                )
                reused = False

    def json(self, method: str, path: str, **kwargs) -> dict:
        return json.loads(self.request(method, path, **kwargs))
