"""Trasporto HTTP minimo con doppia allowlist: host/porta e metodo/percorso.

Usa http.client: non segue redirect e ignora le variabili d'ambiente dei proxy.
"""
import http.client
import json
import re
import ssl
from collections.abc import Callable
from urllib.parse import urlencode, urlsplit

from ..errors import ConfigError, GatewayError

MAX_RESPONSE_BYTES = 40 * 1024 * 1024
_STATUS = {401: "AUTH_REQUIRED", 404: "NOT_FOUND", 429: "RATE_LIMITED"}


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


def open_connection(scheme: str, host: str, port: int, timeout: float = 30):
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout,
                                           context=ssl.create_default_context())
    return http.client.HTTPConnection(host, port, timeout=timeout)


def post_form(scheme: str, host: str, port: int, path: str, body: dict | bytes,
              max_bytes: int, timeout: float = 30) -> tuple[int, bytes]:
    """POST application/x-www-form-urlencoded verso un endpoint già verificato.

    Non segue redirect, legge al massimo `max_bytes` e chiude sempre la connessione.
    """
    payload = body if isinstance(body, bytes) else urlencode(body).encode()
    conn = open_connection(scheme, host, port, timeout=timeout)
    try:
        conn.request("POST", path, body=payload, headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json"})
        response = conn.getresponse()      # nessun redirect seguito
        return response.status, response.read(max_bytes)
    finally:
        conn.close()


def _lost(method: str) -> str:
    # Un POST senza risposta chiara potrebbe aver creato la bozza.
    return "DRAFT_STATE_UNKNOWN" if method == "POST" else "PROVIDER_UNAVAILABLE"


class HttpTransport:
    def __init__(self, base_url: str, allowed_hosts: frozenset, routes: tuple,
                 token: Callable[[], str], allow_loopback_http: bool = False,
                 refresh: Callable[[str], str] | None = None):
        url, port = check_endpoint(base_url, allowed_hosts, allow_loopback_http)
        if url.path not in ("", "/") or url.query:
            raise ConfigError("base_url deve contenere solo schema, host e porta")
        self._scheme, self._host, self._port = url.scheme, url.hostname, port
        self._routes = tuple((method, re.compile(path)) for method, path in routes)
        self._token, self._refresh = token, refresh

    def request(self, method: str, path: str, params: dict | None = None,
                payload: dict | None = None) -> bytes:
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
            status, data = self._send(method, target, body, headers, self._refresh(token))
        if not 200 <= status < 300:
            if status >= 500:
                raise GatewayError(_lost(method))
            raise GatewayError(_STATUS.get(status, "PROVIDER_UNAVAILABLE"))
        if len(data) > MAX_RESPONSE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        return data

    def _send(self, method, target, body, headers, token) -> tuple[int, bytes]:
        conn = open_connection(self._scheme, self._host, self._port)
        headers = {**headers, "Authorization": f"Bearer {token}"}
        try:
            conn.request(method, target, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException):
            raise GatewayError(_lost(method)) from None
        finally:
            conn.close()

    def json(self, method: str, path: str, **kwargs) -> dict:
        return json.loads(self.request(method, path, **kwargs))
