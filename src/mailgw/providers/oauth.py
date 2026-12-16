"""Rinnovo OAuth2 (grant `refresh_token`). L'access token resta solo in memoria; un token di rinnovo
ruotato dal provider viene salvato al posto del vecchio.

Nessun segreto in log, errori o eccezioni concatenate. Il testo delle risposte
dell'endpoint non viene mai riportato al chiamante.
"""

import http.client
import json
import logging
import re
import threading
import time
from collections.abc import Callable
from urllib.parse import urlencode

from ..errors import ConfigError, GatewayError
from .http import check_endpoint, open_connection

GOOGLE_HOSTS = frozenset({("oauth2.googleapis.com", 443)})
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
MICROSOFT_HOSTS = frozenset({("login.microsoftonline.com", 443)})

EXPIRY_MARGIN = 60  # secondi: si rinnova prima della scadenza reale
MAX_TOKEN_RESPONSE = 64 * 1024
_TOKEN = re.compile(r"[\x21-\x7e]{1,16384}")  # niente spazi o a capo nell'header
_TRANSIENT = frozenset({"temporarily_unavailable", "server_error"})


def microsoft_token_url(tenant: str) -> str:
    if not isinstance(tenant, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}", tenant
    ):
        raise ConfigError("tenant non valido")
    return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"


class OAuthToken:
    """Sorgente di access token per un account. Thread-safe."""

    def __init__(
        self,
        url: str,
        allowed_hosts: frozenset,
        client_id: Callable[[], str],
        refresh_token: Callable[[], str],
        client_secret: Callable[[], str] | None = None,
        allow_loopback_http: bool = False,
        timeout: float = 15,
        forbid_send_scope: bool = False,
        clock: Callable[[], float] = time.monotonic,
        keep_refresh: Callable[[str, str], None] | None = None,
    ):
        parts, port = check_endpoint(url, allowed_hosts, allow_loopback_http)
        if parts.query or parts.fragment:
            raise ConfigError("URL del token non valido")
        self._endpoint = (parts.scheme, parts.hostname, port)
        self._path = parts.path
        self._client_id, self._client_secret = client_id, client_secret
        self._stored_refresh = refresh_token
        self._keep = (
            keep_refresh  # (salvato, ruotato): scrive il nuovo token di rinnovo
        )
        self._timeout, self._clock = timeout, clock
        self._forbid_send = forbid_send_scope
        self._lock = threading.Lock()
        self._access: str | None = None
        self._expires = 0.0
        # Token di rinnovo ruotato (Microsoft): (valore del file segreto, nuovo valore).
        self._rotated: tuple[str, str] | None = None
        self._attempts = 0
        self._failure: str | None = None

    def token(self) -> str:
        return self._get(stale=None)

    def refresh(self, stale: str) -> str:
        """Dopo un 401: rinnova, salvo che un altro thread l'abbia già fatto."""
        return self._get(stale=stale)

    def _get(self, stale: str | None) -> str:
        seen = self._attempts
        with self._lock:
            if self._access and self._access != stale and self._clock() < self._expires:
                return self._access
            # Chi era in attesa di un rinnovo fallito riceve lo stesso esito.
            if self._failure and self._attempts != seen:
                raise GatewayError(self._failure)
            self._access = None
            try:
                access = self._renew()
                self._failure = None
            except GatewayError as exc:
                self._failure = exc.code
                raise
            finally:
                self._attempts += 1
            return access

    def _renew(self) -> str:
        stored = self._stored_refresh()
        current = (
            self._rotated[1] if self._rotated and self._rotated[0] == stored else stored
        )
        form = {
            "grant_type": "refresh_token",
            "client_id": self._client_id(),
            "refresh_token": current,
        }
        if self._client_secret:
            form["client_secret"] = self._client_secret()
        if not all(form.values()):
            raise GatewayError("AUTH_REQUIRED")
        started = self._clock()
        status, data = self._post(urlencode(form).encode())
        try:
            reply = json.loads(data)
        except (ValueError, RecursionError):
            reply = None
        if not isinstance(reply, dict):
            reply = {}
        if status != 200:
            if status == 429:
                raise GatewayError("RATE_LIMITED")
            error = reply.get("error")
            if status in (400, 401, 403) and not (
                isinstance(error, str) and error in _TRANSIENT
            ):
                if error == "invalid_grant":  # solo qui il token ruotato è da buttare
                    self._rotated = None
                raise GatewayError("AUTH_REQUIRED")
            raise GatewayError("PROVIDER_UNAVAILABLE")
        # Un consenso che permette l'invio non viene usato (scope Microsoft Mail.Send*).
        scopes = str(reply.get("scope", "")).lower().split()
        if self._forbid_send and any(
            s.rsplit("/", 1)[-1].startswith("mail.send") for s in scopes
        ):
            raise GatewayError("AUTH_REQUIRED")
        access, lifetime = reply.get("access_token"), reply.get("expires_in", 3600)
        if not isinstance(access, str) or not _TOKEN.fullmatch(access):
            raise GatewayError("PROVIDER_UNAVAILABLE")
        try:
            lifetime = min(max(int(lifetime), 0), 24 * 3600)
        except (TypeError, ValueError, OverflowError):
            raise GatewayError("PROVIDER_UNAVAILABLE") from None
        rotated = reply.get("refresh_token")
        if isinstance(rotated, str) and _TOKEN.fullmatch(rotated):
            self._rotated = (stored, rotated)
            if self._keep and rotated != stored:
                try:
                    self._keep(stored, rotated)
                except (
                    OSError,
                    GatewayError,
                ) as exc:  # resta in memoria, si ritenta al prossimo rinnovo
                    logging.getLogger("mailgw").warning(
                        "token di rinnovo ruotato non salvato (%s)", type(exc).__name__
                    )
        self._access = access
        margin = EXPIRY_MARGIN if lifetime > EXPIRY_MARGIN else 0
        self._expires = started + lifetime - margin
        return access

    def _post(self, body: bytes) -> tuple[int, bytes]:
        conn = open_connection(*self._endpoint, timeout=self._timeout)
        try:
            conn.request(
                "POST",
                self._path,
                body=body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            response = conn.getresponse()  # i redirect non vengono seguiti
            return response.status, response.read(MAX_TOKEN_RESPONSE)
        except (OSError, http.client.HTTPException):
            raise GatewayError("PROVIDER_UNAVAILABLE") from None
        finally:
            conn.close()
