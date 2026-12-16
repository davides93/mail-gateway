"""Consenso OAuth (PKCE) per Google e Microsoft, usato dalla Setup UI.

Lo scambio `code -> refresh_token` avviene nel processo del servizio (utente _mailgw): il token di
rinnovo non passa mai da un processo dell'utente, dagli appunti, da argv o dall'ambiente.
Messaggi di errore fissi: nessun valore del provider, nessun segreto.
"""

import base64
import hashlib
import http.client
import json
import re
import secrets
from urllib.parse import urlencode

from .providers import oauth
from .providers.http import check_endpoint, open_connection
from .validate import ADDRESS

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_SCOPES = (
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
)
GOOGLE_IDENTITY = ("openid", "email")
GOOGLE_HARMLESS = frozenset({"openid", "email", "profile"})

MS_REQUIRED = "mail.readwrite"
MS_REQUEST = (
    "https://graph.microsoft.com/Mail.ReadWrite",
    "offline_access",
    "openid",
    "email",
    "profile",
)
MS_HARMLESS = frozenset({"offline_access", "openid", "email", "profile", "user.read"})

MAX_REPLY = 64 * 1024


class ConsentError(Exception):
    """Messaggi fissi: nessun valore del provider né segreti."""


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def google_auth_url(client_id, redirect_uri, state, challenge, login_hint="") -> str:
    query = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(GOOGLE_SCOPES + GOOGLE_IDENTITY),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "consent",
    }
    if login_hint:
        query["login_hint"] = login_hint
    return GOOGLE_AUTH_URL + "?" + urlencode(query)


def microsoft_auth_url(
    client_id, redirect_uri, state, challenge, tenant, login_hint=""
) -> str:
    base = oauth.microsoft_token_url(tenant).rsplit("/token", 1)[0] + "/authorize"
    query = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "response_mode": "query",
        "scope": " ".join(MS_REQUEST),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    if login_hint:
        query["login_hint"] = login_hint
    return base + "?" + urlencode(query)


def _post(url, hosts, loopback, form: dict) -> tuple[int, dict | None]:
    parts, port = check_endpoint(url, hosts, loopback)
    conn = open_connection(parts.scheme, parts.hostname, port, timeout=20)
    try:
        conn.request(
            "POST",
            parts.path,
            body=urlencode(form).encode(),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        response = conn.getresponse()  # nessun redirect seguito
        status, data = response.status, response.read(MAX_REPLY)
    except (OSError, http.client.HTTPException):
        raise ConsentError("provider non raggiungibile") from None
    finally:
        conn.close()
    try:
        reply = json.loads(data) if data else None
    except (ValueError, RecursionError):
        reply = None
    return status, reply if isinstance(reply, dict) else None


def identity_email(reply: dict) -> str | None:
    """Indirizzo dall'id_token ricevuto DIRETTAMENTE dall'endpoint del provider via TLS
    (OIDC §3.1.3.7: la firma non serve in questo caso)."""
    token = reply.get("id_token")
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 16384:
        return None
    try:
        payload = token.split(".")[1]
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (ValueError, RecursionError):
        return None
    if not isinstance(claims, dict) or claims.get("email_verified") is False:
        return None
    for key in ("email", "preferred_username"):
        value = claims.get(key)
        if isinstance(value, str) and ADDRESS.fullmatch(value):
            return value.lower()
    return None


def _refresh_token(reply: dict) -> str:
    token = reply.get("refresh_token")
    if (
        not isinstance(token, str)
        or not token
        or len(token) > 8000
        or not token.isascii()
        or not token.isprintable()
        or " " in token
    ):
        raise ConsentError(
            "il provider non ha restituito il token di rinnovo (revoca l'accesso "
            "dell'app dal tuo account e riprova)"
        )
    return token


def exchange_google(
    code,
    verifier,
    redirect_uri,
    client_id,
    client_secret,
    url=oauth.GOOGLE_TOKEN_URL,
    hosts=oauth.GOOGLE_HOSTS,
    loopback=False,
):
    """Restituisce (token di rinnovo, indirizzo dal provider o None)."""
    status, reply = _post(
        url,
        hosts,
        loopback,
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    if status != 200 or reply is None:
        raise ConsentError(
            "Google ha rifiutato lo scambio (controlla client id, secret e che "
            "l'app sia di tipo Desktop)"
        )
    granted = set(str(reply.get("scope", "")).split())
    if not set(GOOGLE_SCOPES) <= granted:
        raise ConsentError("permessi mancanti: servono lettura e bozze")
    extra = {
        s
        for s in granted - set(GOOGLE_SCOPES)
        if s not in GOOGLE_HARMLESS
        and not s.endswith(("/userinfo.email", "/userinfo.profile"))
    }
    if extra:
        raise ConsentError("permessi più ampi del previsto: consenso rifiutato")
    return _refresh_token(reply), identity_email(reply)


def exchange_microsoft(
    code,
    verifier,
    redirect_uri,
    client_id,
    client_secret,
    tenant,
    hosts=oauth.MICROSOFT_HOSTS,
    loopback=False,
    url=None,
):
    url = url or oauth.microsoft_token_url(tenant)
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "scope": " ".join(MS_REQUEST),
    }
    if client_secret:
        form["client_secret"] = client_secret
    status, reply = _post(url, hosts, loopback, form)
    if status != 200 or reply is None:
        raise ConsentError(
            "Microsoft ha rifiutato lo scambio (controlla l'ID applicazione)"
        )
    scopes = [s.lower().rsplit("/", 1)[-1] for s in str(reply.get("scope", "")).split()]
    if any(s.startswith("mail.send") for s in scopes):
        raise ConsentError("il consenso permette di inviare posta: rifiutato")
    if MS_REQUIRED not in scopes:
        raise ConsentError("permessi mancanti: serve Mail.ReadWrite")
    if set(scopes) - MS_HARMLESS - {MS_REQUIRED}:
        raise ConsentError("permessi più ampi del previsto: consenso rifiutato")
    return _refresh_token(reply), identity_email(reply)


def revoke_google(
    token: str, url=GOOGLE_REVOKE_URL, hosts=oauth.GOOGLE_HOSTS, loopback=False
) -> bool:
    try:
        status, _ = _post(url, hosts, loopback, {"token": token})
    except ConsentError:
        return False
    return status == 200


NAME = re.compile(
    r"[a-z0-9_-]{1,20}"
)  # "<nome>-refresh" deve restare entro 32 caratteri
