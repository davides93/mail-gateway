"""Consenso Google contro endpoint finti su 127.0.0.1. Nessuna credenziale reale."""

import base64
import hashlib
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from mailgw.errors import ConfigError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import google_consent as gc

from fakes import _serve

CLIENT = ("FINTO-id", "FINTO-secret")
OK_SCOPE = " ".join(gc.SCOPES)


class _Token(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.forms.append({k: v[0] for k, v in parse_qs(body.decode()).items()})
        status, reply = self.server.reply
        data = json.dumps(reply).encode()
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
    errors, _out, clip = drive(token_server, tamper_state=True)
    assert errors and "state" in errors[0]
    assert token_server.forms == [] and clip == []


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
