"""Consenso OAuth di Google per gmail1 (app "Desktop", flusso loopback + PKCE).

    .venv/bin/python tools/google_consent.py

Cosa fa: chiede al prompt NASCOSTO client id e client secret (mai come argomento, mai su
disco), apre un ascolto su 127.0.0.1, ti stampa l'indirizzo di consenso da aprire nel browser,
scambia il codice con il token di rinnovo e lo mette negli appunti. Non stampa nessun segreto
e non scrive file. Dopo aver incollato il valore in `set-secret.sh gmail1-refresh` si premono
Invio e gli appunti vengono svuotati.

Permessi richiesti: gmail.readonly e gmail.compose. ATTENZIONE: gmail.compose consente anche
l'invio; il "mai inviare" resta garantito solo dal codice del servizio (CONTRACT.md).
Un consenso con permessi diversi o più ampi viene rifiutato.
"""

import getpass
import secrets
import subprocess
import sys
import threading
from urllib.parse import parse_qs, urlsplit

from mailgw.consent import (
    GOOGLE_AUTH_URL,
    GOOGLE_HARMLESS,
    GOOGLE_SCOPES,
    ConsentError,
    exchange_google,
    google_auth_url,
    pkce_pair,
)
from mailgw.http_hardening import (
    BoundedThreadingHTTPServer,
    HardenedRequestHandler,
)
from mailgw.providers import oauth

AUTH_URL = GOOGLE_AUTH_URL
TOKEN_URL = oauth.GOOGLE_TOKEN_URL
SCOPES = GOOGLE_SCOPES
HARMLESS = GOOGLE_HARMLESS
WAIT_SECONDS = 300
CLIPBOARD_SECONDS = 60


def auth_url(
    client_id: str, redirect_uri: str, state: str, challenge: str, login_hint: str = ""
) -> str:
    return google_auth_url(
        client_id, redirect_uri, state, challenge, login_hint, include_identity=False
    )


class _Server(BoundedThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class _Catcher(HardenedRequestHandler):
    server_version = "mailgw"
    sys_version = ""
    timeout = 5

    def log_message(self, *args):
        pass

    def _send(self, status: int, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_address[1]
        if self.headers.get("Host") != f"127.0.0.1:{port}":
            self._send(421, "Host non valido.")
            return
        parts = urlsplit(self.path)
        if parts.path != "/callback":
            self._send(404, "Non trovato.")
            return
        try:
            query = {
                k: v[0] for k, v in parse_qs(parts.query, max_num_fields=20).items()
            }
        except ValueError:
            self._send(400, "Richiesta non valida.")
            return
        expected = self.server.expected_state
        if not expected or not secrets.compare_digest(query.get("state", ""), expected):
            self._send(400, "Stato OAuth non valido.")
            return
        with self.server.lock:
            if self.server.result is not None:
                self._send(400, "Richiesta già elaborata.")
                return
            self.server.result = query
        try:
            self._send(
                200, "Fatto: puoi chiudere questa scheda e tornare al Terminale."
            )
        finally:
            self.server.done.set()


def listen() -> BoundedThreadingHTTPServer:
    server = _Server(("127.0.0.1", 0), _Catcher)
    server.result = None
    server.done = threading.Event()
    server.lock = threading.Lock()
    server.expected_state = ""
    return server


def wait_for_redirect(server, state: str, timeout: float) -> str:
    server.expected_state = state
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
    )
    thread.start()
    try:
        if not server.done.wait(timeout):
            raise ConsentError("tempo scaduto: nessuna risposta dal browser")
    finally:
        server.shutdown()
        server.server_close()
    result = server.result or {}
    if not secrets.compare_digest(result.get("state", ""), state):
        raise ConsentError("risposta con 'state' diverso: consenso annullato")
    if "error" in result or not result.get("code"):
        raise ConsentError("consenso negato o incompleto")
    return result["code"]


def exchange(
    code,
    verifier,
    redirect_uri,
    client_id,
    client_secret,
    url=TOKEN_URL,
    hosts=oauth.GOOGLE_HOSTS,
    loopback=False,
) -> str:
    """Scambia il codice con il token di rinnovo (solo HTTPS verso Google, nessun redirect)."""
    token, _ = exchange_google(
        code,
        verifier,
        redirect_uri,
        client_id,
        client_secret,
        url=url,
        hosts=hosts,
        loopback=loopback,
    )
    return token


def clipboard_set(value: str) -> None:
    subprocess.run(["/usr/bin/pbcopy"], input=value.encode(), check=True, timeout=10)


def run(
    read_secret=getpass.getpass,
    show=print,
    wait_enter=input,
    copy=clipboard_set,
    timeout=WAIT_SECONDS,
    exchange_kwargs=None,
    login_hint="",
    clip_ttl=CLIPBOARD_SECONDS,
) -> None:
    client_id = read_secret("Client ID (non verrà mostrato): ").strip()
    client_secret = read_secret("Client secret (non verrà mostrato): ").strip()
    if not client_id or not client_secret:
        raise ConsentError("client id e client secret sono obbligatori")
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(24)
    server = listen()
    redirect = f"http://127.0.0.1:{server.server_address[1]}/callback"
    show(
        "\nApri questo indirizzo nel browser, accedi con l'account Gmail giusto e consenti:\n"
    )
    show(auth_url(client_id, redirect, state, challenge, login_hint))
    show("\nIn attesa della risposta (5 minuti)...")
    code = wait_for_redirect(server, state, timeout)
    token = exchange(
        code, verifier, redirect, client_id, client_secret, **(exchange_kwargs or {})
    )
    copy(token)
    timer = threading.Timer(clip_ttl, copy, args=[""])
    timer.daemon = True
    timer.start()
    try:
        show(
            "\nOK: il token di rinnovo è negli appunti (non è stato mostrato né salvato)."
        )
        show(f"Si cancellano da soli dopo {clip_ttl} secondi: fai in fretta.")
        show("Ora esegui:  sudo /var/root/mailgw-deploy/set-secret.sh gmail1-refresh")
        show("e incolla al prompt nascosto. Poi torna qui.")
        wait_enter("Premi Invio dopo aver incollato (svuoto gli appunti)... ")
    finally:
        timer.cancel()
        copy("")
        show("Appunti svuotati.")
    show(
        "Se non lo hai ancora fatto, salva anche (stesso comando, valori incollati a mano):"
    )
    show("  set-secret.sh gmail1-id        <- Client ID")
    show("  set-secret.sh gmail1-secret    <- Client secret")


def main() -> int:
    try:
        run()
    except ConsentError as exc:
        print(f"ERRORE: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nInterrotto.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
