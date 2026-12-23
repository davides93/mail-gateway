"""Operazioni riservate all'app (CONTRACT.md §10): eventi, approvazioni, modi, cronologia, caselle.

L'app firma sempre gli ESATTI byte di `args` (una stringa JSON che ha scritto lei): nessuna forma
canonica da ricostruire in due linguaggi. Le caselle riusano `accounts.AccountStore`.
I segreti (client secret, password PEC) arrivano solo qui, non finiscono in log, argv o risposte.
"""
import base64
import html
import http.client
import io
import json
import logging
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import config, consent
from .accounts import secret_exists
from .errors import ConfigError, GatewayError
from .gate import APP_REQUESTER
from .history import DECISION
from .providers.imap_pec import ALLOWED_DRAFTS

MAX_HTTP_WORKERS = 8
MAX_REQUEST_LINE = 8192
MAX_HEADER_LINE = 8192
MAX_HEADERS = 50

CSS = """
*{box-sizing:border-box}
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,system-ui,sans-serif;margin:0;background:#f5f5f7;color:#1d1d1f}
.ok{color:#1d7533;font-weight:500}.err{color:#a80015;font-weight:500}
.status-main{max-width:560px;margin:48px auto;padding:0 16px}
.status-card{background:#fff;border-radius:12px;padding:24px;box-shadow:0 1px 3px #0001;border:1px solid #e5e5ea}
.status-card.ok{border-top:4px solid #1d7533}
.status-card.err{border-top:4px solid #d70015}
.status-card h1{font-size:20px;margin:0 0 10px}
.status-card p{margin:0 0 10px}
.status-card .hint{color:#6e6e73;font-size:13px;margin:14px 0 0}
"""


def _status_page(title: str, messages, *, kind: str = "err", hint: str | None = None) -> str:
    """Pagina di stato autonoma (callback OAuth): senza CSRF né moduli."""
    e = html.escape
    items = [messages] if isinstance(messages, str) else list(messages)
    cls = "ok" if kind == "ok" else "err"
    role, live = ("status", "polite") if kind == "ok" else ("alert", "assertive")
    paragraphs = "".join(f"<p class='{cls}'>{e(text)}</p>" for text in items)
    hint_html = f"<p class='hint'>{e(hint)}</p>" if hint else ""
    return (f"<!doctype html><html lang='it'><meta charset='utf-8'><title>{e(title)}</title>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<link rel='stylesheet' href='/style.css'>"
            f"<main class='status-main'><section class='status-card {cls}'>"
            f"<h1>{e(title)}</h1><div role='{role}' aria-live='{live}'>{paragraphs}</div>"
            f"{hint_html}</section></main></html>")


class _DeadlineReader(io.RawIOBase):
    """Wraps a socket with a strict monotonic deadline across all recv calls."""

    def __init__(self, sock, deadline: float):
        self._sock = sock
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

    def readline(self, size=-1):
        limit = self._max_line + 1 if size < 0 else min(size, self._max_line + 1)
        line = self._rfile.readline(limit)
        if len(line) > self._max_line:
            raise http.client.LineTooLong("header line")
        if line not in (b"\r\n", b"\n", b""):
            self._count += 1
            if self._count > self._max_headers:
                raise http.client.HTTPException(f"got more than {self._max_headers} headers")
        return line


class _HardenedRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    max_request_line = MAX_REQUEST_LINE
    max_header_line = MAX_HEADER_LINE
    max_headers = MAX_HEADERS

    def setup(self):
        super().setup()
        self.rfile.close()
        deadline_seconds = self.timeout if self.timeout is not None else 10
        self._deadline = time.monotonic() + deadline_seconds
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, self._deadline))

    def parse_request(self):
        rfile = self.rfile
        self.rfile = _HeaderLimitFile(rfile, self.max_header_line, self.max_headers)
        try:
            return super().parse_request()
        finally:
            self.rfile = rfile

    def handle_one_request(self):
        try:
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
            if not self.parse_request():
                self.close_connection = True
                return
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
        finally:
            self.close_connection = True


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    max_workers = MAX_HTTP_WORKERS

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self._workers = threading.BoundedSemaphore(self.max_workers)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def process_request(self, request, client_address):
        if not self._workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._workers.release()

EVENT_SECONDS = 25
MAX_POLLERS = 2
MAX_ARGS_BYTES = 16 * 1024

log = logging.getLogger("mailgw")

# op -> chiavi ammesse in args: (obbligatorie, facoltative)
CHANNEL_OPS = {
    "app_status": ((), ()), "app_events": (("since",), ()), "app_deny": (("nonce",), ()),
    "app_extend": (("nonce",), ()), "app_oauth_extend": (("flow_id",), ()),
    "app_history": ((), ("limit", "before_id")), "app_accounts": ((), ()),
    "app_challenge": ((), ()),
}
ADMIN_OPS = {
    "app_set_mode": (("tool", "mode"), ()),
    "app_provider_save": (("provider", "client_id"), ("client_secret", "replace")),
    "app_oauth_start": (("provider", "name", "address"), ("tenant",)),
    "app_pec_add": (("name", "address", "host", "drafts_folder", "password"), ()),
    "app_account_remove": (("name",), ()),
}
OPS = frozenset(CHANNEL_OPS) | frozenset(ADMIN_OPS) | {"app_approve"}


class AppApi:
    def __init__(self, gate, accounts=None, event_seconds=EVENT_SECONDS):
        """accounts: `AccountStore` (configurazione e segreti), o None se non c'è un file di caselle."""
        self.gate = gate
        self._store = accounts
        self._event_seconds = event_seconds
        self._pollers = threading.BoundedSemaphore(MAX_POLLERS)
        self._admin = threading.Lock()
        self._listener = None
        self._active_callbacks = 0
        self._last_result = None  # esito dell'ultima operazione sulle caselle
        if accounts is not None:
            accounts.require_identity = True

    def handle(self, op: str, params) -> dict:
        if op not in OPS or not isinstance(params, dict):
            raise GatewayError("INVALID_ARGUMENT", "operazione non supportata")
        if op == "app_approve":  # la firma è sulla richiesta del bot, non su args
            _exact(params, ("nonce", "signature"))
            self.gate.approve(params["nonce"], _signature(params["signature"]))
            return {}
        admin = op in ADMIN_OPS
        _exact(params, ("args", "challenge", "signature") if admin else
               ("args", "ts", "salt", "signature"))
        signature = _signature(params["signature"])
        text = params["args"]
        try:
            if not isinstance(text, str):
                raise ValueError
            raw = text.encode("utf-8")
        except (ValueError, UnicodeError):
            raise GatewayError("INVALID_ARGUMENT") from None
        if len(raw) > MAX_ARGS_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        if admin:
            self.gate.auth_admin(op, raw, params["challenge"], signature)
        else:
            self.gate.auth_channel(op, raw, params["ts"], params["salt"], signature)
        try:  # si legge solo dopo l'autenticazione
            args = json.loads(raw)
        except (ValueError, RecursionError):
            raise GatewayError("INVALID_ARGUMENT", "args non è JSON") from None
        required, optional = (ADMIN_OPS if admin else CHANNEL_OPS)[op]
        if (not isinstance(args, dict) or set(args) - set(required) - set(optional)
                or set(required) - set(args)):
            raise GatewayError("INVALID_ARGUMENT", "args: campi non validi")
        return getattr(self, "_" + op[4:])(args)

    # ---- canale ------------------------------------------------------------------------------

    def _state(self, version) -> dict:
        oauth_flows, expired_flows = [], []
        if self._store is not None:
            with self._admin:
                oauth_flows = self._store.active_flows()
                expired_flows = self._store.expired_flow_ids()
        return {"version": version, "pending": self.gate.pending(), "modes": self.gate.modes(),
                "approved": self.gate.approved(), "expired": self.gate.expired(),
                "locked": self.gate.locked(), "last_account_result": self._last_result,
                "oauth_flows": oauth_flows, "expired_oauth_flows": expired_flows}

    def _status(self, args):
        return self._state(self.gate.wait_version(-1, 0))

    def _events(self, args):
        since = _integer(args["since"])
        if not self._pollers.acquire(blocking=False):
            raise GatewayError("RATE_LIMITED")
        try:
            version = self.gate.wait_version(since, self._event_seconds)
            if version == since:
                return {"version": version, "unchanged": True}
            return self._state(version)
        finally:
            self._pollers.release()

    def _deny(self, args):
        self.gate.deny(args["nonce"])
        return {}

    def _extend(self, args):
        return self.gate.extend(args["nonce"])

    def _oauth_extend(self, args):
        app = self._setup()
        flow_id = args["flow_id"]
        if not isinstance(flow_id, str) or not flow_id:
            raise GatewayError("INVALID_ARGUMENT", "flow_id non valido")
        bumped = False
        try:
            with self._admin:
                if app.prune_flows():
                    bumped = True
                result = app.extend_oauth(flow_id)
                bumped = True
            return result
        finally:
            if bumped:
                self.gate.bump()

    def _history(self, args):
        before = args.get("before_id")
        rows = self.gate.history.page(_integer(args.get("limit", 50)),
                                      None if before is None else _integer(before))
        if rows is None:
            raise GatewayError("INTERNAL", "cronologia non leggibile")
        return {"entries": rows}

    def _challenge(self, args):
        return {"challenge": self.gate.new_challenge()}

    # ---- caselle -----------------------------------------------------------------------------

    def _setup(self):
        if self._store is None:
            raise GatewayError("INTERNAL", "configurazione delle caselle assente")
        return self._store

    def _account_list(self):
        app = self._setup()
        raw, secrets_dir, accounts_file, _, providers = app.ctx()
        allowed_endpoints = app.allowed_imap_endpoints(raw)
        managed = app._load_accounts(accounts_file, allowed_endpoints)
        status = {a["account_id"]: a["status"] for a in self.gate.service.list_accounts()["accounts"]}
        ms_default = providers.get("microsoft", {}).get("tenant") or "consumers"
        accounts = []
        for n, i in sorted({**raw.get("accounts", {}), **managed}.items()):
            entry = {"name": n, "type": i.get("type"), "address": i.get("address"),
                     "managed": n in managed, "status": status.get(n, "unavailable")}
            if i.get("type") == "outlook":
                entry["tenant"] = i.get("tenant") or ms_default
            accounts.append(entry)
        return {
            "accounts": accounts,
            "providers": [{"provider": key, "configured": secret_exists(secrets_dir, p["client_id_name"]),
                           "needs_secret": "client_secret_name" in p} for key, p in providers.items()],
            "pec": {"hosts": sorted(h for h, _ in allowed_endpoints),
                    "drafts_folders": sorted(ALLOWED_DRAFTS)},
        }

    def _run(self, action, *, lock: bool = True) -> dict:
        """Esegue un'azione di AccountStore (che parla con messaggi `say`) e ne raccoglie l'esito."""
        app = self._setup()
        with app.collect_messages() as messages:
            try:
                if lock:
                    with self._admin:
                        value = action(app)
                else:
                    value = action(app)
            except (ConfigError, OSError, ValueError, KeyError) as exc:
                log.error("operazione caselle fallita (%s)", type(exc).__name__)
                app.say("Operazione non riuscita (configurazione non leggibile).", "err")
                value = None
            result = {"ok": not any(kind == "err" for kind, _ in messages),
                      "messages": [text for _, text in messages]}
        with self._admin:
            self._last_result = result
        self.gate.bump()
        return result if value is None else {**result, "auth_url": value}

    def _record(self, name: str, outcome: str, result: dict) -> None:
        """Cambio di configurazione riuscito: resta in cronologia (nome già validato, mai segreti)."""
        if result["ok"]:
            self.gate.history.add(name, "account", APP_REQUESTER, outcome, DECISION)

    def _accounts(self, args):
        try:
            return self._account_list()
        except (ConfigError, OSError, ValueError, KeyError):
            raise GatewayError("INTERNAL", "configurazione delle caselle non leggibile") from None

    def _set_mode(self, args):
        self.gate.set_mode(args["tool"], args["mode"])
        return {"modes": self.gate.modes()}

    def _provider_save(self, args):
        form = _strings(args)
        result = self._run(lambda app: app.save_provider(form))
        self._record("-", "PROVIDER_SAVED", result)
        return result

    def _pec_add(self, args):
        form = _strings(args)

        def run(app):
            with self._admin:
                prepared = app.prepare_pec(form)
            if prepared is None or not app.probe_pec(prepared):
                return
            with self._admin:
                app.commit_account(*prepared)

        result = self._run(run, lock=False)
        self.gate.drop_account(form["name"])
        self._record(form["name"], "ACCOUNT_SAVED", result)
        return result

    def _account_remove(self, args):
        form = {**_strings(args), "confirm": "yes"}  # la conferma è la firma dell'approvatore
        self.gate.drop_account(form["name"])

        def run(app):
            with self._admin:
                prepared = app.prepare_remove(form)
            if prepared is None:
                return
            note = app.revoke_account(prepared)
            with self._admin:
                app.commit_remove(prepared, note)

        result = self._run(run, lock=False)
        self._record(form["name"], "ACCOUNT_REMOVED", result)
        return result

    def _oauth_start(self, args):
        form = _strings(args)
        if not form["address"].strip():
            raise GatewayError("INVALID_ARGUMENT", "indirizzo obbligatorio")
        started_flow = {}

        def start(app):
            app.port = self._listen()
            url = app.start_oauth(form)
            if url is not None:
                state = parse_qs(urlsplit(url).query).get("state", [""])[0]
                flow = app.flows.get(state)
                if flow is not None:
                    started_flow["flow_id"] = flow.flow_id
                    started_flow["expires_at"] = flow.expires_epoch
            return url

        result = self._run(start)
        if started_flow and result.get("ok"):
            result = {**result, **started_flow}
        self.gate.drop_account(form["name"])
        return result

    # ---- callback OAuth ----------------------------------------------------------------------

    def _listen(self) -> int:
        """Ascolta su 127.0.0.1 finché c'è un accesso in sospeso (chiamata col lock `_admin`)."""
        if self._listener is None:
            server = _Server(("127.0.0.1", 0), _Callback)
            server.api, server.timeout = self, 0.25
            self._listener = server
            threading.Thread(target=self._serve_callbacks, args=(server,), daemon=True).start()
        return self._listener.server_address[1]

    def _serve_callbacks(self, server) -> None:
        app = self._setup()
        started = app.clock()
        while True:
            server.handle_request()
            should_stop = False
            with self._admin:
                pruned = app.prune_flows()
                now = app.clock()
                if not app.flows and self._active_callbacks == 0:
                    if server.handled:
                        if server.handled_at is None:
                            server.handled_at = now
                        if server.css_served or now - server.handled_at >= 0.5:
                            self._listener = None
                            should_stop = True
                    elif now - started > 1:
                        self._listener = None
                        should_stop = True
            if pruned:
                self.gate.bump()
            if should_stop:
                break
        server.server_close()

    def finish_callback(self, query: dict) -> tuple[bool, bool]:
        """(known, ok): known=False significa richiesta sconosciuta (nessun effetto)."""
        app = self._setup()
        with self._admin:
            flow = app.flows.pop(query.get("state", ""), None)
            if flow is None:
                return False, False
            self._active_callbacks += 1
        try:
            self.gate.drop_account(flow.name)

            def run(a):
                with self._admin:
                    prepared = a.prepare_oauth_exchange(flow, query)
                if prepared is None:
                    return
                ready = a.exchange_oauth(prepared)
                if ready is None:
                    return
                with self._admin:
                    a.commit_account(*ready)

            result = self._run(run, lock=False)
            self._record(flow.name, "ACCOUNT_SAVED", result)
            return True, bool(result["ok"])
        finally:
            with self._admin:
                if self._listener is not None:
                    self._listener.handled = True
                self._active_callbacks -= 1


class _Server(_BoundedThreadingHTTPServer):
    handled = False
    handled_at = None
    css_served = False

    def handle_error(self, request, client_address):  # il traceback potrebbe citare dati dell'accesso
        log.error("errore interno nel callback OAuth (%s)", type(sys.exc_info()[1]).__name__)


class _Callback(_HardenedRequestHandler):
    server_version = "mailgw"
    sys_version = ""
    timeout = 5

    def log_message(self, *args):  # l'URL contiene il codice: nessun log
        pass

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def do_GET(self):
        port = self.server.server_address[1]
        parts = urlsplit(self.path)
        host_ok = self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")
        if host_ok and parts.path == "/style.css":
            try:
                self._send(200, CSS, "text/css; charset=utf-8")
            finally:
                if self.server.handled:
                    self.server.css_served = True
            return
        status, title, kind, text, hint = 404, "Non trovato", "err", "Non trovato.", None
        known = False
        if host_ok and parts.path == "/oauth/callback":
            try:
                query = {k: v[0] for k, v in parse_qs(parts.query, max_num_fields=20).items()}
                known, ok = self.server.api.finish_callback(query)
            except (ValueError, consent.ConsentError, GatewayError):
                known, ok = False, False
            if known and ok:
                status, title, kind = 200, "Casella collegata", "ok"
                text = "Casella collegata: torna all'app."
            elif known:
                status, title, kind = 400, "Collegamento non riuscito", "err"
                text = "Collegamento non riuscito: torna all'app per i dettagli."
                hint = "Torna all'app Mail Gateway per controllare il messaggio e riavviare il collegamento."
            else:
                status, title, kind = 400, "Accesso non riconosciuto", "err"
                text = "Accesso scaduto o non riconosciuto: ricomincia dall'app."
                hint = "Torna all'app Mail Gateway, apri la scheda Caselle e riavvia il collegamento (puoi anche estendere il tempo prima della scadenza)."
        try:
            self._send(status, _status_page(title, text, kind=kind, hint=hint))
        finally:
            if known:
                self.server.handled = True


def _exact(params: dict, keys) -> None:
    if set(params) != set(keys):
        raise GatewayError("INVALID_ARGUMENT", "campi non validi")


def _signature(value) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (TypeError, ValueError):
        raise GatewayError("INVALID_ARGUMENT", "firma non valida") from None


def _integer(value) -> int:
    if type(value) is not int or not -1 <= value < 2**53:
        raise GatewayError("INVALID_ARGUMENT")
    return value


def _strings(args: dict) -> dict:
    if any(not isinstance(v, str) for v in args.values()):
        raise GatewayError("INVALID_ARGUMENT", "args: solo testo")
    return dict(args)
