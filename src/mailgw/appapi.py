"""Operazioni riservate all'app (CONTRACT.md §10): eventi, approvazioni, modi, cronologia, caselle.

L'app firma sempre gli ESATTI byte di `args` (una stringa JSON che ha scritto lei): nessuna forma
canonica da ricostruire in due linguaggi. Le caselle riusano `accounts.AccountStore`.
I segreti (client secret, password PEC) arrivano solo qui, non finiscono in log, argv o risposte.
"""

import base64
import json
import logging
import sys
import threading
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

from . import config, consent
from .accounts import secret_exists
from .errors import ConfigError, GatewayError
from .gate import APP_REQUESTER
from .history import DECISION
from .html_page import render_status_page
from .http_hardening import (  # noqa: F401  # limiti ed helper restano visibili da qui
    MAX_HEADER_LINE,
    MAX_HEADERS,
    MAX_HTTP_WORKERS,
    MAX_REQUEST_LINE,
    _DeadlineReader,
    _HeaderLimitFile,
)
from .http_hardening import BoundedThreadingHTTPServer as _BoundedThreadingHTTPServer
from .http_hardening import HardenedRequestHandler as _HardenedRequestHandler
from .providers.imap_pec import ALLOWED_DRAFTS

CSS = """
*{box-sizing:border-box}
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,system-ui,sans-serif;margin:0;background:#f5f5f7;color:#1d1d1f}
.ok{color:#1d7533;font-weight:500}.err{color:#a80015;font-weight:500}
.status-main{max-width:560px;margin:48px auto;padding:0 16px}
.status-card{background:#fff;border-radius:12px;padding:24px;box-shadow:0 1px 3px #0001;border:1px solid #e5e5ea}
.status-card.ok{border-top:4px solid #1d7533}
.status-card.err{border-top:4px solid #d70015}
.status-card h1{font-size:20px;margin:0 0 10px}
.status-card p{margin:0 0 10px;overflow-wrap:anywhere}
.status-card p:last-child{margin-bottom:0}
.status-card .hint{color:#6e6e73;font-size:13px;margin:14px 0 0}
"""


def _status_page(
    title: str, messages, *, kind: str = "err", hint: str | None = None
) -> str:
    """Pagina di stato autonoma (callback OAuth): senza CSRF né moduli."""
    items = [messages] if isinstance(messages, str) else list(messages)
    cls = "ok" if kind == "ok" else "err"
    role, live = ("status", "polite") if kind == "ok" else ("alert", "assertive")
    return render_status_page(
        f"{title} - Mail Gateway",
        title,
        items,
        stylesheet="/style.css",
        card=True,
        main_class="status-main",
        card_class=f"status-card {cls}",
        paragraph_class=cls,
        paragraph_role=role,
        paragraph_live=live,
        hint=hint,
    )


EVENT_SECONDS = 25
MAX_POLLERS = 2
MAX_ARGS_BYTES = 16 * 1024

log = logging.getLogger("mailgw")

# op -> chiavi ammesse in args: (obbligatorie, facoltative)
CHANNEL_OPS = {
    "app_status": ((), ()),
    "app_events": (("since",), ()),
    "app_deny": (("nonce",), ()),
    "app_extend": (("nonce",), ()),
    "app_oauth_extend": (("flow_id",), ()),
    "app_history": ((), ("limit", "before_id")),
    "app_accounts": ((), ()),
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
        self.reload: Callable[..., bool] | None = None  # impostata da build_app
        self._last_result = None  # esito dell'ultima operazione sulle caselle

    def handle(self, op: str, params) -> dict:
        if op not in OPS or not isinstance(params, dict):
            raise GatewayError("INVALID_ARGUMENT", "operazione non supportata")
        if op == "app_approve":  # la firma è sulla richiesta del bot, non su args
            _exact(params, ("nonce", "signature"))
            self.gate.approve(params["nonce"], _signature(params["signature"]))
            return {}
        admin = op in ADMIN_OPS
        _exact(
            params,
            ("args", "challenge", "signature")
            if admin
            else ("args", "ts", "salt", "signature"),
        )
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
        if (
            not isinstance(args, dict)
            or set(args) - set(required) - set(optional)
            or set(required) - set(args)
        ):
            raise GatewayError("INVALID_ARGUMENT", "args: campi non validi")
        return getattr(self, "_" + op[4:])(args)

    # ---- canale ------------------------------------------------------------------------------

    def _state(self, version) -> dict:
        oauth_flows, expired_flows = [], []
        if self._store is not None:
            with self._admin:
                oauth_flows = self._store.active_flows()
                expired_flows = self._store.expired_flow_ids()
        return {
            "version": version,
            "pending": self.gate.pending(),
            "modes": self.gate.modes(),
            "approved": self.gate.approved(),
            "expired": self.gate.expired(),
            "locked": self.gate.locked(),
            "last_account_result": self._last_result,
            "oauth_flows": oauth_flows,
            "expired_oauth_flows": expired_flows,
        }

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
        rows = self.gate.history.page(
            _integer(args.get("limit", 50)),
            None if before is None else _integer(before),
        )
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
        raw, secrets_dir, accounts_file, state_dir, providers = app.ctx()
        allowed_endpoints = app.allowed_imap_endpoints(raw)
        managed = app._load_accounts(accounts_file, allowed_endpoints)
        health = config.load_health(state_dir, secrets_dir)
        status = {
            a["account_id"]: a["status"]
            for a in self.gate.service.list_accounts()["accounts"]
        }
        ms_default = providers.get("microsoft", {}).get("tenant") or "consumers"
        rows = []
        for n, i in sorted({**raw.get("accounts", {}), **managed}.items()):
            is_managed = n in managed
            sname = config.account_secret_name(i)
            if is_managed and (not sname or not secret_exists(secrets_dir, sname)):
                acc_status = "needs_reauth"
            else:
                acc_status = status.get(n)
                if acc_status is None:
                    acc_status = health.get(n, "unavailable")
                elif health.get(n) == "needs_reauth" and acc_status == "ready":
                    acc_status = "needs_reauth"
                if acc_status != "unavailable" and not config.account_secrets_ready(
                    i, secrets_dir, providers
                ):
                    acc_status = "needs_reauth"
            row = {
                "name": n,
                "type": i.get("type"),
                "address": i.get("address"),
                "managed": is_managed,
                "default": bool(i.get("default", False)),
                "status": acc_status,
            }
            if "description" in i:
                row["description"] = i["description"]
            if i.get("type") == "outlook":
                row["tenant"] = i.get("tenant") or ms_default
            if is_managed and i.get("type") == "pec":
                row["host"] = i.get("host", "")
                row["drafts_folder"] = i.get("drafts_folder", "")
            rows.append(row)
        return {
            "accounts": rows,
            "providers": [
                {
                    "provider": key,
                    "configured": secret_exists(secrets_dir, p["client_id_name"]),
                    "needs_secret": "client_secret_name" in p,
                }
                for key, p in providers.items()
            ],
            "pec": {
                "hosts": sorted(h for h, _ in allowed_endpoints),
                "drafts_folders": sorted(ALLOWED_DRAFTS),
            },
        }

    def _run(self, action, *, lock: bool = True) -> dict:
        """Esegue un'azione di AccountStore (che parla con messaggi `say`) e ne raccoglie l'esito."""
        app = self._setup()
        with app.collect_outcome() as (messages, field_errors):
            try:
                if lock:
                    with self._admin:
                        value = action(app)
                else:
                    value = action(app)
            except (ConfigError, OSError, ValueError, KeyError) as exc:
                log.error("operazione caselle fallita (%s)", type(exc).__name__)
                app.say(
                    "Operazione non riuscita (configurazione non leggibile).", "err"
                )
                value = None
            result = {
                "ok": not any(kind == "err" for kind, _ in messages),
                "messages": [text for _, text in messages],
            }
            if field_errors:
                result["field_errors"] = dict(field_errors)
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
            raise GatewayError(
                "INTERNAL", "configurazione delle caselle non leggibile"
            ) from None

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
        form = _strings(args)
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
            threading.Thread(
                target=self._serve_callbacks, args=(server,), daemon=True
            ).start()
        return self._listener.server_address[1]

    def _serve_callbacks(self, server) -> None:
        app = self._setup()
        started = app.clock()
        while True:
            server.handle_request()
            if not self._admin.acquire(blocking=False):
                continue
            pruned, should_stop = 0, False
            try:
                pruned = app.prune_flows()
                now = app.clock()
                with server._state_lock:
                    if not (
                        app.flows
                        or self._active_callbacks
                        or server.callbacks_in_flight
                    ):
                        if server.handled:
                            if server.handled_at is None:
                                server.handled_at = now
                            finished = (
                                server.css_served or now - server.handled_at >= 0.5
                            )
                        else:
                            finished = now - started > 1
                        if finished:
                            self._listener = None
                            should_stop = True
            finally:
                self._admin.release()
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
                    with self._listener._state_lock:
                        self._listener.handled = True
                self._active_callbacks -= 1


class _Server(_BoundedThreadingHTTPServer):
    api: "AppApi"

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        bind_and_activate=True,
        *,
        max_workers: int | None = None,
    ):
        if max_workers is not None:
            self.max_workers = max_workers
        self._state_lock = threading.Lock()
        self.handled = False
        self.handled_at = None
        self.css_served = False
        self.callbacks_in_flight = 0
        super().__init__(
            server_address, RequestHandlerClass, bind_and_activate=bind_and_activate
        )

    def handle_error(
        self, request, client_address
    ):  # il traceback potrebbe citare dati dell'accesso
        log.error(
            "errore interno nel callback OAuth (%s)", type(sys.exc_info()[1]).__name__
        )


class _Callback(_HardenedRequestHandler):
    server_version = "mailgw"
    sys_version = ""
    timeout = 5

    def log_message(self, *args):  # l'URL contiene il codice: nessun log
        pass

    def _send(
        self, status: int, body: str, content_type: str = "text/html; charset=utf-8"
    ) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy", "default-src 'none'; style-src 'self'"
        )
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
                with self.server._state_lock:
                    if self.server.handled:
                        self.server.css_served = True
            return
        status, title, kind, text, hint = (
            404,
            "Pagina non trovata",
            "err",
            "Non trovato.",
            None,
        )
        known = False
        is_callback = host_ok and parts.path == "/oauth/callback"
        if is_callback:
            with self.server._state_lock:
                self.server.callbacks_in_flight += 1
        try:
            if is_callback:
                try:
                    query = {
                        k: v[0]
                        for k, v in parse_qs(parts.query, max_num_fields=20).items()
                    }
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
            self._send(status, _status_page(title, text, kind=kind, hint=hint))
        finally:
            if is_callback:
                with self.server._state_lock:
                    if known:
                        self.server.handled = True
                    self.server.callbacks_in_flight -= 1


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
