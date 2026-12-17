"""Configurazione guidata di Mail Gateway: pagina locale, come utente di servizio (_mailgw).

Pensata per essere avviata dal launcher di root dopo la richiesta Touch ID / password di macOS
(deploy/setup-ui.sh): nessun bot può quindi aggiungere caselle di nascosto. Cosa fa:
  - sceglie il provider (Gmail / Outlook / PEC); l'app OAuth si salva UNA volta per provider;
  - aggiunge caselle con il solo login OAuth nel browser (PKCE): lo scambio del codice avviene
    qui dentro, il token di rinnovo va solo in `secrets/` (0400) e non passa da appunti o argv;
  - scollega caselle (revoca, se il provider lo permette) e sceglie gli strumenti attivi;
  - dopo ogni modifica manda SIGHUP al servizio (reload con ritorno al vecchio stato se invalido).

Protezioni: solo 127.0.0.1 su porta effimera, token monouso nell'URL, nessun cookie (i cookie
non distinguono le porte): la chiave di sessione sta solo nei campi nascosti della pagina e ogni
azione è un POST che la richiede; controllo di Host e Origin, `state` + PKCE, CSP `default-src 'none'`
(nessun JavaScript), chiusura dopo 5 minuti senza richieste. Nessun segreto in log, argv, env.
"""
import hmac
import html
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field as dataclass_field
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from . import config, consent, validate
from .config import write_json_atomic, write_secret
from .errors import ConfigError, GatewayError
from .providers.base import Criteria
from .providers.imap_pec import ALLOWED_DRAFTS, ALLOWED_ENDPOINTS
from .service import ALL_TOOLS

IDLE_SECONDS = 300
FLOW_SECONDS = 300
MAX_FLOWS = 8
MAX_BODY = 8192
MAX_FIELD = 512
PROVIDER_LABEL = {"google": "Gmail (Google)", "microsoft": "Outlook / Hotmail (Microsoft)"}
PROVIDER_GUIDANCE = {
    "google": ("Requisiti app Google: client OAuth «App desktop» con Gmail API e stato "
               "«In production» (in Test i token scadono dopo 7 giorni)."),
    "microsoft": ("Requisiti app Microsoft: solo conti personali, client pubblico, redirect "
                  "http://localhost/oauth/callback, permessi Mail.ReadWrite e offline_access "
                  "(senza Mail.Send)."),
}
TOOL_LABEL = {
    "list_accounts": "Elenco caselle",
    "search_messages": "Cerca messaggi",
    "read_message": "Leggi messaggio",
    "list_attachments": "Elenco allegati",
    "save_attachment": "Salva allegato su disco",
    "create_draft": "Crea bozza (non invia mai)",
}
_SECRET_VALUE = re.compile(r"[\x21-\x7e]{1,%d}" % MAX_FIELD)
_SAFE_FORM_FIELDS = frozenset({"name", "address", "host", "drafts_folder"})
_SECRET_FIELDS = frozenset({"client_id", "client_secret", "password"})

_NAME_HINT = "Lettere minuscole a-z, numeri 0-9, _ o -, massimo 20 caratteri."
_NAME_TITLE = "Usa solo lettere minuscole a-z, numeri 0-9, _ o - (max 20 caratteri)."
_SECRET_HINT = "Caratteri ASCII stampabili senza spazi, massimo 512 caratteri."
_SECRET_TITLE = "Solo caratteri ASCII stampabili senza spazi (max 512 caratteri)."
_PASSWORD_HINT = "Caratteri stampabili, massimo 512 caratteri."
_PASSWORD_TITLE = "Caratteri stampabili (max 512 caratteri)."

CSS = """
*{box-sizing:border-box}
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,system-ui,sans-serif;margin:0;background:#f5f5f7;color:#1d1d1f}
main{max-width:760px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:24px;margin:0 0 4px;letter-spacing:-.02em} h2{font-size:17px;margin:0 0 10px;letter-spacing:-.01em}
p.sub{color:#6e6e73;font-size:13px;margin:0}
.header-row{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin:0 0 20px}
.header-actions{display:flex;gap:8px;flex-shrink:0}
.header-actions form{margin:0} .header-actions button{margin-top:0}
section{background:#fff;border-radius:12px;padding:18px 20px;margin:0 0 16px;box-shadow:0 1px 3px #0001;border:1px solid #0000000a}
label{display:block;font-size:13px;color:#6e6e73;margin:10px 0 3px}
input[type=text],input[type=email],input[type=password],select{width:100%;padding:8px 10px;font:inherit;
border:1px solid #d2d2d7;border-radius:8px;background:#fff;color:#1d1d1f}
button{font:inherit;font-size:13px;font-weight:500;padding:7px 14px;border:0;border-radius:8px;background:#007aff;color:#fff;cursor:pointer;margin-top:12px}
button.secondary{background:#e5e5ea;color:#1d1d1f} button.danger{background:#ff3b30;color:#fff}
.ok{color:#248a3d;font-weight:500}.warn{color:#b25000;font-weight:500}.err{color:#a80015;font-weight:500}
.flash{padding:12px 16px;border-radius:10px;margin:0 0 12px;background:#eef5ff;border:1px solid #cde0ff;color:#004085;font-size:13.5px;font-weight:500}
.flash.err{background:#fff0f1;border-color:#ffd2d5;color:#a80015}
.flash.err a{color:#8c0012;text-decoration:underline;font-weight:600}
.flash.err a:hover{color:#5e000c}
small.hint{display:block;color:#59595e;font-size:12px;margin:4px 0 0}
.field-err{color:#a80015;font-size:12.5px;font-weight:500;margin:4px 0 0}
input[aria-invalid="true"],select[aria-invalid="true"]{border-color:#c81e1e;box-shadow:0 0 0 1px #c81e1e}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
padding:12px 0;border-top:1px solid #e5e5ea} .row:first-of-type{border-top:0} small{color:#6e6e73}
.row>div{flex:1 1 200px;min-width:0;overflow-wrap:anywhere} .row>form{flex-shrink:0;max-width:100%}
.row>.row-actions{flex:0 1 auto;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.row-actions form{margin:0;display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap}
.row-actions button{margin-top:0}
.inline-check{display:inline-flex;align-items:center;gap:5px;margin:0;font-size:13px;color:#6e6e73;cursor:pointer}
.reconnect-pec{display:inline-block}
.reconnect-pec summary{list-style:none;display:inline-block;padding:7px 14px;border-radius:8px;background:#007aff;color:#fff;font-size:13px;font-weight:500;cursor:pointer}
.reconnect-pec summary::-webkit-details-marker{display:none}
.reconnect-pec[open]{width:100%;margin-top:8px;padding:10px 12px;background:#f5f5f7;border:1px solid #e5e5ea;border-radius:8px}
.reconnect-pec[open] summary{margin-bottom:8px;background:#e5e5ea;color:#1d1d1f}
.reconnect-pec form{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.reconnect-pec input[type=password]{width:auto;min-width:180px;flex:1}
.tools label{display:flex;gap:8px;align-items:center;color:inherit;font-size:14px;margin:6px 0}
.status-main{max-width:560px;margin:48px auto;padding:0 16px}
.status-card{background:#fff;border-radius:12px;padding:24px;box-shadow:0 1px 3px #0001;border:1px solid #e5e5ea}
.status-card.ok{border-top:4px solid #248a3d}
.status-card.err{border-top:4px solid #ff3b30}
.status-card h1{font-size:20px;margin:0 0 10px}
.status-card p{margin:0 0 10px}
.status-card .hint{color:#6e6e73;font-size:13px;margin:14px 0 0}
.remove-form{display:flex;flex-direction:column;align-items:flex-end;gap:6px;margin-left:auto;max-width:100%}
.remove-form label{margin:0} .remove-form button{margin-top:0}
label.check{display:inline-flex;align-items:center;gap:6px;cursor:pointer}
fieldset{border:0;margin:0;padding:0} legend{padding:0;margin:0 0 8px} legend h2{margin:0}
.tools label{display:flex;gap:8px;align-items:center;color:inherit;font-size:15px;margin:6px 0}
.steps{display:flex;flex-wrap:wrap;gap:12px 24px;margin:12px 0 10px}
.step{display:flex;align-items:center;gap:8px;font-size:13.5px;font-weight:500;color:#1d1d1f}
.step.muted{font-weight:400;color:#6e6e73}
.badge{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:999px;
font-size:12px;font-weight:600;flex-shrink:0;background:#e5e5ea;color:#48484a}
.badge.active{background:#006ee6;color:#fff}
div.hint{background:#f0f7ff;border-left:4px solid #006ee6;border-radius:8px;padding:10px 14px;margin:10px 0 12px;
color:#1e3a5f;font-size:13px}
div.hint ul{margin:0;padding-left:18px}div.hint li{margin:3px 0}
details summary{cursor:pointer;font-size:13.5px;font-weight:500;color:#1d1d1f;margin:8px 0 6px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
"""


@dataclass
class FormState:
    errors: dict[str, str] = dataclass_field(default_factory=dict)
    values: dict[str, str] = dataclass_field(default_factory=dict)


def render_flash(kind: str, text: str, links: list[tuple[str, str]] | None = None) -> str:
    """Rende un banner di stato/avviso con semantica ARIA live region."""
    e = html.escape
    if kind == "err":
        cls, role, live = "flash err", "alert", "assertive"
    else:
        cls, role, live = "flash", "status", "polite"
    if links:
        items = " · ".join(f"<a href='#{e(fid)}'>{e(msg)}</a>" for fid, msg in links)
        content = f"Controlla i campi evidenziati: {items}"
    else:
        content = e(text)
    return f"<div class='{cls}' role='{role}' aria-live='{live}'>{content}</div>"


def _field_aria_and_notes(field_id: str, hint: str | None, error: str | None) -> tuple[str, str]:
    e = html.escape
    fid = e(field_id)
    described_by = []
    if hint:
        described_by.append(f"{field_id}-hint")
    if error:
        described_by.append(f"{field_id}-err")
    aria = ""
    if error:
        aria += " aria-invalid='true'"
    if described_by:
        aria += f" aria-describedby='{e(' '.join(described_by))}'"
    notes = ""
    if hint:
        notes += f"<small id='{fid}-hint' class='hint'>{e(hint)}</small>"
    if error:
        notes += f"<p id='{fid}-err' class='field-err'>{e(error)}</p>"
    return aria, notes


def render_field(field_id: str, label_text: str, name: str, *, kind: str = "text",
                 value: str | None = None, hint: str | None = None,
                 error: str | None = None, attrs: str = "") -> str:
    """Rende un input con label esplicita, hint preventivo, errore inline e binding ARIA."""
    e = html.escape
    fid = e(field_id)
    val_attr = ""
    if kind != "password" and name not in _SECRET_FIELDS and value:
        val_attr = f" value='{e(value)}'"
    aria, notes = _field_aria_and_notes(field_id, hint, error)
    return (f"<label for='{fid}'>{e(label_text)}</label>"
            f"<input id='{fid}' type='{e(kind)}' name='{e(name)}'{val_attr}{aria}{attrs}>"
            f"{notes}")


def render_select_field(field_id: str, label_text: str, name: str, options: list[str], *,
                        selected: str | None = None, hint: str | None = None,
                        error: str | None = None) -> str:
    """Rende una select con label esplicita, selezione preservata ed errore inline."""
    e = html.escape
    fid = e(field_id)
    aria, notes = _field_aria_and_notes(field_id, hint, error)
    opts = "".join(
        f"<option{' selected' if opt == selected else ''}>{e(opt)}</option>"
        for opt in options
    )
    return f"<label for='{fid}'>{e(label_text)}</label><select id='{fid}' name='{e(name)}'{aria}>{opts}</select>{notes}"


def render_checkbox_field(field_id: str, label_text: str, name: str, *, value: str = "yes",
                          cls: str = "check", hint: str | None = None,
                          error: str | None = None, attrs: str = "", suffix: str = "") -> str:
    """Rende una checkbox con label esplicita e binding ARIA per eventuali errori."""
    e = html.escape
    fid = e(field_id)
    cls_attr = f" class='{e(cls)}'" if cls else ""
    aria, notes = _field_aria_and_notes(field_id, hint, error)
    return (f"<label{cls_attr} for='{fid}'><input id='{fid}' type='checkbox' "
            f"name='{e(name)}' value='{e(value)}'{aria}{attrs}> {e(label_text)}{suffix}</label>"
            f"{notes}")


def _status_page(title: str, messages, *, kind: str = "err", hint: str | None = None) -> str:
    """Pagina di stato autonoma (errori, /quit, callback OAuth): senza CSRF né moduli."""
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


def secret_exists(directory: str, name: str) -> bool:
    try:
        info = os.lstat(os.path.join(directory, validate.account_id(name)))
    except (OSError, GatewayError):
        return False
    return stat.S_ISREG(info.st_mode)


def remove_secret(directory: str, name: str) -> None:
    try:
        os.unlink(os.path.join(directory, validate.account_id(name)))
    except FileNotFoundError:
        pass


def signal_service(state_dir: str) -> bool:
    """SIGHUP al servizio (stesso utente). Il pid è verificato: deve essere un launch.py altrui."""
    try:
        with open(os.path.join(state_dir, config.PID_NAME), encoding="ascii") as handle:
            pid = int(handle.read(16).strip())
        if pid <= 1 or pid == os.getpid():
            return False
        command = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "command="], capture_output=True,
                                 text=True, timeout=5, check=False).stdout
        if "launch.py" not in command:
            return False
        os.kill(pid, signal.SIGHUP)
        return True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


class Flow:
    def __init__(self, provider, name, address, tenant, verifier, redirect_uri, now):
        self.provider, self.name, self.address, self.tenant = provider, name, address, tenant
        self.verifier, self.redirect_uri, self.created = verifier, redirect_uri, now


class SetupApp:
    def __init__(self, config_path: str, *, clock=time.monotonic, reload_service=signal_service,
                 google_kwargs=None, microsoft_kwargs=None, revoke_kwargs=None, pec_check=None,
                 idle_seconds=IDLE_SECONDS, root_check=None):
        self.config_path = config_path
        self.root_check = root_check or (lambda path: config.require_root_owned(path))
        self.clock, self.idle_seconds = clock, idle_seconds
        self.reload_service = reload_service
        self.google_kwargs = google_kwargs or {}
        self.microsoft_kwargs = microsoft_kwargs or {}
        self.revoke_kwargs = revoke_kwargs or {}
        self.pec_check = pec_check or self._pec_check
        self.token = secrets.token_urlsafe(32)
        self.opened = False                    # il token dell'URL vale una volta sola
        self.csrf = secrets.token_urlsafe(32)  # chiave di sessione: mai in URL o cookie
        self.flows: dict[str, Flow] = {}
        self.flash: list[tuple[str, str]] = []
        self._flash_links: dict[int, list[tuple[str, str]]] = {}
        self.form_states: dict[str, FormState] = {}
        self.last_activity = clock()
        self.done = False
        self.port = 0
        # Il servizio (app) lo mette a True: senza l'indirizzo confermato dal provider non si salva.
        self.require_identity = False

    # ---- configurazione (sola lettura di root + file di stato del servizio) ----
    def raw(self) -> dict:
        self.root_check(self.config_path)
        with open(self.config_path, encoding="utf-8") as handle:
            raw = json.load(handle)
        if not isinstance(raw.get("accounts_file"), str) or not os.path.isabs(raw["accounts_file"]):
            raise ConfigError("config.json senza accounts_file: esegui prima l'aggiornamento (upgrade.sh)")
        config.require_secrets_dir(raw["secrets_dir"])
        return raw

    def ctx(self):
        raw = self.raw()
        accounts_file = raw["accounts_file"]
        return (raw, raw["secrets_dir"], accounts_file, os.path.dirname(accounts_file),
                config.check_providers(raw.get("providers")))

    def reload(self, state_dir) -> str:
        return ("Servizio aggiornato." if self.reload_service(state_dir)
                else "Salvato, ma il servizio non ha risposto: riavvialo (launchctl kickstart -k system/it.mailgw).")

    def say(self, text: str, kind: str = "ok", *, links: list[tuple[str, str]] | None = None) -> None:
        if not self.flash:
            self._flash_links = {}
        idx = len(self.flash)
        self.flash.append((kind, text))
        if links:
            self._flash_links[idx] = list(links)

    def _fail_form(self, form_id: str, field_errors: dict[str, str],
                   field_ids: dict[str, str], values: dict[str, str] | None = None) -> None:
        safe_values = {k: v for k, v in (values or {}).items() if k in _SAFE_FORM_FIELDS}
        self.form_states[form_id] = FormState(errors=dict(field_errors), values=safe_values)
        links = [(field_ids[name], msg) for name, msg in field_errors.items() if name in field_ids]
        summary = " ".join(field_errors.values())
        self.say(summary, "err", links=links)

    # ---- azioni ----
    def save_provider(self, form):
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        key = form.get("provider")
        if key not in providers:
            return self.say("Provider non abilitato in config.json.", "err")
        app = providers[key]
        needs_secret = "client_secret_name" in app
        configured = secret_exists(secrets_dir, app["client_id_name"])
        client_id = form.get("client_id", "")
        client_secret = form.get("client_secret", "")
        errors: dict[str, str] = {}
        if not _SECRET_VALUE.fullmatch(client_id):
            errors["client_id"] = "ID client non valido: usa solo caratteri ASCII stampabili senza spazi (max 512)."
        if needs_secret and not _SECRET_VALUE.fullmatch(client_secret):
            errors["client_secret"] = "Client secret non valido: usa solo caratteri ASCII stampabili senza spazi (max 512)."
        if configured and form.get("replace") != "yes":
            errors["replace"] = ("App già configurata: spunta «sostituisci» (i token già emessi con la "
                                 "vecchia app smettono di funzionare).")
        if errors:
            field_ids = {
                "client_id": f"provider-{key}-client-id",
                "client_secret": f"provider-{key}-client-secret",
                "replace": f"provider-{key}-replace",
            }
            return self._fail_form(f"provider:{key}", errors, field_ids)
        write_secret(secrets_dir, app["client_id_name"], client_id)
        if needs_secret:
            write_secret(secrets_dir, app["client_secret_name"], client_secret)
        self.say(f"App {PROVIDER_LABEL[key]} salvata (valori non più visibili).")

    def start_oauth(self, form):
        """Restituisce l'URL del provider verso cui reindirizzare il browser, oppure None."""
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        key, name = form.get("provider"), form.get("name", "")
        if key not in providers:
            return self.say("Provider non abilitato in config.json.", "err")
        raw_address = form.get("address", "").strip()
        address = raw_address.lower()
        existing = config.load_accounts_file(accounts_file)
        kind = "gmail" if key == "google" else "outlook"
        errors: dict[str, str] = {}
        if not consent.NAME.fullmatch(name):
            errors["name"] = "Nome non valido (a-z 0-9 _ -, max 20)."
        elif name in raw.get("accounts", {}) or (name in existing and existing[name]["type"] != kind):
            errors["name"] = "Nome già usato da un'altra casella."
        if address and not validate.ADDRESS.fullmatch(address):
            errors["address"] = "Indirizzo non valido."
        if errors:
            field_ids = {
                "name": f"oauth-{key}-name",
                "address": f"oauth-{key}-address",
            }
            return self._fail_form(f"oauth:{key}", errors, field_ids,
                                   values={"name": name, "address": raw_address})
        app = providers[key]
        try:
            client_id = config.file_secret(secrets_dir, app["client_id_name"])()
        except GatewayError:
            return self.say(f"Prima configura l'app {PROVIDER_LABEL[key]} (una sola volta).", "err")
        tenant = form.get("tenant") or app.get("tenant") or "consumers"
        # Solo conti personali: per quelli aziendali il campo email del login non è garantito.
        if key == "microsoft" and tenant != "consumers":
            return self.say("Sono ammessi solo i conti Microsoft personali (Hotmail / Outlook.com).",
                            "err")
        now = self.clock()
        self.flows = {s: f for s, f in self.flows.items() if now - f.created < FLOW_SECONDS}
        if len(self.flows) >= MAX_FLOWS:
            return self.say("Troppi accessi in sospeso: riprova tra qualche minuto.", "err")
        verifier, challenge = consent.pkce_pair()
        state = secrets.token_urlsafe(24)
        host = "127.0.0.1" if key == "google" else "localhost"   # Microsoft ammette solo "localhost"
        redirect = f"http://{host}:{self.port}/oauth/callback"
        self.flows[state] = Flow(key, name, address, tenant, verifier, redirect, now)
        if key == "google":
            return consent.google_auth_url(client_id, redirect, state, challenge, address)
        return consent.microsoft_auth_url(client_id, redirect, state, challenge, tenant, address)

    def finish_oauth(self, query: dict) -> bool:
        flow = self.flows.pop(query.get("state", ""), None)
        if flow is None or self.clock() - flow.created >= FLOW_SECONDS:
            self.say("Accesso scaduto o non riconosciuto: ricomincia.", "err")
            return False
        if "error" in query or not query.get("code"):
            self.say("Consenso negato o incompleto.", "err")
            return False
        try:
            raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
            app = providers[flow.provider]
            client_id = config.file_secret(secrets_dir, app["client_id_name"])()
            client_secret = (config.file_secret(secrets_dir, app["client_secret_name"])()
                             if "client_secret_name" in app else None)
            if flow.provider == "google":
                token, found = consent.exchange_google(
                    query["code"], flow.verifier, flow.redirect_uri, client_id, client_secret,
                    **self.google_kwargs)
            else:
                token, found = consent.exchange_microsoft(
                    query["code"], flow.verifier, flow.redirect_uri, client_id, client_secret,
                    flow.tenant, **self.microsoft_kwargs)
        except consent.ConsentError as exc:
            self.say(str(exc), "err")
            return False
        except (GatewayError, ConfigError, OSError, KeyError):
            self.say("Configurazione non leggibile: il provider è configurato?", "err")
            return False
        if self.require_identity and not found:
            self.say("Il provider non ha confermato l'indirizzo: nulla salvato.", "err")
            return False
        address = found or flow.address
        if not address:
            self.say("Il provider non ha comunicato l'indirizzo: indicalo nel modulo.", "err")
            return False
        if flow.address and found and found != flow.address:
            self.say(f"Hai fatto il login con {found}, non con {flow.address}: nulla salvato.", "err")
            return False
        if not validate.ADDRESS.fullmatch(address):
            self.say("Indirizzo non valido.", "err")
            return False
        kind = "gmail" if flow.provider == "google" else "outlook"
        item = {"type": kind, "address": address, "refresh_token_name": f"{flow.name}-refresh"}
        if kind == "outlook":
            item["tenant"] = flow.tenant
        return self.commit_account(flow.name, item, token, secrets_dir, accounts_file, state_dir)

    def commit_account(self, name, item, secret_value, secrets_dir, accounts_file, state_dir) -> bool:
        with config.secrets_lock(secrets_dir):
            secret_name = item.get("refresh_token_name") or item["secret_name"]
            had_secret = secret_exists(secrets_dir, secret_name)
            old_secret = None
            accounts = config.load_accounts_file(accounts_file)
            previous = dict(accounts)
            try:
                if had_secret:
                    old_secret = config.file_secret(secrets_dir, secret_name)()
                write_secret(secrets_dir, secret_name, secret_value)
                accounts[name] = item
                config.check_account_item(name, item, strict=True)
                write_json_atomic(accounts_file, {"accounts": accounts})
                config.load_accounts_file(accounts_file)
            except (OSError, ConfigError, GatewayError):
                try:     # niente a metà: si torna a com'era
                    write_json_atomic(accounts_file, {"accounts": previous})
                    if old_secret is not None:
                        write_secret(secrets_dir, secret_name, old_secret)
                    elif not had_secret:
                        remove_secret(secrets_dir, secret_name)
                except (OSError, GatewayError):
                    pass
                self.say("Salvataggio non riuscito: nulla è stato cambiato.", "err")
                return False
        self.say(f"Casella {name} ({item['address']}) collegata. " + self.reload(state_dir))
        return True

    def add_pec(self, form):
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        name, address = form.get("name", ""), form.get("address", "").strip()
        host, drafts = form.get("host", ""), form.get("drafts_folder", "")
        password = form.get("password", "")
        existing = config.load_accounts_file(accounts_file)
        errors: dict[str, str] = {}
        if not consent.NAME.fullmatch(name):
            errors["name"] = "Nome non valido (a-z 0-9 _ -, max 20)."
        elif name in raw.get("accounts", {}) or (name in existing and existing[name]["type"] != "pec"):
            errors["name"] = "Nome già usato da un'altra casella."
        if not validate.ADDRESS.fullmatch(address):
            errors["address"] = "Indirizzo PEC non valido."
        if (host, 993) not in ALLOWED_ENDPOINTS:
            errors["host"] = "Server PEC non ammesso."
        if drafts not in ALLOWED_DRAFTS:
            errors["drafts_folder"] = "Cartella bozze non ammessa."
        if not password or len(password) > MAX_FIELD or not password.isprintable():
            errors["password"] = "Password non valida (caratteri stampabili, max 512)."
        if errors:
            field_ids = {
                "name": "pec-name",
                "address": "pec-address",
                "host": "pec-host",
                "drafts_folder": "pec-drafts-folder",
                "password": "pec-password",
            }
            return self._fail_form("pec", errors, field_ids, values={
                "name": name, "address": address, "host": host, "drafts_folder": drafts,
            })
        item = {"type": "pec", "address": address, "host": host, "port": 993,
                "drafts_folder": drafts, "secret_name": f"{name}-pec"}
        # La password si prova (sola lettura) PRIMA di collegare la casella.
        probe = f"probe-{secrets.token_hex(6)}"
        err_code = None
        try:
            write_secret(secrets_dir, probe, password)
            result = self.pec_check(item, secrets_dir, probe)
        except GatewayError as exc:
            err_code = exc.code
            result = False
        except OSError:
            err_code = "UNKNOWN"
            result = False
        finally:
            remove_secret(secrets_dir, probe)
        if err_code is None and result is not True:
            err_code = result if isinstance(result, str) else "UNKNOWN"
        if err_code is not None:
            if err_code == "AUTH_REQUIRED":
                return self.say("PEC: credenziali non valide. Controlla indirizzo e password. Nulla salvato.", "err")
            if err_code == "PROVIDER_UNAVAILABLE":
                return self.say("PEC: server IMAP non raggiungibile o connessione TLS fallita. Riprova tra poco. Nulla salvato.", "err")
            return self.say("PEC: login non riuscito o server non raggiungibile. Nulla salvato.", "err")
        self.commit_account(name, item, password, secrets_dir, accounts_file, state_dir)

    @staticmethod
    def _pec_check(item, secrets_dir, probe) -> bool | str:
        provider = None
        try:
            provider = config.build_account("probe", {**item, "secret_name": probe}, secrets_dir)
            provider.search(Criteria(folder="inbox"), 1, None)
            return True
        except GatewayError as exc:
            return exc.code if exc.code in ("AUTH_REQUIRED", "PROVIDER_UNAVAILABLE") else False
        except Exception:
            return False
        finally:
            if provider is not None and hasattr(provider, "close"):
                provider.close()

    def remove_account(self, form):
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        name = form.get("name", "")
        accounts = config.load_accounts_file(accounts_file)
        item = accounts.get(name)
        if item is None:
            return self.say("Spunta la conferma per scollegare (solo caselle di questa app).", "err")
        if form.get("confirm") != "yes":
            return self._fail_form(
                f"remove:{name}",
                {"confirm": f"Spunta la conferma per scollegare {name}."},
                {"confirm": f"remove-{name}-confirm"},
            )
        secret_name = item.get("refresh_token_name") or item["secret_name"]
        note = ""
        if item["type"] == "gmail":
            try:
                token = config.file_secret(secrets_dir, secret_name)()
                note = (" Accesso revocato presso Google." if consent.revoke_google(token, **self.revoke_kwargs)
                        else " Revoca presso Google non riuscita: toglila da myaccount.google.com/permissions.")
            except GatewayError:
                pass
        elif item["type"] == "outlook":
            note = " Revoca l'app anche da account.microsoft.com/privacy/app-access."
        with config.secrets_lock(secrets_dir):
            accounts = config.load_accounts_file(accounts_file)
            accounts.pop(name, None)
            write_json_atomic(accounts_file, {"accounts": accounts})
            remove_secret(secrets_dir, secret_name)
        self.say(f"Casella {name} scollegata." + note + " " + self.reload(state_dir))

    def save_tools(self, form_lists):
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        ceiling = config.parse_enabled_tools(raw.get("enabled_tools"))
        chosen = [t for t in ALL_TOOLS if t in set(form_lists.get("tool", [])) and t in ceiling]
        write_json_atomic(os.path.join(state_dir, config.SETTINGS_NAME), {"enabled_tools": chosen})
        self.say(f"Strumenti attivi: {len(chosen)} su {len(ALL_TOOLS)}. " + self.reload(state_dir))

    # ---- pagina ----
    def page(self) -> str:
        raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
        e = html.escape
        flashes, self.flash = self.flash, []
        flash_links, self._flash_links = self._flash_links, {}
        form_states, self.form_states = self.form_states, {}

        def form(action, body, button, cls="", attrs="", autocomplete="off"):
            ac = f" autocomplete='{e(autocomplete)}'" if autocomplete else ""
            return (f"<form method='post' action='{action}'{ac}{attrs}>"
                    f"<input type='hidden' name='csrf' value='{e(self.csrf)}'>{body}"
                    f"<button class='{cls}'>{e(button)}</button></form>")

        def remove_form(name):
            state = form_states.get(f"remove:{name}")
            err = state.errors.get("confirm") if state else None
            body = (f"<input type='hidden' name='name' value='{e(name)}'>"
                    + render_checkbox_field(f"remove-{name}-confirm", f"Conferma per {name}", "confirm",
                                            error=err))
            return form("/account/remove", body, f"Scollega {name}", "danger", " class='remove-form'")

        def checkbox_fieldset(legend, boxes, heading=False):
            title = f"<h2>{e(legend)}</h2>" if heading else e(legend)
            return f"<fieldset><legend>{title}</legend>{boxes}</fieldset>"

        out = ["<!doctype html><html lang='it'><meta charset='utf-8'><title>Configura Mail Gateway</title>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'>"
               "<link rel='stylesheet' href='/style.css'><main>"
               "<header class='header-row'><div class='header-text'>"
               "<h1>Configura Mail Gateway</h1><p class='sub'>Pagina locale, si chiude da sola dopo "
               "5 minuti di inattività.</p></div><div class='header-actions'>"
               + form("/refresh", "", "Aggiorna", "secondary")
               + form("/quit", "", "Chiudi", "secondary")
               + "</div></header>"]
        for idx, (kind, text) in enumerate(flashes):
            out.append(render_flash(kind, text, flash_links.get(idx)))

        # Caselle
        accounts = config.load_accounts_file(accounts_file)
        if not accounts and not raw.get("accounts"):
            any_provider = any(secret_exists(secrets_dir, app["client_id_name"]) for app in providers.values())
            s1_cls = " muted" if any_provider else ""
            b1_cls = "" if any_provider else " active"
            s2_cls = "" if any_provider else " muted"
            b2_cls = " active" if any_provider else ""
            out.append(
                "<section><h2>Primo avvio: collega la tua prima casella</h2>"
                "<div class='steps'>"
                f"<div class='step{s1_cls}'><span class='badge{b1_cls}'>1</span>"
                "<span>1. Configura l'app del provider (una sola volta)</span></div>"
                f"<div class='step{s2_cls}'><span class='badge{b2_cls}'>2</span>"
                "<span>2. Accedi per collegare la casella</span></div>"
                "</div>"
                "<p><small>Nessuna casella collegata. Inizia da Gmail, Outlook o PEC qui sotto.</small></p>"
                "</section>"
            )
        else:
            out.append("<section><h2>Caselle collegate</h2>")
            for name, item in sorted({**raw.get("accounts", {}), **accounts}.items()):
                managed = name in accounts
                sname = item.get("refresh_token_name") or item.get("secret_name") or ""
                ok = secret_exists(secrets_dir, sname) if managed else True
                state = "<span class='ok'>collegata</span>" if ok else "<span class='warn'>token mancante</span>"
                label = {"gmail": "Gmail", "outlook": "Outlook", "pec": "PEC"}.get(item.get("type"), "?")
                row = (f"<div class='row'><div><b>{e(name)}</b> · {e(label)} · {e(str(item.get('address', '')))}"
                       f"<br>{state if managed else '<small>gestita da root (config.json)</small>'}</div>")
                if managed:
                    actions = []
                    if not ok:
                        acc_type = item.get("type")
                        if acc_type in ("gmail", "outlook"):
                            pkey = "google" if acc_type == "gmail" else "microsoft"
                            if pkey in providers and secret_exists(secrets_dir, providers[pkey]["client_id_name"]):
                                hidden = (f"<input type='hidden' name='provider' value='{pkey}'>"
                                          f"<input type='hidden' name='name' value='{e(name)}'>"
                                          f"<input type='hidden' name='address' value='{e(str(item.get('address', '')))}'>")
                                if acc_type == "outlook" and item.get("tenant"):
                                    hidden += f"<input type='hidden' name='tenant' value='{e(str(item['tenant']))}'>"
                                actions.append(form("/account/oauth-start", hidden, "Ricollega", "",
                                                    attrs=" target='_blank' rel='noopener'"))
                        elif acc_type == "pec":
                            pec_hidden = (f"<input type='hidden' name='name' value='{e(name)}'>"
                                          f"<input type='hidden' name='address' value='{e(str(item.get('address', '')))}'>"
                                          f"<input type='hidden' name='host' value='{e(str(item.get('host', '')))}'>"
                                          f"<input type='hidden' name='drafts_folder' value='{e(str(item.get('drafts_folder', '')))}'>"
                                          "<input type='password' name='password' placeholder='Password PEC' "
                                          "aria-label='Password PEC' maxlength='512' required>")
                            actions.append("<details class='reconnect-pec'><summary>Ricollega</summary>"
                                           + form("/account/pec", pec_hidden, "Prova e ricollega")
                                           + "</details>")
                    actions.append(remove_form(name))
                    row += f"<div class='row-actions'>{''.join(actions)}</div>"
                out.append(row + "</div>")
            out.append("</section>")

        # App provider + nuova casella OAuth
        provider_hints = {
            "google": (
                "<div class='hint'><ul>"
                "<li>Tipo client OAuth: App desktop (con Gmail API attiva)</li>"
                "<li>Stato pubblicazione: In production (in Test i token scadono dopo 7 giorni)</li>"
                "<li>Permessi richiesti al login: sola lettura e creazione bozze (nessun invio)</li>"
                "</ul></div>"
            ),
            "microsoft": (
                "<div class='hint'><ul>"
                "<li>Solo conti Microsoft personali: client pubblico con redirect "
                "<code>http&#58;//localhost/oauth/callback</code></li>"
                "<li>Permessi: <code>Mail.ReadWrite</code> e <code>offline_access</code> (senza <code>Mail.Send</code>)</li>"
                "</ul></div>"
            ),
        }
        provider_placeholders = {
            "google": "1234567890-abc.apps.googleusercontent.com",
            "microsoft": "00000000-0000-0000-0000-000000000000",
        }
        for key, label in PROVIDER_LABEL.items():
            if key not in providers:
                continue
            app = providers[key]
            configured = secret_exists(secrets_dir, app["client_id_name"])
            out.append(f"<section><h2>{e(label)}</h2>")
            if key in PROVIDER_GUIDANCE:
                out.append(f"<p><small>{e(PROVIDER_GUIDANCE[key])}</small></p>")
            if configured:
                out.append("<p class='ok'>App configurata. Per aggiungere una casella basta il login.</p>")
                tenant = ""
                if key == "microsoft":
                    tenant = "<p>Solo conti personali (Hotmail / Outlook.com).</p>"
                oauth_state = form_states.get(f"oauth:{key}") or FormState()
                out.append(form(
                    "/account/oauth-start",
                    f"<input type='hidden' name='provider' value='{e(key)}'>"
                    + render_field(
                        f"oauth-{key}-name", "Nome breve (es. gmail1)", "name",
                        value=oauth_state.values.get("name"),
                        hint=_NAME_HINT,
                        error=oauth_state.errors.get("name"),
                        attrs=f" maxlength='20' pattern='[a-z0-9_-]{{1,20}}' title='{e(_NAME_TITLE)}' required",
                    )
                    + render_field(
                        f"oauth-{key}-address", "Indirizzo (facoltativo: si legge dal login)",
                        "address", kind="email",
                        value=oauth_state.values.get("address"),
                        error=oauth_state.errors.get("address"),
                        attrs=" autocomplete='email' maxlength='254'",
                    )
                    + tenant,
                    f"Accedi con {'Google' if key == 'google' else 'Microsoft'}",
                    # Il login si apre a parte: questa scheda resta quella autorizzata.
                    attrs=" target='_blank' rel='noopener'",
                    autocomplete="on"))
            else:
                out.append("<p class='warn'>Da configurare una prima volta (poi non serve più).</p>")
            provider_state = form_states.get(f"provider:{key}") or FormState()
            extra = "" if "client_secret_name" not in app else render_field(
                f"provider-{key}-client-secret", "Client secret", "client_secret",
                kind="password",
                hint=_SECRET_HINT,
                error=provider_state.errors.get("client_secret"),
                attrs=f" maxlength='512' title='{e(_SECRET_TITLE)}' required",
            )
            replace = (render_checkbox_field(
                f"provider-{key}-replace", f"Sostituisci l'app esistente ({label})", "replace",
                error=provider_state.errors.get("replace"))
                if configured else "")
            summary = "Sostituisci app" if configured else "Configura app"
            hint = "" if configured else provider_hints.get(key, "")
            placeholder = e(provider_placeholders.get(key, ""))
            details_open = "open" if (not configured or provider_state.errors) else ""
            out.append(f"<details {details_open}><summary>{summary}</summary>" + hint +
                       form("/provider/save",
                            f"<input type='hidden' name='provider' value='{e(key)}'>"
                            + render_field(
                                f"provider-{key}-client-id", "ID client / ID applicazione",
                                "client_id",
                                hint=_SECRET_HINT,
                                error=provider_state.errors.get("client_id"),
                                attrs=f" maxlength='512' spellcheck='false' placeholder='{placeholder}' title='{e(_SECRET_TITLE)}' required",
                            )
                            + extra + replace, "Salva app")
                       + "</details></section>")

        # PEC
        pec_state = form_states.get("pec") or FormState()
        hosts = [h for h, _ in sorted(ALLOWED_ENDPOINTS)]
        folders = sorted(ALLOWED_DRAFTS)
        out.append("<section><h2>PEC (IMAP)</h2>" + form(
            "/account/pec",
            render_field(
                "pec-name", "Nome breve (es. pec1)", "name",
                value=pec_state.values.get("name"),
                hint=_NAME_HINT,
                error=pec_state.errors.get("name"),
                attrs=f" maxlength='20' pattern='[a-z0-9_-]{{1,20}}' title='{e(_NAME_TITLE)}' required",
            )
            + render_field(
                "pec-address", "Indirizzo PEC", "address", kind="email",
                value=pec_state.values.get("address"),
                error=pec_state.errors.get("address"),
                attrs=" autocomplete='email' maxlength='254' required",
            )
            + render_select_field(
                "pec-host", "Server", "host", hosts,
                selected=pec_state.values.get("host"),
                error=pec_state.errors.get("host"),
            )
            + render_select_field(
                "pec-drafts-folder", "Cartella bozze", "drafts_folder", folders,
                selected=pec_state.values.get("drafts_folder"),
                error=pec_state.errors.get("drafts_folder"),
            )
            + render_field(
                "pec-password", "Password", "password", kind="password",
                hint=_PASSWORD_HINT,
                error=pec_state.errors.get("password"),
                attrs=f" autocomplete='current-password' maxlength='512' title='{e(_PASSWORD_TITLE)}' required",
            ),
            "Prova e collega", autocomplete="on") + "</section>")

        # Strumenti
        ceiling = config.parse_enabled_tools(raw.get("enabled_tools"))
        settings = config.load_settings(accounts_file)
        active = config.effective_tools(ceiling, settings)
        boxes = []
        for tool in ALL_TOOLS:
            locked = tool not in ceiling
            attrs = f"{' checked' if tool in active else ''}{' disabled' if locked else ''}"
            suffix = " <small>(bloccato da root)</small>" if locked else ""
            boxes.append(render_checkbox_field(f"tool-{tool}", TOOL_LABEL[tool], "tool",
                                               value=tool, cls="", attrs=attrs, suffix=suffix))
        out.append("<section class='tools'>" + form(
            "/tools/save", checkbox_fieldset("Strumenti attivi per i bot", "".join(boxes), heading=True),
            "Salva strumenti") +
            "<p><small>Spegnere create_draft e save_attachment = sola lettura pura. Vale dalla "
            "richiesta successiva.</small></p></section></main></html>")
        return "".join(out)

    def expired(self) -> bool:
        return self.done or self.clock() - self.last_activity > self.idle_seconds


class Handler(BaseHTTPRequestHandler):
    server_version = "mailgw-setup"
    sys_version = ""
    timeout = 10
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):    # niente log delle richieste: l'URL del callback contiene il codice
        pass

    @property
    def app(self) -> SetupApp:
        return self.server.app

    # ---- risposte ----
    def send_page(self, status, body: str, content_type="text/html; charset=utf-8", location=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; form-action 'self' "
                         # La catena di redirect dopo il POST rientra in form-action (Chrome): Microsoft
                         # passa da login.live.com e torna su "localhost".
                         f"https://accounts.google.com https://login.microsoftonline.com "
                         f"https://login.live.com http://localhost:{self.app.port}; "
                         "frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # NON "no-referrer": il browser manderebbe "Origin: null" sui POST e ogni modulo sarebbe
        # rifiutato. "same-origin" non fa uscire nulla verso i provider.
        self.send_header("Referrer-Policy", "same-origin")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location):
        self.send_page(303, "", location=location)

    def show_app(self):
        """La pagina contiene la chiave di sessione: solo in risposta a token o POST autorizzato."""
        try:
            self.send_page(200, self.app.page())
        except (ConfigError, GatewayError, OSError, ValueError):
            self.send_page(500, _status_page(
                "Errore di configurazione",
                "Configurazione non leggibile (vedi /var/log/mailgw.log).",
                kind="err",
            ))

    def deny(self, status=403, text="Accesso negato.", title=None, hint=None):
        self.send_page(status, _status_page(title or "Accesso negato", text, kind="err", hint=hint))

    # ---- controlli ----
    def host_ok(self) -> bool:
        return self.headers.get("Host") in (f"127.0.0.1:{self.app.port}", f"localhost:{self.app.port}")

    def origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        return origin in (f"http://127.0.0.1:{self.app.port}", f"http://localhost:{self.app.port}")

    # ---- GET ----
    def do_GET(self):
        app = self.app
        if not self.host_ok():
            return self.deny(421, "Host non valido.")
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query, max_num_fields=20).items()}
        if parts.path == "/style.css":
            return self.send_page(200, CSS, "text/css; charset=utf-8")
        if parts.path == "/oauth/callback":
            # Raggiunto da un redirect del provider: protetto da state + PKCE. La risposta NON contiene
            # la chiave di sessione, quindi chi chiama questo indirizzo non ottiene la pagina.
            if query.get("state") not in app.flows:
                return self.deny(400, "Accesso scaduto o non riconosciuto: ricomincia dalla pagina.",
                                 title="Accesso non riconosciuto")
            app.last_activity = app.clock()
            before = len(app.flash)
            ok = app.finish_oauth(query)
            messages = [text for _, text in app.flash[before:]]
            if not messages:
                messages = ["Casella collegata."] if ok else ["Collegamento non riuscito."]
            return self.send_page(
                200 if ok else 400,
                _status_page(
                    "Casella collegata" if ok else "Collegamento non riuscito",
                    messages,
                    kind="ok" if ok else "err",
                    hint="Chiudi questa scheda, torna a quella precedente e premi «Aggiorna» in alto.",
                ),
            )
        if (parts.path == "/" and not app.opened
                and hmac.compare_digest(query.get("token", "").encode(), app.token.encode())):
            app.opened = True
            app.last_activity = app.clock()
            return self.show_app()
        if parts.path == "/" and app.opened:
            return self.deny(
                403,
                "Il ricaricamento del browser è bloccato per sicurezza (il collegamento iniziale vale una sola volta).",
                title="Ricaricamento bloccato",
                hint="Usa il pulsante «Aggiorna» in alto nella scheda aperta, oppure rilancia «Configura Mail Gateway» per aprire una nuova sessione.",
            )
        return self.deny(
            403,
            "Accesso negato.",
            hint="Per riaprire la pagina rilancia «Configura Mail Gateway».",
        )

    # ---- POST ----
    def do_POST(self):
        app = self.app
        if not self.host_ok():
            return self.deny(421, "Host non valido.")
        if not app.opened or not self.origin_ok():
            return self.deny()
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/x-www-form-urlencoded":
            return self.deny(415, "Tipo non supportato.")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.deny(411, "Lunghezza mancante.")
        if not 0 <= length <= MAX_BODY:
            return self.deny(413, "Richiesta troppo grande.")
        try:
            body = self.rfile.read(length).decode("utf-8")
            lists = parse_qs(body, keep_blank_values=True, strict_parsing=bool(body), max_num_fields=40)
        except (ValueError, UnicodeDecodeError, OSError):
            return self.deny(400, "Richiesta non valida.")
        if not hmac.compare_digest(lists.get("csrf", [""])[0].encode(), app.csrf.encode()):
            return self.deny()
        app.last_activity = app.clock()   # solo chi è autorizzato tiene viva la pagina
        form = {k: v[0] for k, v in lists.items() if k != "csrf"}
        path = urlsplit(self.path).path
        try:
            if path == "/quit":
                app.done = True
                return self.send_page(200, _status_page(
                    "Configurazione chiusa",
                    "Chiuso. Puoi chiudere questa scheda.",
                    kind="ok",
                ))
            if path == "/account/oauth-start":
                before = len(app.flash)
                try:
                    target = app.start_oauth(form)
                except (ConfigError, GatewayError, OSError, ValueError, KeyError):
                    msg = "Operazione non riuscita (configurazione non leggibile)."
                    app.say(msg, "err")
                    return self.send_page(500, _status_page(
                        "Accesso non avviato",
                        msg,
                        kind="err",
                        hint="Chiudi questa scheda e riprova dalla scheda precedente.",
                    ))
                if target:
                    return self.redirect(target)
                messages = [text for _, text in app.flash[before:]] or ["Richiesta non valida."]
                return self.send_page(400, _status_page(
                    "Accesso non avviato",
                    messages,
                    kind="err",
                    hint="Chiudi questa scheda, correggi i dati nella scheda precedente e riprova.",
                ))
            actions = {"/provider/save": app.save_provider, "/account/pec": app.add_pec,
                       "/account/remove": app.remove_account}
            if path in actions:
                actions[path](form)
            elif path == "/tools/save":
                app.save_tools(lists)
            elif path != "/refresh":
                return self.deny(404, "Non trovato.")
        except (ConfigError, GatewayError, OSError, ValueError, KeyError):
            app.say("Operazione non riuscita (configurazione non leggibile).", "err")
        self.show_app()


class SetupServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, app: SetupApp):
        super().__init__(("127.0.0.1", 0), Handler)
        self.app = app
        app.port = self.server_address[1]
        self.timeout = 0.25

    def run(self) -> None:
        while not self.app.expired():
            self.handle_request()
        self.server_close()


def announce(url: str) -> None:
    """Passa l'indirizzo (col gettone) al launcher su una pipe: mai in un file o in argv.
    Poi lo stdout va in /dev/null, perché il launcher chiude la pipe ed esce."""
    sys.stdout.write(url + "\n")
    sys.stdout.flush()
    if sys.stdout is sys.__stdout__:
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.close(null)


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="mailgw-setup")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() == 0:
        print("la configurazione non deve girare come root", file=sys.stderr)
        return 2
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    except ValueError:      # solo fuori dal thread principale (test)
        pass
    app = SetupApp(args.config)
    try:
        app.raw()
        server = SetupServer(app)
        announce(f"http://127.0.0.1:{app.port}/?token={app.token}")
    except (ConfigError, OSError, ValueError, KeyError) as exc:
        print(f"setup: avvio fallito ({type(exc).__name__})", file=sys.stderr)
        return 2
    server.run()
    return 0
