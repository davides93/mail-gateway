"""Archivio headless delle caselle e delle app OAuth (usato dal servizio per `AppApi`).

Gira dentro il servizio come utente `_mailgw`:
  - salva l'app OAuth una volta per provider (`secrets/`, modo 0400);
  - aggiunge caselle Gmail/Outlook con login OAuth (PKCE) o PEC (IMAP provato in sola lettura);
  - scollega caselle (revoca su Google se possibile) e ricarica il servizio in-process.
Nessun segreto in log, argv, env o risposte.
"""

import contextlib
import json
import os
import re
import secrets
import threading
import time
from collections import deque

from . import config, consent, validate
from .config import secret_exists, write_json_atomic, write_secret
from .errors import ConfigError, GatewayError
from .providers import oauth
from .providers.imap_pec import ALLOWED_DRAFTS, ALLOWED_ENDPOINTS

FLOW_SECONDS = 300
MAX_FLOW_EXTENSIONS = 10
MAX_FLOWS = 8
MAX_FIELD = 512
PROVIDER_LABEL = {
    "google": "Gmail (Google)",
    "microsoft": "Outlook / Hotmail (Microsoft)",
}
_SECRET_VALUE = re.compile(rf"[\x21-\x7e]{{1,{MAX_FIELD}}}")


def remove_secret(directory: str, name: str) -> None:
    try:
        os.unlink(os.path.join(directory, validate.account_id(name)))
    except FileNotFoundError:
        pass


class Flow:
    def __init__(
        self,
        provider,
        name,
        address,
        tenant,
        verifier,
        redirect_uri,
        now,
        *,
        flow_id=None,
        wall_now=None,
    ):
        self.provider, self.name, self.address, self.tenant = (
            provider,
            name,
            address,
            tenant,
        )
        self.verifier, self.redirect_uri = verifier, redirect_uri
        self.flow_id = flow_id or secrets.token_hex(16)
        self._created = now
        self.expires_at = now + FLOW_SECONDS
        wall = time.time() if wall_now is None else wall_now
        self.expires_epoch = int(wall) + FLOW_SECONDS
        self.extensions_used = 0

    @property
    def created(self):
        return self._created

    @created.setter
    def created(self, value):
        delta = value - self._created
        self._created = value
        self.expires_at += delta
        self.expires_epoch = int(self.expires_epoch + delta)


class AccountStore:
    def __init__(
        self,
        config_path: str,
        *,
        clock=time.monotonic,
        wall_clock=time.time,
        reload_service=None,
        google_kwargs=None,
        microsoft_kwargs=None,
        revoke_kwargs=None,
        pec_check=None,
        root_check=None,
    ):
        self.config_path = config_path
        # Resolved at call time, so a replaced check is honoured.
        self.root_check = root_check or (lambda path: config.require_root_owned(path))  # noqa: PLW0108
        self.clock = clock
        self.wall_clock = wall_clock
        self.reload_service = reload_service or (lambda _state_dir: False)
        self.google_kwargs = google_kwargs or {}
        self.microsoft_kwargs = microsoft_kwargs or {}
        self.revoke_kwargs = revoke_kwargs or {}
        self.pec_check = pec_check or self._pec_check
        self.flows: dict[str, Flow] = {}
        self._expired_flows: deque[str] = deque(
            maxlen=20
        )  # solo gli id, per l'avviso dell'app
        self.flash: list[tuple[str, str]] = []
        self.field_errors: dict[str, str] = {}
        self._local = threading.local()
        self.port = 0

    # ---- configurazione (sola lettura di root + file di stato del servizio) ----
    def raw(self) -> dict:
        self.root_check(self.config_path)
        with open(self.config_path, encoding="utf-8") as handle:
            raw = json.load(handle)
        if not isinstance(raw.get("accounts_file"), str) or not os.path.isabs(
            raw["accounts_file"]
        ):
            raise ConfigError(
                "config.json senza accounts_file: esegui prima l'aggiornamento (upgrade.sh)"
            )
        config.require_secrets_dir(raw["secrets_dir"])
        return raw

    def ctx(self):
        raw = self.raw()
        accounts_file = raw["accounts_file"]
        return (
            raw,
            raw["secrets_dir"],
            accounts_file,
            os.path.dirname(accounts_file),
            config.check_providers(raw.get("providers")),
        )

    @staticmethod
    def allowed_imap_endpoints(raw: dict) -> frozenset:
        return config.parse_allowed_imap_hosts(raw.get("allowed_imap_hosts"))

    @staticmethod
    def _load_accounts(accounts_file: str, allowed_endpoints=ALLOWED_ENDPOINTS) -> dict:
        if allowed_endpoints == ALLOWED_ENDPOINTS:
            return config.load_accounts_file(accounts_file)
        return config.load_accounts_file(
            accounts_file, allowed_endpoints=allowed_endpoints
        )

    def reload(self, state_dir) -> str:
        return (
            "Servizio aggiornato."
            if self.reload_service(state_dir)
            else "Salvato, ma il servizio non ha risposto: riavvialo (launchctl kickstart -k system/it.mailgw)."
        )

    @contextlib.contextmanager
    def collect_messages(self):
        with self.collect_outcome() as (messages, _):
            yield messages

    @contextlib.contextmanager
    def collect_outcome(self):
        messages: list[tuple[str, str]] = []
        field_errors: dict[str, str] = {}
        previous_flash = getattr(self._local, "flash", None)
        previous_errors = getattr(self._local, "field_errors", None)
        self._local.flash = messages
        self._local.field_errors = field_errors
        try:
            yield messages, field_errors
        finally:
            self._local.flash = previous_flash
            self._local.field_errors = previous_errors

    def say(self, text: str, kind: str = "ok", field: str | None = None) -> None:
        target = getattr(self._local, "flash", None)
        if target is None:
            target = self.flash
        target.append((kind, text))
        if kind == "err" and field is not None:
            errors = getattr(self._local, "field_errors", None)
            if errors is None:
                errors = self.field_errors
            errors.setdefault(field, text)

    # ---- azioni ----
    def save_provider(self, form):
        _raw, secrets_dir, _accounts_file, _state_dir, providers = self.ctx()
        key = form.get("provider")
        if key not in providers:
            return self.say("Provider non abilitato in config.json.", "err")
        client_id = form.get("client_id", "")
        if not _SECRET_VALUE.fullmatch(client_id):
            return self.say("ID client non valido.", "err", field="client_id")
        app = providers[key]
        needs_secret = "client_secret_name" in app
        client_secret = form.get("client_secret", "")
        if needs_secret and not _SECRET_VALUE.fullmatch(client_secret):
            return self.say("Client secret non valido.", "err", field="client_secret")
        configured = secret_exists(secrets_dir, app["client_id_name"])
        if configured and form.get("replace") != "yes":
            return self.say(
                "App già configurata: spunta «sostituisci» (i token già emessi con la "
                "vecchia app smettono di funzionare).",
                "err",
                field="replace",
            )
        write_secret(secrets_dir, app["client_id_name"], client_id)
        if needs_secret:
            write_secret(secrets_dir, app["client_secret_name"], client_secret)
        self.say(f"App {PROVIDER_LABEL[key]} salvata (valori non più visibili).")

    def start_oauth(self, form):
        """Restituisce l'URL del provider verso cui reindirizzare il browser, oppure None."""
        raw, secrets_dir, accounts_file, _state_dir, providers = self.ctx()
        key, name = form.get("provider"), form.get("name", "")
        if key not in providers:
            return self.say("Provider non abilitato in config.json.", "err")
        if not consent.NAME.fullmatch(name):
            return self.say(
                "Nome non valido (a-z 0-9 _ -, max 20).", "err", field="name"
            )
        address = form.get("address", "").strip().lower()
        if address and not validate.ADDRESS.fullmatch(address):
            return self.say("Indirizzo non valido.", "err", field="address")
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        existing = self._load_accounts(accounts_file, allowed_endpoints)
        kind = "gmail" if key == "google" else "outlook"
        if name in raw.get("accounts", {}) or (
            name in existing and existing[name]["type"] != kind
        ):
            return self.say("Nome già usato da un'altra casella.", "err", field="name")
        app = providers[key]
        try:
            client_id = config.file_secret(secrets_dir, app["client_id_name"])()
        except GatewayError:
            return self.say(
                f"Prima configura l'app {PROVIDER_LABEL[key]} (una sola volta).", "err"
            )
        if key == "microsoft":
            if "tenant" in form and form["tenant"] != "":
                tenant = form["tenant"].strip()
            else:
                tenant = app.get("tenant") or "consumers"
            try:
                oauth.microsoft_token_url(tenant)
            except ConfigError:
                return self.say(
                    "Tenant Microsoft non valido: usa consumers, organizations, common, "
                    "oppure un ID tenant Entra ID o dominio valido.",
                    "err",
                    field="tenant",
                )
        else:
            tenant = ""
        now = self.clock()
        self.prune_flows()
        if len(self.flows) >= MAX_FLOWS:
            return self.say(
                "Troppi accessi in sospeso: riprova tra qualche minuto.", "err"
            )
        verifier, challenge = consent.pkce_pair()
        state = secrets.token_urlsafe(24)
        host = (
            "127.0.0.1" if key == "google" else "localhost"
        )  # Microsoft ammette solo "localhost"
        redirect = f"http://{host}:{self.port}/oauth/callback"
        self.flows[state] = Flow(
            key,
            name,
            address,
            tenant,
            verifier,
            redirect,
            now,
            wall_now=self.wall_clock(),
        )
        if key == "google":
            return consent.google_auth_url(
                client_id, redirect, state, challenge, address
            )
        return consent.microsoft_auth_url(
            client_id, redirect, state, challenge, tenant, address
        )

    def prune_flows(self) -> int:
        now = self.clock()
        before = len(self.flows)
        self._expired_flows.extend(
            f.flow_id for f in self.flows.values() if now >= f.expires_at
        )
        self.flows = {s: f for s, f in self.flows.items() if now < f.expires_at}
        return before - len(self.flows)

    def expired_flow_ids(self) -> list[str]:
        """Accessi scaduti senza ritorno dal browser; quelli in corso di scambio non ci sono."""
        now = self.clock()
        return [
            *self._expired_flows,
            *(f.flow_id for f in self.flows.values() if now >= f.expires_at),
        ]

    def extend_oauth(self, flow_id: str) -> dict:
        if not isinstance(flow_id, str) or not flow_id or len(flow_id) > 128:
            raise GatewayError("INVALID_ARGUMENT", "flow_id non valido")
        self.prune_flows()
        flow = next((f for f in self.flows.values() if f.flow_id == flow_id), None)
        if flow is None:
            raise GatewayError("UNKNOWN_REQUEST", "accesso OAuth inesistente o scaduto")
        if flow.extensions_used >= MAX_FLOW_EXTENSIONS:
            raise GatewayError(
                "LIMIT_EXCEEDED", "limite massimo di estensioni raggiunto"
            )
        flow.extensions_used += 1
        flow.expires_at += FLOW_SECONDS
        flow.expires_epoch += FLOW_SECONDS
        return {
            "flow_id": flow.flow_id,
            "expires_epoch": flow.expires_epoch,
            "extensions_remaining": MAX_FLOW_EXTENSIONS - flow.extensions_used,
        }

    def active_flows(self) -> list[dict]:
        now = self.clock()
        return [
            {
                "flow_id": f.flow_id,
                "provider": f.provider,
                "name": f.name,
                "address": f.address,
                "expires_epoch": f.expires_epoch,
                "extensions_remaining": MAX_FLOW_EXTENSIONS - f.extensions_used,
            }
            for f in self.flows.values()
            if now < f.expires_at
        ]

    def prepare_oauth_exchange(self, flow: Flow | None, query: dict):
        if flow is None or self.clock() >= flow.expires_at:
            self.say("Accesso scaduto o non riconosciuto: ricomincia.", "err")
            return None
        if "error" in query or not query.get("code"):
            self.say("Consenso negato o incompleto.", "err")
            return None
        try:
            raw, secrets_dir, accounts_file, state_dir, providers = self.ctx()
            allowed_endpoints = self.allowed_imap_endpoints(raw)
            app = providers[flow.provider]
            client_id = config.file_secret(secrets_dir, app["client_id_name"])()
            client_secret = (
                config.file_secret(secrets_dir, app["client_secret_name"])()
                if "client_secret_name" in app
                else None
            )
        except (GatewayError, ConfigError, OSError, KeyError):
            self.say("Configurazione non leggibile: il provider è configurato?", "err")
            return None
        return (
            flow,
            query["code"],
            client_id,
            client_secret,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        )

    def exchange_oauth(self, prepared):
        (
            flow,
            code,
            client_id,
            client_secret,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        ) = prepared
        try:
            if flow.provider == "google":
                token, found = consent.exchange_google(
                    code,
                    flow.verifier,
                    flow.redirect_uri,
                    client_id,
                    client_secret,
                    **self.google_kwargs,
                )
            else:
                token, found = consent.exchange_microsoft(
                    code,
                    flow.verifier,
                    flow.redirect_uri,
                    client_id,
                    client_secret,
                    flow.tenant,
                    **self.microsoft_kwargs,
                )
        except consent.ConsentError as exc:
            self.say(str(exc), "err")
            return None
        except (GatewayError, ConfigError, OSError, KeyError):
            self.say("Configurazione non leggibile: il provider è configurato?", "err")
            return None
        if not found:
            self.say("Il provider non ha confermato l'indirizzo: nulla salvato.", "err")
            return None
        address = found
        if flow.address and found != flow.address:
            self.say(
                f"Hai fatto il login con {found}, non con {flow.address}: nulla salvato.",
                "err",
            )
            return None
        if not validate.ADDRESS.fullmatch(address):
            self.say("Indirizzo non valido.", "err")
            return None
        kind = "gmail" if flow.provider == "google" else "outlook"
        item = {
            "type": kind,
            "address": address,
            "refresh_token_name": f"{flow.name}-refresh",
        }
        if kind == "outlook":
            item["tenant"] = flow.tenant
        return (
            flow.name,
            item,
            token,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        )

    def finish_oauth(self, query: dict) -> bool:
        flow = self.flows.pop(query.get("state", ""), None)
        prepared = self.prepare_oauth_exchange(flow, query)
        if prepared is None:
            return False
        ready = self.exchange_oauth(prepared)
        if ready is None:
            return False
        return self.commit_account(*ready)

    def commit_account(
        self,
        name,
        item,
        secret_value,
        secrets_dir,
        accounts_file,
        state_dir,
        allowed_endpoints=ALLOWED_ENDPOINTS,
    ) -> bool:
        with config.secrets_lock(secrets_dir):
            raw = self.raw()
            accounts = self._load_accounts(accounts_file, allowed_endpoints)
            if name in raw.get("accounts", {}) or (
                name in accounts and accounts[name]["type"] != item["type"]
            ):
                self.say("Nome già usato da un'altra casella.", "err", field="name")
                return False
            secret_name = item.get("refresh_token_name") or item["secret_name"]
            had_secret = secret_exists(secrets_dir, secret_name)
            old_secret = None
            previous = dict(accounts)
            secret_written = accounts_written = False
            try:
                if had_secret:
                    old_secret = config.file_secret(secrets_dir, secret_name)()
                write_secret(secrets_dir, secret_name, secret_value)
                secret_written = True
                # ricollegare non tocca i metadati scritti dall'operatore
                kept = {
                    k: v
                    for k, v in previous.get(name, {}).items()
                    if k in ("description", "default")
                }
                accounts[name] = {**kept, **item}
                config.check_account_item(name, accounts[name], strict=True)
                write_json_atomic(accounts_file, {"accounts": accounts})
                accounts_written = True
                self._load_accounts(accounts_file, allowed_endpoints)
                config.clear_account_health(state_dir, secrets_dir, name, locked=True)
            except (OSError, ConfigError, GatewayError):
                try:  # niente a metà: si torna a com'era
                    if accounts_written:
                        write_json_atomic(accounts_file, {"accounts": previous})
                    if secret_written and old_secret is not None:
                        write_secret(secrets_dir, secret_name, old_secret)
                    elif secret_written:
                        remove_secret(secrets_dir, secret_name)
                except (OSError, GatewayError):
                    # Mai un indirizzo con la credenziale di un altro: senza, la casella non legge nulla.
                    try:
                        remove_secret(secrets_dir, secret_name)
                        detail = "per sicurezza la sua credenziale è stata tolta"
                    except OSError:
                        detail = "la sua credenziale può essere di un altro indirizzo"
                    self.say(
                        f"Salvataggio non riuscito e non annullato del tutto: {detail}. "
                        f"Ricollega la casella {name} prima di usarla.",
                        "err",
                    )
                    return False
                self.say("Salvataggio non riuscito: nulla è stato cambiato.", "err")
                return False
        self.say(
            f"Casella {name} ({item['address']}) collegata. " + self.reload(state_dir)
        )
        return True

    def prepare_pec(self, form):
        raw, secrets_dir, accounts_file, state_dir, _providers = self.ctx()
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        name, address = form.get("name", ""), form.get("address", "").strip()
        host, drafts = form.get("host", ""), form.get("drafts_folder", "")
        password = form.get("password", "")
        if not consent.NAME.fullmatch(name) or name in raw.get("accounts", {}):
            return self.say(
                "Nome non valido o già usato (a-z 0-9 _ -, max 20).",
                "err",
                field="name",
            )
        if not validate.ADDRESS.fullmatch(address):
            return self.say("Indirizzo PEC non valido.", "err", field="address")
        if (host, 993) not in allowed_endpoints:
            return self.say("Server PEC non ammesso.", "err", field="host")
        if drafts not in ALLOWED_DRAFTS:
            return self.say("Cartella bozze non ammessa.", "err", field="drafts_folder")
        if not password or len(password) > MAX_FIELD or not password.isprintable():
            return self.say("Password non valida.", "err", field="password")
        existing = self._load_accounts(accounts_file, allowed_endpoints)
        if name in existing and existing[name]["type"] != "pec":
            return self.say("Nome già usato da un'altra casella.", "err", field="name")
        item = {
            "type": "pec",
            "address": address,
            "host": host,
            "port": 993,
            "drafts_folder": drafts,
            "secret_name": f"{name}-pec",
        }
        return (
            name,
            item,
            password,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        )

    def probe_pec(self, prepared) -> bool:
        _, item, password, secrets_dir, _, _, allowed_endpoints = prepared
        # La password si prova (sola lettura) PRIMA di collegare la casella.
        probe = f"probe-{secrets.token_hex(6)}"
        err_code = None
        try:
            write_secret(secrets_dir, probe, password)
            if self.pec_check is self._pec_check:
                result = self._pec_check(
                    item, secrets_dir, probe, allowed_endpoints=allowed_endpoints
                )
            else:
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
                self.say(
                    "PEC: credenziali non valide. Controlla indirizzo e password. Nulla salvato.",
                    "err",
                    field="password",
                )
            elif err_code == "PROVIDER_UNAVAILABLE":
                self.say(
                    "PEC: server IMAP non raggiungibile o connessione TLS fallita. Riprova tra poco. Nulla salvato.",
                    "err",
                    field="host",
                )
            else:
                self.say(
                    "PEC: login non riuscito o server non raggiungibile. Nulla salvato.",
                    "err",
                )
            return False
        return True

    def add_pec(self, form):
        prepared = self.prepare_pec(form)
        if prepared is None or not self.probe_pec(prepared):
            return
        self.commit_account(*prepared)

    @staticmethod
    def _pec_check(item, secrets_dir, probe, allowed_endpoints=None):
        provider = None
        try:
            if allowed_endpoints is None:
                provider = config.build_account(
                    "probe", {**item, "secret_name": probe}, secrets_dir
                )
            else:
                provider = config.build_account(
                    "probe",
                    {**item, "secret_name": probe},
                    secrets_dir,
                    allowed_endpoints=allowed_endpoints,
                )
            provider.probe()
            return True
        except GatewayError as exc:
            return (
                exc.code
                if exc.code in ("AUTH_REQUIRED", "PROVIDER_UNAVAILABLE")
                else False
            )
        except Exception:  # noqa: BLE001
            return False
        finally:
            if provider is not None and hasattr(provider, "close"):
                provider.close()

    def prepare_remove(self, form):
        raw, secrets_dir, accounts_file, state_dir, _providers = self.ctx()
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        name = form.get("name", "")
        accounts = self._load_accounts(accounts_file, allowed_endpoints)
        item = accounts.get(name)
        if item is None:
            return self.say("Casella non trovata (solo caselle di questa app).", "err")
        secret_name = item.get("refresh_token_name") or item["secret_name"]
        token = None
        if item["type"] == "gmail":
            try:
                token = config.file_secret(secrets_dir, secret_name)()
            except GatewayError:
                token = None
        return (
            name,
            item,
            secret_name,
            token,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        )

    def revoke_account(self, prepared) -> str:
        _, item, _, token, _, _, _, _ = prepared
        if item["type"] == "gmail" and token is not None:
            try:
                return (
                    " Accesso revocato presso Google."
                    if consent.revoke_google(token, **self.revoke_kwargs)
                    else " Revoca presso Google non riuscita: toglila da myaccount.google.com/permissions."
                )
            except GatewayError:
                return ""
        if item["type"] == "outlook":
            return (
                " Revoca l'app anche da account.microsoft.com/privacy/app-access "
                "(conti personali) o myapplications.microsoft.com (conti aziendali/scolastici Entra ID)."
            )
        return ""

    def commit_remove(self, prepared, note: str) -> None:
        (
            name,
            _,
            secret_name,
            _,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints,
        ) = prepared
        with config.secrets_lock(secrets_dir):
            accounts = self._load_accounts(accounts_file, allowed_endpoints)
            accounts.pop(name, None)
            write_json_atomic(accounts_file, {"accounts": accounts})
            remove_secret(secrets_dir, secret_name)
            config.clear_account_health(state_dir, secrets_dir, name, locked=True)
        self.say(f"Casella {name} scollegata." + note + " " + self.reload(state_dir))

    def remove_account(self, form):
        prepared = self.prepare_remove(form)
        if prepared is None:
            return
        note = self.revoke_account(prepared)
        self.commit_remove(prepared, note)
