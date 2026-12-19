"""Archivio headless delle caselle e delle app OAuth (usato dal servizio per `AppApi`).

Gira dentro il servizio come utente `_mailgw`:
  - salva l'app OAuth una volta per provider (`secrets/`, modo 0400);
  - aggiunge caselle Gmail/Outlook con login OAuth (PKCE) o PEC (IMAP provato in sola lettura);
  - scollega caselle (revoca su Google se possibile) e ricarica il servizio in-process.
Nessun segreto in log, argv, env o risposte.
"""

import json
import os
import re
import secrets
import stat
import time

from . import config, consent, validate
from .config import write_json_atomic, write_secret
from .errors import ConfigError, GatewayError
from .providers import oauth
from .providers.base import Criteria
from .providers.imap_pec import ALLOWED_DRAFTS, ALLOWED_ENDPOINTS

FLOW_SECONDS = 300
MAX_FLOWS = 8
MAX_FIELD = 512
PROVIDER_LABEL = {
    "google": "Gmail (Google)",
    "microsoft": "Outlook / Hotmail (Microsoft)",
}
_SECRET_VALUE = re.compile(rf"[\x21-\x7e]{{1,{MAX_FIELD}}}")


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


class Flow:
    def __init__(self, provider, name, address, tenant, verifier, redirect_uri, now):
        self.provider, self.name, self.address, self.tenant = (
            provider,
            name,
            address,
            tenant,
        )
        self.verifier, self.redirect_uri, self.created = verifier, redirect_uri, now


class AccountStore:
    def __init__(
        self,
        config_path: str,
        *,
        clock=time.monotonic,
        reload_service=None,
        google_kwargs=None,
        microsoft_kwargs=None,
        revoke_kwargs=None,
        pec_check=None,
        root_check=None,
    ):
        self.config_path = config_path
        self.root_check = root_check or self._default_root_check
        self.clock = clock
        self.reload_service = reload_service or (lambda _state_dir: False)
        self.google_kwargs = google_kwargs or {}
        self.microsoft_kwargs = microsoft_kwargs or {}
        self.revoke_kwargs = revoke_kwargs or {}
        self.pec_check = pec_check or self._pec_check
        self.flows: dict[str, Flow] = {}
        self.flash: list[tuple[str, str]] = []
        self.port = 0
        # Senza l'indirizzo confermato dal provider non si salva.
        self.require_identity = True

    @staticmethod
    def _default_root_check(path: str) -> None:
        config.require_root_owned(path)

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

    def say(self, text: str, kind: str = "ok") -> None:
        self.flash.append((kind, text))

    # ---- azioni ----
    def save_provider(self, form):
        _raw, secrets_dir, _accounts_file, _state_dir, providers = self.ctx()
        key = form.get("provider")
        if key not in providers:
            return self.say("Provider non abilitato in config.json.", "err")
        client_id = form.get("client_id", "")
        if not _SECRET_VALUE.fullmatch(client_id):
            return self.say("ID client non valido.", "err")
        app = providers[key]
        needs_secret = "client_secret_name" in app
        client_secret = form.get("client_secret", "")
        if needs_secret and not _SECRET_VALUE.fullmatch(client_secret):
            return self.say("Client secret non valido.", "err")
        configured = secret_exists(secrets_dir, app["client_id_name"])
        if configured and form.get("replace") != "yes":
            return self.say(
                "App già configurata: spunta «sostituisci» (i token già emessi con la "
                "vecchia app smettono di funzionare).",
                "err",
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
            return self.say("Nome non valido (a-z 0-9 _ -, max 20).", "err")
        address = form.get("address", "").strip().lower()
        if address and not validate.ADDRESS.fullmatch(address):
            return self.say("Indirizzo non valido.", "err")
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        existing = self._load_accounts(accounts_file, allowed_endpoints)
        kind = "gmail" if key == "google" else "outlook"
        if name in raw.get("accounts", {}) or (
            name in existing and existing[name]["type"] != kind
        ):
            return self.say("Nome già usato da un'altra casella.", "err")
        app = providers[key]
        try:
            client_id = config.file_secret(secrets_dir, app["client_id_name"])()
        except GatewayError:
            return self.say(
                f"Prima configura l'app {PROVIDER_LABEL[key]} (una sola volta).", "err"
            )
        if key == "microsoft":
            custom_tenant = form.get("custom_tenant", "").strip()
            if custom_tenant:
                tenant = custom_tenant
            elif "tenant" in form and form["tenant"] != "":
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
                )
        else:
            tenant = ""
        now = self.clock()
        self.flows = {
            s: f for s, f in self.flows.items() if now - f.created < FLOW_SECONDS
        }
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
        self.flows[state] = Flow(key, name, address, tenant, verifier, redirect, now)
        if key == "google":
            return consent.google_auth_url(
                client_id, redirect, state, challenge, address
            )
        return consent.microsoft_auth_url(
            client_id, redirect, state, challenge, tenant, address
        )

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
            client_secret = (
                config.file_secret(secrets_dir, app["client_secret_name"])()
                if "client_secret_name" in app
                else None
            )
            if flow.provider == "google":
                token, found = consent.exchange_google(
                    query["code"],
                    flow.verifier,
                    flow.redirect_uri,
                    client_id,
                    client_secret,
                    **self.google_kwargs,
                )
            else:
                token, found = consent.exchange_microsoft(
                    query["code"],
                    flow.verifier,
                    flow.redirect_uri,
                    client_id,
                    client_secret,
                    flow.tenant,
                    **self.microsoft_kwargs,
                )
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
            self.say(
                "Il provider non ha comunicato l'indirizzo: indicalo nel modulo.", "err"
            )
            return False
        if flow.address and found and found != flow.address:
            self.say(
                f"Hai fatto il login con {found}, non con {flow.address}: nulla salvato.",
                "err",
            )
            return False
        if not validate.ADDRESS.fullmatch(address):
            self.say("Indirizzo non valido.", "err")
            return False
        kind = "gmail" if flow.provider == "google" else "outlook"
        item = {
            "type": kind,
            "address": address,
            "refresh_token_name": f"{flow.name}-refresh",
        }
        if kind == "outlook":
            item["tenant"] = flow.tenant
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        return self.commit_account(
            flow.name,
            item,
            token,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints=allowed_endpoints,
        )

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
            secret_name = item.get("refresh_token_name") or item["secret_name"]
            had_secret = secret_exists(secrets_dir, secret_name)
            old_secret = None
            accounts = self._load_accounts(accounts_file, allowed_endpoints)
            previous = dict(accounts)
            try:
                if had_secret:
                    old_secret = config.file_secret(secrets_dir, secret_name)()
                write_secret(secrets_dir, secret_name, secret_value)
                accounts[name] = item
                config.check_account_item(name, item, strict=True)
                write_json_atomic(accounts_file, {"accounts": accounts})
                self._load_accounts(accounts_file, allowed_endpoints)
            except (OSError, ConfigError, GatewayError):
                try:  # niente a metà: si torna a com'era
                    write_json_atomic(accounts_file, {"accounts": previous})
                    if old_secret is not None:
                        write_secret(secrets_dir, secret_name, old_secret)
                    elif not had_secret:
                        remove_secret(secrets_dir, secret_name)
                except (OSError, GatewayError):
                    pass
                self.say("Salvataggio non riuscito: nulla è stato cambiato.", "err")
                return False
        self.say(
            f"Casella {name} ({item['address']}) collegata. " + self.reload(state_dir)
        )
        return True

    def add_pec(self, form):
        raw, secrets_dir, accounts_file, state_dir, _providers = self.ctx()
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        name, address = form.get("name", ""), form.get("address", "").strip()
        host, drafts = form.get("host", ""), form.get("drafts_folder", "")
        password = form.get("password", "")
        if not consent.NAME.fullmatch(name) or name in raw.get("accounts", {}):
            return self.say("Nome non valido o già usato (a-z 0-9 _ -, max 20).", "err")
        if not validate.ADDRESS.fullmatch(address):
            return self.say("Indirizzo PEC non valido.", "err")
        if (host, 993) not in allowed_endpoints or drafts not in ALLOWED_DRAFTS:
            return self.say("Server o cartella bozze non ammessi.", "err")
        if not password or len(password) > MAX_FIELD or not password.isprintable():
            return self.say("Password non valida.", "err")
        existing = self._load_accounts(accounts_file, allowed_endpoints)
        if name in existing and existing[name]["type"] != "pec":
            return self.say("Nome già usato da un'altra casella.", "err")
        item = {
            "type": "pec",
            "address": address,
            "host": host,
            "port": 993,
            "drafts_folder": drafts,
            "secret_name": f"{name}-pec",
        }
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
                return self.say(
                    "PEC: credenziali non valide. Controlla indirizzo e password. Nulla salvato.",
                    "err",
                )
            if err_code == "PROVIDER_UNAVAILABLE":
                return self.say(
                    "PEC: server IMAP non raggiungibile o connessione TLS fallita. Riprova tra poco. Nulla salvato.",
                    "err",
                )
            return self.say(
                "PEC: login non riuscito o server non raggiungibile. Nulla salvato.",
                "err",
            )
        self.commit_account(
            name,
            item,
            password,
            secrets_dir,
            accounts_file,
            state_dir,
            allowed_endpoints=allowed_endpoints,
        )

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
            provider.search(Criteria(folder="inbox"), 1, None)
            return True
        except GatewayError as exc:
            return (
                exc.code
                if exc.code in ("AUTH_REQUIRED", "PROVIDER_UNAVAILABLE")
                else False
            )
        except (OSError, ConfigError, KeyError, TypeError, ValueError):
            return False
        finally:
            if provider is not None and hasattr(provider, "close"):
                provider.close()

    def remove_account(self, form):
        raw, secrets_dir, accounts_file, state_dir, _providers = self.ctx()
        allowed_endpoints = self.allowed_imap_endpoints(raw)
        name = form.get("name", "")
        accounts = self._load_accounts(accounts_file, allowed_endpoints)
        item = accounts.get(name)
        if item is None or form.get("confirm") != "yes":
            return self.say(
                "Spunta la conferma per scollegare (solo caselle di questa app).", "err"
            )
        secret_name = item.get("refresh_token_name") or item["secret_name"]
        note = ""
        if item["type"] == "gmail":
            try:
                token = config.file_secret(secrets_dir, secret_name)()
                note = (
                    " Accesso revocato presso Google."
                    if consent.revoke_google(token, **self.revoke_kwargs)
                    else " Revoca presso Google non riuscita: toglila da myaccount.google.com/permissions."
                )
            except GatewayError:
                pass
        elif item["type"] == "outlook":
            note = (
                " Revoca l'app anche da account.microsoft.com/privacy/app-access "
                "(conti personali) o myapplications.microsoft.com (conti aziendali/scolastici Entra ID)."
            )
        with config.secrets_lock(secrets_dir):
            accounts = self._load_accounts(accounts_file, allowed_endpoints)
            accounts.pop(name, None)
            write_json_atomic(accounts_file, {"accounts": accounts})
            remove_secret(secrets_dir, secret_name)
        self.say(f"Casella {name} scollegata." + note + " " + self.reload(state_dir))
