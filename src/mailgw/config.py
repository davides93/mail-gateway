"""Configurazione di produzione: JSON di root, senza segreti. Endpoint fissati nel codice."""
import contextlib
import fcntl
import json
import logging
import os
import secrets as _random
import stat
from dataclasses import dataclass

from . import validate
from .errors import ConfigError, GatewayError
from .providers import gmail, oauth, outlook
from .providers.http import HttpTransport
from .providers.imap_pec import ImapPecProvider
from .service import ALL_TOOLS, DEFAULT_MAX_ATTACHMENT_BYTES, parse_enabled_tools

log = logging.getLogger("mailgw")


@dataclass
class Config:
    socket_path: str
    socket_gid: int | None
    allowed_uids: list[int]
    max_attachment_bytes: int
    accounts: dict
    enabled_tools: frozenset = frozenset(ALL_TOOLS)   # effettivi = tetto di root ∩ scelta di Davide
    tools_ceiling: frozenset = frozenset(ALL_TOOLS)   # tetto in config.json (root)
    accounts_file: str | None = None
    keys_file: str | None = None   # chiavi pubbliche dell'app, scritte da root (register_key)
    secrets_dir: str | None = None
    missing_secrets: frozenset = frozenset()


MAX_SECRET_BYTES = 8192


def file_secret(directory: str, name: str):
    """Legge un segreto da un file del servizio (0400/0600, solo _mailgw); resta solo in memoria.

    Il confine è l'utente Unix: i bot (altro uid) ricevono "Permission denied".
    Il nome è già validato (validate.account_id): niente "/" né "..".
    """
    path = os.path.join(directory, name)

    def read() -> str:
        fd = -1
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > MAX_SECRET_BYTES):
                raise GatewayError("AUTH_REQUIRED")
            data = b""
            while chunk := os.read(fd, 4096):
                data += chunk
            return data.decode("utf-8").rstrip("\r\n")
        except (OSError, UnicodeDecodeError):
            raise GatewayError("AUTH_REQUIRED") from None
        finally:
            if fd >= 0:
                os.close(fd)
    return read


@contextlib.contextmanager
def secrets_lock(directory: str):
    """Un solo scrittore alla volta nella cartella dei segreti (thread e processi): così un rinnovo
    non riscrive il token di una casella appena scollegata o ricollegata."""
    fd = os.open(directory, os.O_RDONLY | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def write_atomic(path: str, data: bytes, *, mode: int = 0o600) -> None:
    """Scrittura atomica su file (temporaneo esclusivo nella stessa cartella + fsync + replace)."""
    tmp = os.path.join(os.path.dirname(path), f".tmp-{_random.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.path.isdir(path) or os.path.islink(path):
            raise OSError("destinazione non valida")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def write_secret(directory: str, name: str, value: str) -> None:
    """File 0400 del servizio, scrittura atomica (temporaneo + rename). Il valore non va mai in log."""
    validate.account_id(name)
    write_atomic(os.path.join(directory, name), value.encode("utf-8"), mode=0o400)


def write_json_atomic(path: str, data) -> None:
    payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_atomic(path, payload, mode=0o600)


def require_root_owned(path: str) -> None:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ConfigError(f"{path}: deve essere un file di root non scrivibile da altri")


def require_secrets_dir(path: str) -> None:
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ConfigError(f"{path}: deve essere una cartella del servizio, modo 0700")


def secret_exists(directory: str, name: str) -> bool:
    try:
        info = os.lstat(os.path.join(directory, validate.account_id(name)))
    except (OSError, GatewayError):
        return False
    return stat.S_ISREG(info.st_mode)


def account_secret_name(item: dict) -> str:
    return item.get("refresh_token_name") or item.get("secret_name") or ""


PROVIDER_OF = {"gmail": "google", "outlook": "microsoft"}
SETTINGS_NAME, PID_NAME, HEALTH_NAME = "settings.json", "mailgw.pid", "health.json"
ALLOWED_HEALTH_STATUSES = frozenset({"needs_reauth"})
# Campi ammessi per ciascun tipo di casella in accounts.json (file di stato del servizio): un campo
# sconosciuto è un rifiuto e le app OAuth NON si scelgono da lì (solo providers di config.json, di root).
ACCOUNT_KEYS = {
    "gmail": ({"type", "address", "refresh_token_name"}, set()),
    "outlook": ({"type", "address", "refresh_token_name"}, {"tenant"}),
    "pec": ({"type", "address", "host", "port", "drafts_folder", "secret_name"},
            {"sent_folder"}),
}


def check_account_item(name: str, item, strict: bool = False) -> None:
    validate.account_id(name)
    if not isinstance(item, dict) or item.get("type") not in ACCOUNT_KEYS:
        raise ConfigError(f"account {name}: tipo non supportato")
    if not strict:   # config.json è di root: resta la vecchia forma, con i suoi campi
        return
    required, optional = ACCOUNT_KEYS[item["type"]]
    if set(item) - required - optional:
        raise ConfigError(f"account {name}: campi non ammessi")
    if required - set(item):
        raise ConfigError(f"account {name}: manca il campo {sorted(required - set(item))[0]}")


def check_providers(raw) -> dict:
    """providers: solo i NOMI dei segreti (e il tenant di Microsoft). Nessun URL: gli endpoint sono costanti."""
    providers = raw if raw is not None else {}
    shape = {"google": ({"client_id_name", "client_secret_name"}, set()),
             "microsoft": ({"client_id_name"}, {"client_secret_name", "tenant"})}
    if not isinstance(providers, dict) or set(providers) - set(shape):
        raise ConfigError("providers: solo google e microsoft")
    for key, item in providers.items():
        required, optional = shape[key]
        if not isinstance(item, dict) or set(item) - required - optional or required - set(item):
            raise ConfigError(f"providers.{key}: campi non validi")
        for field, value in item.items():
            if field == "tenant":
                oauth.microsoft_token_url(value)
            else:
                validate.account_id(value)
    return providers


def oauth_account(kind: str, item: dict, secrets: str, providers: dict | None = None):
    """Gmail e Outlook. Gli endpoint sono costanti: la configurazione non li cambia.

    Con `client_id_name` nella casella si usa la vecchia forma (un'app per casella); altrimenti
    l'app OAuth è quella del provider (`providers.google` / `providers.microsoft`).
    """
    def secret(key):
        return file_secret(secrets, validate.account_id(app[key]))

    if "client_id_name" in item:
        app = item
    else:
        app = (providers or {}).get(PROVIDER_OF[kind])
        if app is None:
            raise ConfigError(f"provider {PROVIDER_OF[kind]} non configurato")
    # Vecchia forma: il tenant è obbligatorio nella casella. Nuova: casella, poi provider, poi personale.
    tenant = item["tenant"] if app is item and kind == "outlook" else (
        item.get("tenant") or app.get("tenant") or "consumers")
    if kind == "gmail":
        module, cls = gmail, gmail.GmailProvider
        url, hosts = oauth.GOOGLE_TOKEN_URL, oauth.GOOGLE_HOSTS
        client_secret = secret("client_secret_name")
    else:
        module, cls = outlook, outlook.OutlookProvider
        url, hosts = oauth.microsoft_token_url(tenant), oauth.MICROSOFT_HOSTS
        # Le app "public client" di Microsoft non hanno un client secret.
        client_secret = secret("client_secret_name") if "client_secret_name" in app else None
    refresh = file_secret(secrets, validate.account_id(item["refresh_token_name"]))

    def keep(old: str, new: str) -> None:
        with secrets_lock(secrets):
            if refresh() == old:   # scollegata (errore) o ricollegata (diverso): non si scrive
                write_secret(secrets, item["refresh_token_name"], new)

    source = oauth.OAuthToken(url, hosts, secret("client_id_name"), refresh, client_secret,
                              forbid_send_scope=kind == "outlook", keep_refresh=keep)
    transport = HttpTransport(module.BASE_URL, module.ALLOWED_HOSTS, module.ROUTES,
                              source.token, refresh=source.refresh)
    return cls(item["address"], transport)


def read_state_file(path: str, what: str):
    """Legge un JSON dalla cartella di stato del servizio. Assente = None.

    Cartella e file devono essere di chi esegue (_mailgw), modo 0700 / 0600, nessun link:
    i bot (altro uid) non possono né leggerli né scriverli.
    """
    parent = os.path.dirname(path)
    try:
        info = os.lstat(parent)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ConfigError(f"{what}: cartella di stato non conforme (del servizio, modo 0700)")
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigError(f"{what}: file non apribile") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > MAX_STATE_BYTES):
            raise ConfigError(f"{what}: file non conforme (del servizio, modo 0600)")
        data = b""
        while chunk := os.read(fd, 65536):
            data += chunk
        try:
            return json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            raise ConfigError(f"{what}: JSON non valido") from None
    finally:
        os.close(fd)


MAX_STATE_BYTES = 256 * 1024


def validate_pec_item(name: str, item: dict) -> None:
    from .providers.imap_pec import ALLOWED_DRAFTS, ALLOWED_ENDPOINTS
    if ((item["host"], item["port"]) not in ALLOWED_ENDPOINTS
            or item["drafts_folder"] not in ALLOWED_DRAFTS or not validate.ADDRESS.fullmatch(item["address"])):
        raise ConfigError(f"account {name}: server o cartella PEC non ammessi")
    validate.account_id(item["secret_name"])


def load_accounts_file(path: str) -> dict:
    raw = read_state_file(path, "accounts.json")
    if raw is None:
        return {}
    if not isinstance(raw, dict) or set(raw) != {"accounts"} or not isinstance(raw["accounts"], dict):
        raise ConfigError("accounts.json: forma non valida")
    for name, item in raw["accounts"].items():
        check_account_item(name, item, strict=True)
        if item["type"] == "pec":
            validate_pec_item(name, item)
    return raw["accounts"]


def load_settings(accounts_file: str | None):
    """Scelta di Davide dalla Setup UI (state/settings.json): per ora solo enabled_tools."""
    if not accounts_file:
        return None
    raw = read_state_file(os.path.join(os.path.dirname(accounts_file), SETTINGS_NAME), "settings.json")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"enabled_tools"}:
        raise ConfigError("settings.json: campi non ammessi")
    return raw


def _health_lock(secrets_dir: str | None, locked: bool):
    if secrets_dir and not locked:
        return secrets_lock(secrets_dir)
    return contextlib.nullcontext()


def _valid_account_id(value) -> bool:
    try:
        validate.account_id(value)
        return True
    except GatewayError:
        return False


def _read_health_unlocked(state_dir: str) -> dict[str, str]:
    path = os.path.join(state_dir, HEALTH_NAME)
    try:
        raw = read_state_file(path, HEALTH_NAME)
    except (ConfigError, OSError) as exc:
        log.warning("stato salute caselle non leggibile (%s)", type(exc).__name__)
        return {}
    if not isinstance(raw, dict):
        return {}
    return {
        k: v for k, v in raw.items()
        if isinstance(k, str) and _valid_account_id(k) and v in ALLOWED_HEALTH_STATUSES
    }


def load_health(state_dir: str | None, secrets_dir: str | None = None, *, locked: bool = False) -> dict[str, str]:
    """Legge lo stato persistente di salute delle caselle (solo nome -> needs_reauth)."""
    if not state_dir:
        return {}
    try:
        with _health_lock(secrets_dir, locked):
            return _read_health_unlocked(state_dir)
    except OSError as exc:
        log.warning("stato salute caselle non leggibile (%s)", type(exc).__name__)
        return {}


def set_account_health(state_dir: str | None, secrets_dir: str | None, name: str, status: str, *,
                       locked: bool = False) -> None:
    if not state_dir or status not in ALLOWED_HEALTH_STATUSES:
        return
    validate.account_id(name)
    with _health_lock(secrets_dir, locked):
        current = _read_health_unlocked(state_dir)
        if current.get(name) == status:
            return
        updated = {**current, name: status}
        write_json_atomic(os.path.join(state_dir, HEALTH_NAME), updated)


def clear_account_health(state_dir: str | None, secrets_dir: str | None, name: str, *,
                         locked: bool = False) -> None:
    if not state_dir:
        return
    with _health_lock(secrets_dir, locked):
        current = _read_health_unlocked(state_dir)
        if name not in current:
            return
        updated = {k: v for k, v in current.items() if k != name}
        write_json_atomic(os.path.join(state_dir, HEALTH_NAME), updated)


def prune_account_health(state_dir: str | None, secrets_dir: str | None, valid_names, *,
                         locked: bool = False) -> dict[str, str]:
    if not state_dir:
        return {}
    valid = set(valid_names)
    with _health_lock(secrets_dir, locked):
        current = _read_health_unlocked(state_dir)
        updated = {k: v for k, v in current.items() if k in valid}
        if updated != current:
            write_json_atomic(os.path.join(state_dir, HEALTH_NAME), updated)
        return updated


def effective_tools(ceiling, settings) -> frozenset:
    """Root fissa il tetto; la Setup UI può solo spegnere dentro il tetto, mai accendere oltre."""
    if not settings or "enabled_tools" not in settings:
        return ceiling
    try:
        return ceiling & parse_enabled_tools(settings["enabled_tools"])
    except ValueError as exc:
        raise ConfigError(str(exc)) from None


def build_account(name: str, item: dict, secrets_dir: str, providers: dict | None = None):
    check_account_item(name, item)
    if item["type"] in ("gmail", "outlook"):
        try:
            return oauth_account(item["type"], item, secrets_dir, providers)
        except KeyError as exc:
            raise ConfigError(f"account {name}: manca il campo {exc.args[0]}") from None
    return ImapPecProvider(
        address=item["address"], host=item["host"], port=item["port"],
        drafts_folder=item["drafts_folder"], sent_folder=item.get("sent_folder", "Sent"),
        password=file_secret(secrets_dir, validate.account_id(item["secret_name"])),
    )


def build(raw: dict, extra_accounts: dict | None = None, settings: dict | None = None) -> Config:
    try:
        ceiling = parse_enabled_tools(raw.get("enabled_tools"))
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    providers = check_providers(raw.get("providers"))
    entries = dict(raw.get("accounts", {}))
    for name in extra_accounts or {}:
        if name in entries:
            raise ConfigError(f"account {name}: definito sia in config.json sia in accounts.json")
    entries.update(extra_accounts or {})
    secrets_dir = raw.get("secrets_dir")
    accounts = {name: build_account(name, item, raw["secrets_dir"], providers)
                for name, item in entries.items()}
    missing_secrets = frozenset(
        name for name, item in entries.items()
        if secrets_dir and (sname := account_secret_name(item)) and not secret_exists(secrets_dir, sname)
    )
    return Config(
        socket_path=raw["socket_path"],
        socket_gid=raw.get("socket_gid"),
        allowed_uids=list(raw["allowed_uids"]),
        max_attachment_bytes=min(raw.get("max_attachment_bytes", DEFAULT_MAX_ATTACHMENT_BYTES),
                                 DEFAULT_MAX_ATTACHMENT_BYTES),
        accounts=accounts,
        enabled_tools=effective_tools(ceiling, settings),
        tools_ceiling=ceiling,
        accounts_file=raw.get("accounts_file"),
        keys_file=raw.get("keys_file"),
        secrets_dir=secrets_dir,
        missing_secrets=missing_secrets,
    )


def load(path: str) -> Config:
    require_root_owned(path)
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    accounts_file = raw.get("accounts_file")
    if accounts_file is not None and (not isinstance(accounts_file, str)
                                      or not os.path.isabs(accounts_file)):
        raise ConfigError("accounts_file deve essere un percorso assoluto")
    if raw.get("accounts") or accounts_file:
        require_secrets_dir(raw["secrets_dir"])
    keys_file = raw.setdefault("keys_file", os.path.join(os.path.dirname(path), "keys.json"))
    if not isinstance(keys_file, str) or not os.path.isabs(keys_file):
        raise ConfigError("keys_file deve essere un percorso assoluto")
    extra = load_accounts_file(accounts_file) if accounts_file else {}
    return build(raw, extra, load_settings(accounts_file))
