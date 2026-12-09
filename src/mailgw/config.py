"""Configurazione di produzione: JSON di root, senza segreti. Endpoint fissati nel codice."""
import json
import os
import stat
from dataclasses import dataclass

from . import validate
from .errors import ConfigError, GatewayError
from .providers import gmail, oauth, outlook
from .providers.http import HttpTransport
from .providers.imap_pec import ImapPecProvider
from .service import DEFAULT_MAX_ATTACHMENT_BYTES


@dataclass
class Config:
    socket_path: str
    socket_gid: int | None
    allowed_uids: list[int]
    max_attachment_bytes: int
    accounts: dict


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


def require_root_owned(path: str) -> None:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ConfigError(f"{path}: deve essere un file di root non scrivibile da altri")


def require_secrets_dir(path: str) -> None:
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ConfigError(f"{path}: deve essere una cartella del servizio, modo 0700")


def oauth_account(kind: str, item: dict, secrets: str):
    """Gmail e Outlook. Gli endpoint sono costanti: la configurazione non li cambia."""
    def secret(key):
        return file_secret(secrets, validate.account_id(item[key]))

    if kind == "gmail":
        module, cls = gmail, gmail.GmailProvider
        url, hosts = oauth.GOOGLE_TOKEN_URL, oauth.GOOGLE_HOSTS
        client_secret = secret("client_secret_name")
    else:
        module, cls = outlook, outlook.OutlookProvider
        url, hosts = oauth.microsoft_token_url(item["tenant"]), oauth.MICROSOFT_HOSTS
        # Le app "public client" di Microsoft non hanno un client secret.
        client_secret = secret("client_secret_name") if "client_secret_name" in item else None
    source = oauth.OAuthToken(url, hosts, secret("client_id_name"),
                              secret("refresh_token_name"), client_secret,
                              forbid_send_scope=kind == "outlook")
    transport = HttpTransport(module.BASE_URL, module.ALLOWED_HOSTS, module.ROUTES,
                              source.token, refresh=source.refresh)
    return cls(item["address"], transport)


def build(raw: dict) -> Config:
    accounts = {}
    for name, item in raw.get("accounts", {}).items():
        validate.account_id(name)
        if item.get("type") in ("gmail", "outlook"):
            try:
                accounts[name] = oauth_account(item["type"], item, raw["secrets_dir"])
            except KeyError as exc:
                raise ConfigError(f"account {name}: manca il campo {exc.args[0]}") from None
            continue
        if item.get("type") != "pec":
            raise ConfigError(f"account {name}: tipo non supportato")
        accounts[name] = ImapPecProvider(
            address=item["address"], host=item["host"], port=item["port"],
            drafts_folder=item["drafts_folder"], sent_folder=item.get("sent_folder", "Sent"),
            password=file_secret(raw["secrets_dir"], validate.account_id(item["secret_name"])),
        )
    return Config(
        socket_path=raw["socket_path"],
        socket_gid=raw.get("socket_gid"),
        allowed_uids=list(raw["allowed_uids"]),
        max_attachment_bytes=min(raw.get("max_attachment_bytes", DEFAULT_MAX_ATTACHMENT_BYTES),
                                 DEFAULT_MAX_ATTACHMENT_BYTES),
        accounts=accounts,
    )


def load(path: str) -> Config:
    require_root_owned(path)
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    if raw.get("accounts"):
        require_secrets_dir(raw["secrets_dir"])
    return build(raw)
