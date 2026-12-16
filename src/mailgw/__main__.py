import argparse
import json
import logging
import os
import signal
import sys

from . import config
from .appapi import AppApi
from .errors import ConfigError, GatewayError
from .gate import Gate
from .history import History
from .server import UnixServer
from .service import MailService
from .setup_ui import SetupApp
from .verify import load_keys

HISTORY_NAME = "history.sqlite3"


def build_app(
    config_path: str, cfg, service, load=None, setup_kwargs=None, **gate_kwargs
) -> AppApi:
    """Il gate davanti al servizio vero: è l'unica strada dal socket al servizio."""
    load = load or (lambda: config.load(config_path))
    state_dir = os.path.dirname(cfg.accounts_file) if cfg.accounts_file else None
    current = {"cfg": cfg}

    def reload(_state_dir=None):
        def fresh():
            current["cfg"] = load()
            return current["cfg"]

        return reload_all(service, fresh)

    history = History(os.path.join(state_dir, HISTORY_NAME) if state_dir else None)
    gate = Gate(
        service,
        gate_kwargs.pop("load_keys", lambda: load_keys(cfg.keys_file)),
        history,
        state_dir=state_dir,
        ceiling=lambda: current["cfg"].tools_ceiling,
        **gate_kwargs,
    )
    accounts = (
        SetupApp(config_path, reload_service=reload, **(setup_kwargs or {}))
        if state_dir
        else None
    )
    app = AppApi(gate, accounts)
    app.reload = reload
    return app


def reload_all(service, load) -> bool:
    """SIGHUP: rilegge config.json, accounts.json e settings.json e sostituisce account e strumenti.
    Se qualcosa non è valido resta tutto com'era: il servizio non resta mai a metà."""
    log = logging.getLogger("mailgw")
    try:
        cfg = load()
        service.reload(
            cfg.accounts, sorted(cfg.enabled_tools), cfg.max_attachment_bytes
        )
    except (ConfigError, GatewayError, OSError, ValueError, KeyError, TypeError) as exc:
        log.error(
            "ricarico fallito (%s): resta la configurazione precedente",
            type(exc).__name__,
        )
        return False
    log.info("configurazione ricaricata, account=%d", len(cfg.accounts))
    return True


def write_pidfile(accounts_file) -> None:
    """Se c'è la cartella di stato, il servizio scrive il proprio pid: la Setup UI (stesso utente
    di servizio) lo usa per mandare SIGHUP. Mai un errore fatale."""
    if not accounts_file:
        return
    path = os.path.join(os.path.dirname(accounts_file), config.PID_NAME)
    try:
        tmp = f"{path}.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(str(os.getpid()))
        os.replace(tmp, path)
    except OSError as exc:
        logging.getLogger("mailgw").warning(
            "pid file non scritto (%s)", type(exc).__name__
        )


def reload_enabled_tools(service, load) -> bool:
    """SIGHUP rilegge SOLO enabled_tools (account e segreti: riavvio). Se il file non è valido
    resta in vigore l'elenco precedente."""
    log = logging.getLogger("mailgw")
    try:
        service.set_enabled_tools(sorted(load().enabled_tools))
    except (ConfigError, GatewayError, OSError, ValueError, KeyError, TypeError) as exc:
        log.error(
            "ricarico strumenti fallito (%s): resta l'elenco precedente",
            type(exc).__name__,
        )
        return False
    log.info("strumenti attivi aggiornati")
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mailgw")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    log = logging.getLogger("mailgw")
    try:
        cfg = config.load(args.config)
        service = MailService(
            cfg.accounts,
            cfg.max_attachment_bytes,
            enabled_tools=sorted(cfg.enabled_tools),
        )
        app = build_app(args.config, cfg, service)
        server = UnixServer(
            cfg.socket_path, service, cfg.allowed_uids, cfg.socket_gid, app_api=app
        )
        server.bind()
        with open(args.config, encoding="utf-8") as handle:
            write_pidfile(json.load(handle).get("accounts_file"))
    except (ConfigError, GatewayError) as exc:
        log.error("avvio fallito: %s", exc)
        return 2
    except (OSError, ValueError, KeyError) as exc:
        log.error("avvio fallito: %s", type(exc).__name__)
        return 2

    def reload_tools(*_):
        app.reload()
        app.gate.bump()

    signal.signal(signal.SIGHUP, reload_tools)
    signal.signal(signal.SIGTERM, lambda *_: server.stop())
    signal.signal(signal.SIGINT, lambda *_: server.stop())
    log.info("in ascolto, account=%d", len(cfg.accounts))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
