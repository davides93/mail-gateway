import argparse
import logging
import signal
import sys

from . import config
from .errors import ConfigError, GatewayError
from .server import UnixServer
from .service import MailService


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mailgw")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    log = logging.getLogger("mailgw")
    try:
        cfg = config.load(args.config)
        server = UnixServer(cfg.socket_path, MailService(cfg.accounts, cfg.max_attachment_bytes),
                            cfg.allowed_uids, cfg.socket_gid)
        server.bind()
    except (ConfigError, GatewayError) as exc:
        log.error("avvio fallito: %s", exc)
        return 2
    except (OSError, ValueError, KeyError) as exc:
        log.error("avvio fallito: %s", type(exc).__name__)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: server.stop())
    signal.signal(signal.SIGINT, lambda *_: server.stop())
    log.info("in ascolto, account=%d", len(cfg.accounts))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
