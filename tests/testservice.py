"""SOLO TEST, per la suite di Rigel: servizio con IMAP in chiaro su 127.0.0.1.

    MAILGW_SOCKET=... MAILGW_TEST_CONFIG=... python tests/testservice.py

Rilegge MAILGW_TEST_CONFIG quando cambia (la suite lo riscrive a ogni test).
"""

import json
import logging
import os
import signal
import sys


class ReloadingService:
    def __init__(self, path):
        from mailgw.service import MailService

        self._path, self._text, self._service = path, None, MailService({})

    def _current(self):
        from mailgw.errors import GatewayError
        from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
        from mailgw.service import MailService

        try:
            with open(self._path, encoding="utf-8") as handle:
                text = handle.read()
            if text != self._text:
                cfg = json.loads(text)
                imap = cfg["imap"]
                if imap["host"] != "127.0.0.1":
                    raise GatewayError("INTERNAL", "in prova è ammesso solo 127.0.0.1")
                endpoint = (imap["host"], imap["port"])
                provider = ImapPecProvider(
                    "finto@example.invalid",
                    *endpoint,
                    "Drafts",
                    lambda: imap["password"],
                    allowed_endpoints=frozenset({endpoint}),
                    connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
                )
                self._service, self._text = (
                    MailService({cfg["account_id"]: provider}),
                    text,
                )
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        return self._service

    def has_account(self, name):
        return self._current().has_account(name)

    def dispatch(self, operation, params):
        return self._current().dispatch(operation, params)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(
        0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    )
    from mailgw.server import UnixServer

    logging.basicConfig(level=logging.INFO)
    server = UnixServer(
        os.environ["MAILGW_SOCKET"],
        ReloadingService(os.environ["MAILGW_TEST_CONFIG"]),
        [os.getuid()],
    )
    server.bind()
    signal.signal(signal.SIGTERM, lambda *_: server.stop())
    server.serve_forever()
