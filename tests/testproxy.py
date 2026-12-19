"""SOLO TEST: proxy vero, ma il servizio atteso è l'utente corrente."""

import os
import sys


def _run() -> int:
    sys.dont_write_bytecode = True
    sys.path.insert(
        0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    )
    from mailgw_proxy.__main__ import main

    return main(server_uid=os.getuid)


if __name__ == "__main__":
    sys.exit(_run())
