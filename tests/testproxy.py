"""SOLO TEST: proxy vero, ma il servizio atteso è l'utente corrente."""

import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)
from mailgw_proxy.__main__ import main  # noqa: E402

sys.exit(main(server_uid=os.getuid))
