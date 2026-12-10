"""SOLO demo e test: gate vero + MailService vero + casella finta in memoria. Nessuna posta.

Uso: demo_server.py CARTELLA. La cartella (privata) riceve gate.sock, token e, dalla app demo,
keys.json con le chiavi pubbliche effimere.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "src")]

from gate import Gate, token_hash  # noqa: E402
from precheck import make_precheck  # noqa: E402
import server  # noqa: E402
from verify import KeyError_, load_keys, verify  # noqa: E402
from mailgw.service import MailService  # noqa: E402


class FakeProvider:
    kind, address, supports_reply = "imap", "demo@example.test", False

    def create_draft(self, draft):
        print("bozza FINTA registrata in memoria per", len(draft.to), "destinatari", flush=True)


def main(folder: str) -> None:
    folder = os.path.realpath(folder)
    keys = os.path.join(folder, "keys.json")

    def check(index):
        def run(message, signature):
            try:
                pem = load_keys(keys, owner_uid=os.getuid())[index]
            except KeyError_:
                return False
            return verify(pem, message, signature)
        return run

    tokens = {}
    for name in ("bot-demo", "bot-altro"):
        token = secrets.token_hex(32)
        tokens[token_hash(token)] = name
        fd = os.open(os.path.join(folder, name + ".token"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(token)
    service = MailService({"demo": FakeProvider()})
    gate = Gate(service.dispatch, check(0), verify_channel=check(1), tokens=tokens,
                precheck=make_precheck(service))
    sock = server.listen(os.path.join(folder, "gate.sock"))
    print("demo pronta in", folder, flush=True)
    server.serve(gate, sock, frozenset({os.getuid()}))


if __name__ == "__main__":
    main(sys.argv[1])
