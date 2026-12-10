"""SOLO demo: invia come un bot una richiesta di bozza finta e aspetta la decisione."""
from __future__ import annotations

import json
import socket
import struct
import sys

body = ("Testo di prova.\nA: nessuno@example.test\nOggetto: finto\n‮oirartnoc\n" + "riga\n" * 40)


def main(folder: str) -> int:
    with open(folder + "/bot-demo.token") as handle:
        token = handle.read()
    request = {"v": 1, "id": "1", "op": "create_draft", "token": token, "params": {
        "account_id": "demo", "to": ["primo@example.test", "secondo@example.org"],
        "subject": "Prova di approvazione", "body_text": body.replace("‮", "")}}
    payload = json.dumps(request).encode()
    for _ in range(6):  # ritenta finché è in attesa, come farebbe il proxy
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(folder + "/gate.sock")
            sock.sendall(struct.pack(">I", len(payload)) + payload)
            reply = sock.makefile("rb").read()[4:]
        answer = json.loads(reply)
        print(answer)
        if answer.get("ok") or answer["error"]["code"] != "APPROVAL_PENDING":
            return 0
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
