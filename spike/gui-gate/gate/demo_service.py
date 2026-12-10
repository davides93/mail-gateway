"""Servizio finto per la demo: gate e verifica veri, nessuna posta. JSON a righe su stdin/stdout."""
from __future__ import annotations

import base64
import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # necessario con `-I`
from gate import Gate, GateError  # noqa: E402
from verify import pem_to_der, verify  # noqa: E402

lock = threading.Lock()


def emit(**event):
    with lock:
        print(json.dumps(event), flush=True)


def main():
    key = {}
    gate = Gate(lambda op, params: {"fake": True},
                lambda message, signature: verify(key["pem"], message, signature),
                describe=lambda op, params: {"casella": "esempio@example.test"})

    def request():
        try:
            gate.dispatch(os.getuid(), "create_draft", {
                "account_id": "esempio", "to": ["destinatario@example.test"],
                "subject": "Prova di approvazione", "body_text": "Testo finto. Nessuna bozza viene creata."})
            emit(event="executed")
        except GateError as exc:
            emit(event="request_failed", code=exc.code)

    last = None
    for line in sys.stdin:
        try:
            command = json.loads(line)
            if command["cmd"] == "register":  # solo demo: nel prodotto la scrive register-key, da root
                pem = command["pem"].encode()
                pem_to_der(pem + b"\n")
                key["pem"] = pem + b"\n"
            elif command["cmd"] == "request":
                threading.Thread(target=request, daemon=True).start()
                while not gate.pending():
                    threading.Event().wait(0.05)
                emit(event="pending", **gate.pending()[0])
            elif command["cmd"] == "approve":
                last = command["nonce"], base64.b64decode(command["signature"])
                gate.approve(*last)
                emit(event="approved")
            elif command["cmd"] == "replay":
                gate.approve(*last)
                emit(event="replay_accepted")
            elif command["cmd"] == "deny":
                gate.deny(command["nonce"])
        except GateError as exc:
            emit(event="rejected", code=exc.code)


if __name__ == "__main__":
    main()
