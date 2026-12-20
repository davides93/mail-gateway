"""Prova dal vivo (sola lettura) del proxy contro il servizio installato.

    .venv/bin/python tools/live_check.py [--attachments-root DIR]

Avvia il proxy esattamente come lo avvierebbe OpenMausBot, fa initialize, tools/list e
list_accounts, e stampa solo l'esito. Non scrive file, non usa segreti.
"""

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_TOOLS = {
    "list_accounts",
    "list_folders",
    "search_messages",
    "read_message",
    "read_messages",
    "list_attachments",
    "save_attachment",
    "create_draft",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attachments-root")
    args = parser.parse_args()
    argv = [sys.executable, "-B", "-s", "-m", "mailgw_proxy"]
    if args.attachments_root:
        argv += ["--attachments-root", args.attachments_root]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"PYTHONPATH": os.path.join(ROOT, "src"), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    ok = True

    def rpc(method, params=None, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            message["id"] = rpc.n = getattr(rpc, "n", 0) + 1
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
        return None if notify else json.loads(proc.stdout.readline())

    def check(label, condition):
        nonlocal ok
        ok &= bool(condition)
        print(("OK   " if condition else "FAIL ") + label)

    init = rpc(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "live-check", "version": "0"},
        },
    )
    check(
        "initialize",
        "result" in init and "tools" in init["result"].get("capabilities", {}),
    )
    rpc("notifications/initialized", notify=True)
    names = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
    check(f"tools/list = i 8 tool attesi ({len(names)})", names == EXPECTED_TOOLS)
    reply = rpc("tools/call", {"name": "list_accounts", "arguments": {}})["result"]
    body = json.loads(reply["content"][0]["text"])
    check(
        "list_accounts risponde dal servizio",
        not reply["isError"] and "accounts" in body,
    )
    print(
        "accounts:",
        [
            (a["account_id"], a["provider"], a["status"])
            for a in body.get("accounts", [])
        ]
        if not reply["isError"]
        else body.get("error", {}).get("code"),
    )
    proc.stdin.close()
    proc.wait(timeout=5)
    err = proc.stderr.read().strip()
    proc.stdout.close()
    proc.stderr.close()
    if err:
        print("stderr del proxy:", err[:300])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
