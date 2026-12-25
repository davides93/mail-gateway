"""Prova dal vivo (sola lettura) del proxy contro il servizio installato.

    .venv/bin/python tools/live_check.py [--read-only] [--socket PATH] [--attachments-root DIR]

Avvia il proxy esattamente come lo avvierebbe OpenMausBot, fa initialize, tools/list e
list_accounts, e stampa solo l'esito. Non scrive file, non usa segreti.
"""

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KNOWN_TOOLS = frozenset(
    {
        "list_accounts",
        "list_folders",
        "search_messages",
        "read_message",
        "read_messages",
        "read_thread",
        "list_attachments",
        "read_attachment_text",
        "save_attachment",
        "create_draft",
    }
)
READ_ONLY_TOOLS = frozenset(
    {
        "list_accounts",
        "list_folders",
        "search_messages",
        "read_message",
        "read_messages",
        "read_thread",
        "list_attachments",
        "read_attachment_text",
    }
)
WRITE_TOOLS = KNOWN_TOOLS - READ_ONLY_TOOLS


def _extract_result(reply, label: str) -> tuple[dict | None, str | None]:
    if not isinstance(reply, dict):
        return None, f"{label}: risposta JSON-RPC non valida"
    if "error" in reply:
        err = reply["error"]
        if isinstance(err, dict):
            code = err.get("code", "?")
            message = err.get("message", "errore sconosciuto")
            return None, f"{label}: JSON-RPC error {code}: {message}"
        return None, f"{label}: JSON-RPC error: {err}"
    result = reply.get("result")
    if not isinstance(result, dict):
        return None, f"{label}: risposta JSON-RPC priva di result"
    return result, None


def main(argv=None, *, proxy_cmd=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attachments-root")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Avvia il proxy in modalità sola lettura (--read-only)",
    )
    parser.add_argument("--socket", help="Percorso del socket Unix del servizio mailgw")
    args = parser.parse_args(argv)

    cmd = (
        list(proxy_cmd)
        if proxy_cmd is not None
        else [sys.executable, "-B", "-s", "-m", "mailgw_proxy"]
    )
    if args.read_only:
        cmd.append("--read-only")
    if args.socket:
        cmd += ["--socket", args.socket]
    if args.attachments_root:
        cmd += ["--attachments-root", args.attachments_root]

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={
            "PYTHONPATH": os.path.join(ROOT, "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    ok = True
    req_id = 0

    def rpc(method, params=None, notify=False):
        nonlocal req_id
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            req_id += 1
            message["id"] = req_id
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
        if notify:
            return None
        line = proc.stdout.readline()
        if not line:
            return {
                "error": {
                    "code": "EOF",
                    "message": "il proxy ha chiuso stdout senza rispondere",
                }
            }
        try:
            return json.loads(line)
        except json.JSONDecodeError as exc:
            return {
                "error": {
                    "code": "PARSE",
                    "message": f"risposta non JSON dal proxy: {exc}",
                }
            }

    def check(label, condition):
        nonlocal ok
        ok &= bool(condition)
        print(("OK   " if condition else "FAIL ") + label)

    try:
        init_reply = rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "live-check", "version": "0"},
            },
        )
        init_result, init_err = _extract_result(init_reply, "initialize")
        if init_err:
            check(init_err, False)
            return 1
        check("initialize", "tools" in init_result.get("capabilities", {}))
        rpc("notifications/initialized", notify=True)

        tools_reply = rpc("tools/list")
        tools_result, tools_err = _extract_result(tools_reply, "tools/list")
        if tools_err:
            check(tools_err, False)
            return 1

        raw_tools = tools_result.get("tools")
        if not isinstance(raw_tools, list):
            check("tools/list: campo tools non valido", False)
            return 1

        names = {
            t["name"]
            for t in raw_tools
            if isinstance(t, dict) and isinstance(t.get("name"), str)
        }
        unknown = sorted(names - KNOWN_TOOLS)
        disallowed_in_ro = sorted(names - READ_ONLY_TOOLS) if args.read_only else []
        tools_valid = bool(names) and not unknown and not disallowed_in_ro
        if unknown:
            check(f"tools/list: tool sconosciuti ({', '.join(unknown)})", False)
        elif disallowed_in_ro:
            check(
                f"tools/list: tool non consentiti in --read-only ({', '.join(disallowed_in_ro)})",
                False,
            )
        elif not names:
            check("tools/list: nessuno strumento abilitato", False)
        else:
            check(
                f"tools/list = {len(names)}/{len(KNOWN_TOOLS)} tool validi", tools_valid
            )
            missing = sorted(KNOWN_TOOLS - names)
            if missing:
                if args.read_only and set(missing) == WRITE_TOOLS:
                    print(f"info: tool omessi per --read-only: {', '.join(missing)}")
                else:
                    reasons = []
                    if args.read_only and (set(missing) & WRITE_TOOLS):
                        reasons.append("modalità --read-only")
                    if set(missing) & WRITE_TOOLS:
                        reasons.append(
                            "chiavi di MailGateway.app non ancora registrate (tool in modalità Chiedi)"
                        )
                    reasons.append(
                        "tool disabilitati nella configurazione del servizio"
                    )
                    print(
                        f"info: tool opzionali assenti ({', '.join(missing)}): "
                        + "; ".join(reasons)
                    )

        call_reply = rpc("tools/call", {"name": "list_accounts", "arguments": {}})
        call_result, call_err = _extract_result(call_reply, "list_accounts")
        if call_err:
            check(call_err, False)
            return 1

        is_error = bool(call_result.get("isError"))
        content = call_result.get("content")
        body = None
        if (
            isinstance(content, list)
            and content
            and isinstance(content[0], dict)
            and isinstance(content[0].get("text"), str)
        ):
            try:
                body = json.loads(content[0]["text"])
            except json.JSONDecodeError:
                body = None
        if not isinstance(body, dict):
            check("list_accounts: payload di risposta non valido", False)
            return 1

        check(
            "list_accounts risponde dal servizio", not is_error and "accounts" in body
        )
        if not is_error:
            print(
                "accounts:",
                [
                    (a["account_id"], a["provider"], a["status"])
                    for a in body.get("accounts", [])
                ],
            )
        else:
            err_info = (
                body.get("error", {}) if isinstance(body.get("error"), dict) else {}
            )
            print("accounts error:", err_info.get("code"), err_info.get("message", ""))
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        err = proc.stderr.read().strip() if proc.stderr else ""
        if proc.stdout and not proc.stdout.closed:
            proc.stdout.close()
        if proc.stderr and not proc.stderr.closed:
            proc.stderr.close()
        if err:
            print("stderr del proxy:", err[:300])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
