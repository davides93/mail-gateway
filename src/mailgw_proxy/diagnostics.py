"""Diagnostica CLI di sola lettura per mailgw-proxy (--check)."""

import errno
import json
import os
import stat
from collections.abc import Callable

from mailgw.service import DEFAULT_MAX_ATTACHMENT_BYTES

from .attachments import SUBDIR, AttachmentStore
from .client import GatewayClient
from .mcp import READ_ONLY_TOOLS, TOOL_SCHEMA, McpProxy

SERVICE_USER = "_mailgw"


def _remediation_hint(message: str) -> str:
    lower = message.lower()
    if "mailgwclients" in lower or "accesso al socket negato" in lower:
        return "aggiungi l'utente al gruppo mailgwclients, poi esci e rientra nella sessione"
    if "_mailgw" in lower and "non trovato" in lower:
        return "esegui deploy/install.sh (con sudo) per creare l'utente _mailgw e installare il servizio"
    if "identità" in lower:
        return "il socket non appartiene a _mailgw: verifica --socket e lo stato del servizio mailgw"
    if "assente" in lower or "rifiutata" in lower:
        return "avvia o riavvia il servizio _mailgw (launchctl / deploy/install.sh) e verifica --socket"
    if "tempo scaduto" in lower:
        return "il servizio mailgw non ha risposto in tempo: controlla i log del servizio e riprova"
    return "verifica che il servizio _mailgw sia avviato e controlla i log del servizio"


def _check_dir_readonly(
    path: str, *, dir_fd: int | None = None
) -> tuple[bool, str, str | None]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            return (
                False,
                "il percorso non è una cartella reale",
                "usa una cartella reale (non un file o collegamento simbolico) con permessi 0700",
            )
        if info.st_uid != os.geteuid():
            return (
                False,
                f"proprietario non valido (uid={info.st_uid}, atteso uid={os.geteuid()})",
                "imposta il tuo utente come proprietario della cartella e applica chmod 700",
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            return (
                False,
                f"permessi troppo larghi (0{mode:03o}, atteso 0700)",
                f"restringi i permessi con: chmod 700 {path}",
            )
        return True, f"cartella valida (uid={info.st_uid}, modo 0{mode:03o})", None
    finally:
        os.close(fd)


def check_attachments_root(attachments_root: str) -> dict:
    """Verifica sola lettura di --attachments-root senza creare file o sottocartelle."""
    if not os.path.isabs(attachments_root):
        return {
            "name": "attachments_root",
            "ok": False,
            "detail": "percorso relativo non consentito",
            "hint": "imposta un percorso assoluto per --attachments-root",
        }
    try:
        ok, detail, hint = _check_dir_readonly(attachments_root)
        if not ok:
            return {
                "name": "attachments_root",
                "ok": False,
                "detail": detail,
                "hint": hint,
            }
        root_fd = os.open(
            attachments_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            try:
                sub_ok, sub_detail, sub_hint = _check_dir_readonly(
                    SUBDIR, dir_fd=root_fd
                )
            except FileNotFoundError:
                return {
                    "name": "attachments_root",
                    "ok": True,
                    "detail": detail,
                    "hint": None,
                }
            if not sub_ok:
                return {
                    "name": "attachments_root",
                    "ok": False,
                    "detail": f"sottocartella {SUBDIR}: {sub_detail}",
                    "hint": sub_hint,
                }
            return {
                "name": "attachments_root",
                "ok": True,
                "detail": detail,
                "hint": None,
            }
        finally:
            os.close(root_fd)
    except FileNotFoundError:
        return {
            "name": "attachments_root",
            "ok": False,
            "detail": "cartella allegati inesistente",
            "hint": f"crea la cartella con: mkdir -m 700 {attachments_root}",
        }
    except PermissionError:
        return {
            "name": "attachments_root",
            "ok": False,
            "detail": "accesso negato alla cartella allegati",
            "hint": "verifica proprietario e permessi 0700 sulla cartella allegati",
        }
    except NotADirectoryError:
        return {
            "name": "attachments_root",
            "ok": False,
            "detail": "il percorso non è una cartella reale",
            "hint": "sostituisci il percorso con una cartella reale con permessi 0700",
        }
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return {
                "name": "attachments_root",
                "ok": False,
                "detail": "il percorso è un collegamento simbolico non consentito",
                "hint": "usa una cartella reale (non un symlink) con permessi 0700",
            }
        return {
            "name": "attachments_root",
            "ok": False,
            "detail": "cartella allegati non accessibile",
            "hint": "verifica che la cartella esista, appartenga al tuo utente e abbia permessi 0700",
        }


def run_diagnostics(
    *,
    socket_path: str,
    server_uid_fn: Callable[[], int | None],
    attachments_root: str | None = None,
    requester: str | None = None,
    read_only: bool = False,
) -> dict:
    """Esegue controlli di sola lettura su _mailgw, socket, MCP e allegati."""
    checks: list[dict] = []
    accounts: list[dict] = []

    # 1. Risoluzione utente di servizio _mailgw
    uid = server_uid_fn()
    if uid is not None:
        checks.append(
            {
                "name": "service_user",
                "ok": True,
                "detail": f"utente {SERVICE_USER} risolto (uid={uid})",
                "hint": None,
            }
        )
    else:
        checks.append(
            {
                "name": "service_user",
                "ok": False,
                "detail": f"utente di servizio {SERVICE_USER} non trovato",
                "hint": "esegui deploy/install.sh (con sudo) per creare l'utente _mailgw e installare il servizio",
            }
        )

    proxy = McpProxy(
        GatewayClient(socket_path, uid, requester),
        AttachmentStore(attachments_root, DEFAULT_MAX_ATTACHMENT_BYTES),
        read_only=read_only,
    )

    # 2. Handshake MCP initialize
    init = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mailgw-check", "version": "0.1.0"},
            },
        }
    )
    init_ok = (
        isinstance(init, dict)
        and "result" in init
        and "tools" in init["result"].get("capabilities", {})
    )
    if isinstance(init, dict) and init_ok:
        proto = init["result"].get("protocolVersion", "")
        checks.append(
            {
                "name": "mcp_initialize",
                "ok": True,
                "detail": f"handshake MCP riuscito (protocolVersion={proto})",
                "hint": None,
            }
        )
    else:
        checks.append(
            {
                "name": "mcp_initialize",
                "ok": False,
                "detail": "handshake MCP fallito",
                "hint": "verifica l'installazione del pacchetto mailgw-proxy",
            }
        )

    # 3. Socket Unix, verifica peer_uid e tools/list (tramite GatewayClient.call("get_capabilities"))
    service_reachable = False
    last_service_hint = "esegui deploy/install.sh (con sudo) per installare e avviare il servizio _mailgw"
    if uid is None:
        checks.append(
            {
                "name": "socket_and_tools",
                "ok": False,
                "detail": "saltato: impossibile verificare socket e peer_uid senza utente _mailgw",
                "hint": last_service_hint,
            }
        )
    else:
        tools_resp = proxy.handle(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        if not isinstance(tools_resp, dict) or "error" in tools_resp:
            err_msg = (
                tools_resp.get("error", {}).get("message", "servizio non disponibile")
                if isinstance(tools_resp, dict)
                else "risposta MCP non valida"
            )
            last_service_hint = _remediation_hint(err_msg)
            checks.append(
                {
                    "name": "socket_and_tools",
                    "ok": False,
                    "detail": err_msg,
                    "hint": last_service_hint,
                }
            )
        else:
            service_reachable = True
            tools = tools_resp.get("result", {}).get("tools", [])
            names = {
                t["name"]
                for t in tools
                if isinstance(t, dict) and isinstance(t.get("name"), str)
            }
            allowed = READ_ONLY_TOOLS if read_only else set(TOOL_SCHEMA)
            if names and names <= allowed and "list_accounts" in names:
                checks.append(
                    {
                        "name": "socket_and_tools",
                        "ok": True,
                        "detail": f"socket e peer_uid verificati; {len(names)} tool MCP attivi ({', '.join(sorted(names))})",
                        "hint": None,
                    }
                )
            else:
                checks.append(
                    {
                        "name": "socket_and_tools",
                        "ok": False,
                        "detail": f"insieme tool MCP inatteso ({', '.join(sorted(names)) or 'nessuno'})",
                        "hint": "verifica che il servizio mailgw e mailgw-proxy siano alla stessa versione",
                    }
                )

    # 4. Chiamata list_accounts
    if not service_reachable:
        checks.append(
            {
                "name": "list_accounts",
                "ok": False,
                "detail": "saltato: servizio mailgw non raggiungibile",
                "hint": last_service_hint,
            }
        )
    else:
        acct_resp = proxy.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_accounts", "arguments": {}},
            }
        )
        result = acct_resp.get("result", {}) if isinstance(acct_resp, dict) else {}
        content = result.get("content", [])
        raw_text = (
            content[0].get("text", "{}")
            if content and isinstance(content[0], dict)
            else "{}"
        )
        try:
            body = json.loads(raw_text)
        except ValueError:
            body = {}
        if (
            not result.get("isError")
            and isinstance(body, dict)
            and isinstance(body.get("accounts"), list)
        ):
            accounts = [
                {
                    "account_id": a.get("account_id"),
                    "provider": a.get("provider"),
                    "status": a.get("status"),
                }
                for a in body["accounts"]
                if isinstance(a, dict)
            ]
            if accounts:
                summary = ", ".join(
                    f"{a['account_id']} ({a['provider']}: {a['status']})"
                    for a in accounts
                )
                detail = f"{len(accounts)} caselle: {summary}"
            else:
                detail = "0 caselle configurate (usa MailGateway.app per aggiungere una casella)"
            checks.append(
                {
                    "name": "list_accounts",
                    "ok": True,
                    "detail": detail,
                    "hint": None,
                }
            )
        else:
            err = body.get("error", {}) if isinstance(body, dict) else {}
            code = err.get("code", "UNKNOWN")
            msg = err.get("message", "errore list_accounts")
            checks.append(
                {
                    "name": "list_accounts",
                    "ok": False,
                    "detail": f"{code}: {msg}",
                    "hint": _remediation_hint(msg),
                }
            )

    # 5. Verifica opzionale --attachments-root (sola lettura)
    if attachments_root is not None:
        checks.append(check_attachments_root(attachments_root))

    return {
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "accounts": accounts,
    }


def format_diagnostics_text(report: dict) -> str:
    lines: list[str] = []
    for check in report["checks"]:
        prefix = "OK  " if check["ok"] else "FAIL"
        lines.append(f"{prefix} {check['name']}: {check['detail']}")
        if not check["ok"] and check.get("hint"):
            lines.append(f"     hint: {check['hint']}")
    return "\n".join(lines)


def format_diagnostics_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)
