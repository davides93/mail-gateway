"""Avvio: tutto da argomenti o ambiente, nulla dai parametri del modello."""

import argparse
import io
import json
import os
import pwd
import shlex
import sys

from mailgw.gate import APP_REQUESTER, REQUESTER, validate_requester
from mailgw.service import DEFAULT_MAX_ATTACHMENT_BYTES

from .attachments import AttachmentStore
from .client import GatewayClient
from .diagnostics import (
    format_diagnostics_json,
    format_diagnostics_text,
    run_diagnostics,
)
from .http_transport import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    MCP_PATH,
    StreamableHttpServer,
    load_auth_token,
    validate_loopback_host,
)
from .mcp import McpProxy


def default_socket(platform: str | None = None) -> str:
    plat = sys.platform if platform is None else platform
    if plat.startswith("linux"):
        return "/run/mailgw/mailgw.sock"
    return "/var/db/mailgw-run/mailgw.sock"


DEFAULT_SOCKET = default_socket()
SERVICE_USER = "_mailgw"
SERVER_NAME = "mail-gateway"
# Fissata al repository: il nome del comando non è un pacchetto PyPI di questo progetto.
UVX_SOURCE = "git+https://github.com/davides93/mail-gateway"
PLACEHOLDER_HTTP_TOKEN = "YOUR_MAILGW_HTTP_TOKEN"
CONFIG_CLIENTS = (
    "claude-desktop",
    "cursor",
    "claude-code",
    "openmausbot",
    "codex",
    "vscode",
    "windsurf",
    "streamable-http",
)


def service_uid() -> int | None:
    try:
        return pwd.getpwnam(SERVICE_USER).pw_uid
    except KeyError:
        return None


def _format_http_url(host: str, port: int) -> str:
    display_host = f"[{host}]" if ":" in host else host
    return f"http://{display_host}:{port}{MCP_PATH}"


def _http_endpoint_url(host: str, port: int) -> str:
    normalized = validate_loopback_host(host)
    if not 0 <= port <= 65535:
        raise ValueError("porta non valida: deve essere compresa tra 0 e 65535")
    return _format_http_url(normalized, port)


def render_client_config(
    client: str,
    *,
    socket: str = DEFAULT_SOCKET,
    attachments_root: str | None = None,
    requester: str | None = None,
    read_only: bool = False,
    use_uvx: bool = False,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> str:
    if requester is not None:
        requester = validate_requester(requester)
    if client == "streamable-http":
        payload = {
            "mcpServers": {
                SERVER_NAME: {
                    "type": "http",
                    "url": _http_endpoint_url(host, port),
                    "headers": {
                        "Authorization": f"Bearer {PLACEHOLDER_HTTP_TOKEN}",
                    },
                }
            }
        }
        return json.dumps(payload, indent=2)
    proxy_args: list[str] = ["--read-only"] if read_only else []
    if attachments_root and not read_only:
        proxy_args.extend(["--attachments-root", attachments_root])
    if requester is not None:
        proxy_args.extend(["--requester", requester])
    if socket and socket != DEFAULT_SOCKET:
        proxy_args.extend(["--socket", socket])

    command = "uvx" if use_uvx else "mailgw-proxy"
    args = (
        ["--from", UVX_SOURCE, "mailgw-proxy", *proxy_args] if use_uvx else proxy_args
    )

    if client == "codex":
        return f'[mcp_servers.{SERVER_NAME}]\ncommand = "{command}"\nargs = {json.dumps(args)}'

    if client == "claude-code":
        return shlex.join(["claude", "mcp", "add", SERVER_NAME, "--", command, *args])

    if client == "vscode":
        payload = {
            "servers": {
                SERVER_NAME: {
                    "type": "stdio",
                    "command": command,
                    "args": args,
                }
            }
        }
        return json.dumps(payload, indent=2)

    if client in ("claude-desktop", "cursor", "openmausbot", "windsurf"):
        payload = {
            "mcpServers": {
                SERVER_NAME: {
                    "command": command,
                    "args": args,
                }
            }
        }
        return json.dumps(payload, indent=2)

    raise ValueError(f"Unsupported client: {client}")


def main(argv=None, server_uid=service_uid) -> int:
    parser = argparse.ArgumentParser(prog="mailgw-proxy")
    parser.add_argument(
        "--read-only", action="store_true", help="Esclude bozze e salvataggio allegati"
    )
    parser.add_argument(
        "--socket", default=os.environ.get("MAILGW_SOCKET", DEFAULT_SOCKET)
    )
    parser.add_argument(
        "--attachments-root", default=os.environ.get("MAILGW_ATTACHMENTS_ROOT")
    )
    parser.add_argument(
        "--requester",
        default=os.environ.get("MAILGW_REQUESTER"),
        help=(
            f"Etichetta del client ({REQUESTER.pattern}; '{APP_REQUESTER}' è riservato). "
            "Predefinito: MAILGW_REQUESTER o sconosciuto."
        ),
    )
    parser.add_argument(
        "--transport", choices=("stdio", "streamable-http"), default="stdio"
    )
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--auth-token-file", default=None)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verifica utente _mailgw, socket, tool MCP, caselle e cartella allegati ed esce.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Formatta l'output di --check come JSON.",
    )
    parser.add_argument(
        "--uvx",
        action="store_true",
        help="Genera comandi `uvx` che prendono mailgw-proxy dal repository, con --print-config.",
    )
    parser.add_argument(
        "--print-config",
        choices=CONFIG_CLIENTS,
        help="Stampa la configurazione MCP pronta da incollare per il client scelto ed esce.",
    )
    args = parser.parse_args(argv)
    if args.check and args.print_config:
        print(
            "mailgw_proxy: --check e --print-config sono reciprocamente esclusivi",
            file=sys.stderr,
        )
        return 2
    if args.json and not args.check:
        print(
            "mailgw_proxy: --json può essere usato solo insieme a --check",
            file=sys.stderr,
        )
        return 2
    if args.requester is not None:
        try:
            args.requester = validate_requester(args.requester)
        except ValueError as exc:
            print(f"mailgw_proxy: {exc}", file=sys.stderr)
            return 2
    if args.print_config:
        http_flags = []
        if args.transport == "streamable-http":
            http_flags.append("--transport streamable-http")
        if args.host is not None:
            http_flags.append("--host")
        if args.port is not None:
            http_flags.append("--port")
        if args.auth_token_file is not None:
            http_flags.append("--auth-token-file")
        if http_flags and args.print_config != "streamable-http":
            print(
                "mailgw_proxy: --print-config genera configurazioni stdio per questo client; "
                f"non compatibile con {', '.join(http_flags)}",
                file=sys.stderr,
            )
            return 2
        if (
            args.read_only
            and args.attachments_root
            and args.print_config != "streamable-http"
        ):
            print(
                "mailgw_proxy: avviso: --attachments-root ignorato con --read-only "
                "(save_attachment disabilitato in sola lettura)",
                file=sys.stderr,
            )
        try:
            rendered = render_client_config(
                args.print_config,
                socket=args.socket,
                attachments_root=args.attachments_root,
                requester=args.requester,
                read_only=args.read_only,
                use_uvx=args.uvx,
                host=DEFAULT_HOST if args.host is None else args.host,
                port=DEFAULT_PORT if args.port is None else args.port,
            )
        except ValueError as exc:
            print(f"mailgw_proxy: {exc}", file=sys.stderr)
            return 2
        sys.stdout.write(rendered + "\n")
        return 0
    if args.check:
        report = run_diagnostics(
            socket_path=args.socket,
            server_uid_fn=server_uid,
            attachments_root=args.attachments_root,
            requester=args.requester,
            read_only=args.read_only,
        )
        output = (
            format_diagnostics_json(report)
            if args.json
            else format_diagnostics_text(report)
        )
        sys.stdout.write(output + "\n")
        return 0 if report["ok"] else 1
    proxy = McpProxy(
        GatewayClient(args.socket, server_uid(), args.requester),
        AttachmentStore(args.attachments_root, DEFAULT_MAX_ATTACHMENT_BYTES),
        read_only=args.read_only,
    )
    if args.transport == "stdio":
        proxy.run(
            io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"),
            sys.stdout,
        )
        return 0
    raw_host = DEFAULT_HOST if args.host is None else args.host
    port = DEFAULT_PORT if args.port is None else args.port
    if not 0 <= port <= 65535:
        print(
            "mailgw_proxy: --port deve essere compreso tra 0 e 65535", file=sys.stderr
        )
        return 2
    try:
        host = validate_loopback_host(raw_host)
        token = load_auth_token(
            args.auth_token_file, os.environ.get("MAILGW_HTTP_TOKEN")
        )
    except ValueError as exc:
        print(f"mailgw_proxy: {exc}", file=sys.stderr)
        return 2
    server = StreamableHttpServer((host, port), proxy, token)
    mode = "read-only" if args.read_only else "read-write"
    print(
        f"mailgw_proxy: in ascolto su {_format_http_url(server.bound_host, server.bound_port)} ({mode})",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
