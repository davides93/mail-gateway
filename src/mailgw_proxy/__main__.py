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
from .http_transport import (
    DEFAULT_HOST,
    DEFAULT_PORT,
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
CONFIG_CLIENTS = ("claude-desktop", "cursor", "claude-code", "openmausbot", "codex")


def service_uid() -> int | None:
    try:
        return pwd.getpwnam(SERVICE_USER).pw_uid
    except KeyError:
        return None


def render_client_config(
    client: str,
    *,
    socket: str = DEFAULT_SOCKET,
    attachments_root: str | None = None,
    requester: str | None = None,
    read_only: bool = False,
) -> str:
    if requester is not None:
        requester = validate_requester(requester)
    proxy_args: list[str] = ["--read-only"] if read_only else []
    if attachments_root:
        proxy_args.extend(["--attachments-root", attachments_root])
    if requester is not None:
        proxy_args.extend(["--requester", requester])
    if socket and socket != DEFAULT_SOCKET:
        proxy_args.extend(["--socket", socket])

    if client == "codex":
        return f'[mcp_servers.{SERVER_NAME}]\ncommand = "mailgw-proxy"\nargs = {json.dumps(proxy_args)}'

    if client == "claude-code":
        return shlex.join(
            ["claude", "mcp", "add", SERVER_NAME, "--", "mailgw-proxy", *proxy_args]
        )

    if client in ("claude-desktop", "cursor", "openmausbot"):
        payload = {
            "mcpServers": {
                SERVER_NAME: {
                    "command": "mailgw-proxy",
                    "args": proxy_args,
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
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--auth-token-file", default=None)
    parser.add_argument(
        "--print-config",
        choices=CONFIG_CLIENTS,
        help="Stampa la configurazione MCP pronta da incollare per il client scelto ed esce.",
    )
    args = parser.parse_args(argv)
    if args.requester is not None:
        try:
            args.requester = validate_requester(args.requester)
        except ValueError as exc:
            print(f"mailgw_proxy: {exc}", file=sys.stderr)
            return 2
    if args.print_config:
        sys.stdout.write(
            render_client_config(
                args.print_config,
                socket=args.socket,
                attachments_root=args.attachments_root,
                requester=args.requester,
                read_only=args.read_only,
            )
            + "\n"
        )
        return 0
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
    if not 0 <= args.port <= 65535:
        print(
            "mailgw_proxy: --port deve essere compreso tra 0 e 65535", file=sys.stderr
        )
        return 2
    try:
        host = validate_loopback_host(args.host)
        token = load_auth_token(
            args.auth_token_file, os.environ.get("MAILGW_HTTP_TOKEN")
        )
    except ValueError as exc:
        print(f"mailgw_proxy: {exc}", file=sys.stderr)
        return 2
    server = StreamableHttpServer((host, args.port), proxy, token)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
