"""Avvio: tutto da argomenti o ambiente, nulla dai parametri del modello."""
import argparse
import io
import json
import os
import pwd
import shlex
import sys

from mailgw.service import DEFAULT_MAX_ATTACHMENT_BYTES

from .attachments import AttachmentStore
from .client import GatewayClient
from .mcp import McpProxy

DEFAULT_SOCKET = "/var/db/mailgw-run/mailgw.sock"
SERVICE_USER = "_mailgw"
SERVER_NAME = "mail-gateway"
CONFIG_CLIENTS = ("claude-desktop", "cursor", "claude-code", "openmausbot")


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
) -> str:
    proxy_args: list[str] = []
    if attachments_root:
        proxy_args.extend(["--attachments-root", attachments_root])
    if requester:
        proxy_args.extend(["--requester", requester])
    if socket and socket != DEFAULT_SOCKET:
        proxy_args.extend(["--socket", socket])

    if client == "claude-code":
        return shlex.join(["claude", "mcp", "add", SERVER_NAME, "--", "mailgw-proxy", *proxy_args])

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
    parser.add_argument("--socket", default=os.environ.get("MAILGW_SOCKET", DEFAULT_SOCKET))
    parser.add_argument("--attachments-root", default=os.environ.get("MAILGW_ATTACHMENTS_ROOT"))
    parser.add_argument("--requester", default=os.environ.get("MAILGW_REQUESTER"))
    parser.add_argument(
        "--print-config",
        choices=CONFIG_CLIENTS,
        help="Stampa la configurazione MCP pronta da incollare per il client scelto ed esce.",
    )
    args = parser.parse_args(argv)
    if args.print_config:
        sys.stdout.write(
            render_client_config(
                args.print_config,
                socket=args.socket,
                attachments_root=args.attachments_root,
                requester=args.requester,
            )
            + "\n"
        )
        return 0
    proxy = McpProxy(GatewayClient(args.socket, server_uid(), args.requester),
                     AttachmentStore(args.attachments_root, DEFAULT_MAX_ATTACHMENT_BYTES))
    proxy.run(io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
