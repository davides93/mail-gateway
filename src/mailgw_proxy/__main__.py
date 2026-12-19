"""Avvio: tutto da argomenti o ambiente, nulla dai parametri del modello."""

import argparse
import io
import os
import pwd
import sys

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

DEFAULT_SOCKET = "/var/db/mailgw-run/mailgw.sock"
SERVICE_USER = "_mailgw"


def service_uid() -> int | None:
    try:
        return pwd.getpwnam(SERVICE_USER).pw_uid
    except KeyError:
        return None


def main(argv=None, server_uid=service_uid) -> int:
    parser = argparse.ArgumentParser(prog="mailgw_proxy")
    parser.add_argument(
        "--read-only", action="store_true", help="Esclude bozze e salvataggio allegati"
    )
    parser.add_argument(
        "--socket", default=os.environ.get("MAILGW_SOCKET", DEFAULT_SOCKET)
    )
    parser.add_argument(
        "--attachments-root", default=os.environ.get("MAILGW_ATTACHMENTS_ROOT")
    )
    parser.add_argument("--requester", default=os.environ.get("MAILGW_REQUESTER"))
    parser.add_argument(
        "--transport", choices=("stdio", "streamable-http"), default="stdio"
    )
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--auth-token-file", default=None)
    args = parser.parse_args(argv)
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
