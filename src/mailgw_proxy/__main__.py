"""Avvio: tutto da argomenti o ambiente, nulla dai parametri del modello."""

import argparse
import io
import os
import pwd
import sys

from mailgw.service import DEFAULT_MAX_ATTACHMENT_BYTES

from .attachments import AttachmentStore
from .client import GatewayClient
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
        "--socket", default=os.environ.get("MAILGW_SOCKET", DEFAULT_SOCKET)
    )
    parser.add_argument(
        "--attachments-root", default=os.environ.get("MAILGW_ATTACHMENTS_ROOT")
    )
    parser.add_argument("--requester", default=os.environ.get("MAILGW_REQUESTER"))
    args = parser.parse_args(argv)
    proxy = McpProxy(
        GatewayClient(args.socket, server_uid(), args.requester),
        AttachmentStore(args.attachments_root, DEFAULT_MAX_ATTACHMENT_BYTES),
    )
    proxy.run(
        io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"),
        sys.stdout,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
