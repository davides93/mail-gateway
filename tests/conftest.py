import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from fakes import fake_http, fake_imap, hostile_email
from mailgw.providers import gmail, outlook
from mailgw.providers.http import HttpTransport
from mailgw.providers.imap_pec import GuardedIMAP4, ImapPecProvider
from mailgw.server import UnixServer
from mailgw.service import MailService

SRC = Path(__file__).resolve().parents[1] / "src"
FAKE_SECRET = "segreto-finto"

# The default queue holds 5 connections: when a test opens more at once, macOS resets the extra ones
# and the client sees a false "provider unreachable".
socketserver.TCPServer.request_queue_size = 128


def http_provider(module, cls, server):
    port = server.server_address[1]
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        module.ROUTES,
        lambda: FAKE_SECRET,
        allow_loopback_http=True,
    )
    return cls("io@example.test", transport)


def imap_provider(server):
    endpoint = ("127.0.0.1", server.server_address[1])
    return ImapPecProvider(
        "io@pec.example.test",
        *endpoint,
        "Bozze",
        lambda: FAKE_SECRET,
        allowed_endpoints=frozenset({endpoint}),
        connect=lambda h, p: GuardedIMAP4(h, p, timeout=5),
    )


class Proxy:
    """Il proxy vero, in un processo separato, comandato via stdio."""

    def __init__(self, socket_path, task_dir, launcher=("tests/testproxy.py",)):
        argv = [sys.executable, *launcher, "--socket", socket_path]
        if task_dir:
            argv += ["--attachments-root", str(task_dir)]
        self.process = subprocess.Popen(
            argv,
            cwd=SRC.parent,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={"PYTHONPATH": str(SRC), "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.next_id = 0

    def rpc(self, method, params=None):
        self.next_id += 1
        self.process.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": self.next_id,
                    "method": method,
                    "params": params or {},
                }
            )
            + "\n"
        )
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def tool(self, name, **arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})[
            "result"
        ]
        return result["isError"], json.loads(result["content"][0]["text"])

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=5)
        self.process.stdout.close()
        self.process.stderr.close()


@pytest.fixture
def short_dir():
    # I percorsi dei socket Unix hanno un limite di ~104 byte: serve una cartella breve.
    path = tempfile.mkdtemp(prefix="mgw-", dir="/tmp")
    yield Path(path)
    shutil.rmtree(path)


@pytest.fixture
def world(short_dir):
    canary = fake_http()
    raw = hostile_email(f"http://127.0.0.1:{canary.server_address[1]}")
    imap, gm, out = fake_imap(raw), fake_http(raw), fake_http(raw)
    service = MailService(
        {
            "pec": imap_provider(imap),
            "gmail": http_provider(gmail, gmail.GmailProvider, gm),
            "outlook": http_provider(outlook, outlook.OutlookProvider, out),
        }
    )
    server = UnixServer(str(short_dir / "s"), service, [os.getuid()])
    server.bind()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    task = short_dir / "task"
    task.mkdir(mode=0o700)
    proxy = Proxy(server.path, task)

    class World:
        pass

    w = World()
    w.canary, w.imap, w.gmail, w.outlook = canary, imap, gm, out
    w.server, w.proxy, w.task, w.dir = server, proxy, task, short_dir
    w.attachments = task / "mail-attachments"
    yield w
    proxy.close()
    server.stop()
    thread.join(timeout=5)
    for fake in (canary, imap, gm, out):
        fake.shutdown()
        fake.server_close()
