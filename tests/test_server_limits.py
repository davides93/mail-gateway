"""Regression tests for frame deadlines and UnixServer control-plane slot isolation."""

import json
import secrets
import socket
import struct
import threading
import time

import pytest

from mailgw import frames
from mailgw import gate as gatemod
from mailgw.appapi import AppApi
from mailgw.gate import Gate
from mailgw.history import History
from mailgw.server import (
    MAX_CONCURRENT_APP,
    MAX_CONCURRENT_GATE,
    RESPONSE_DEADLINE,
    UnixServer,
)
from mailgw.service import MailService
from test_gate import SoftKey


@pytest.fixture(scope="module")
def app_keys(tmp_path_factory):
    folder = tmp_path_factory.mktemp("server-limits-keys")
    return SoftKey(folder, "approval"), SoftKey(folder, "channel")


def _raw_call(sock_path: str, payload: dict, timeout: float = 5.0) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(sock_path)
        frames.send(client, json.dumps(payload).encode())
        return json.loads(frames.receive(client, frames.MAX_RESPONSE_BYTES, timeout))


def _channel_call(
    sock_path: str, channel_key: SoftKey, op: str, args: dict | None = None
) -> dict:
    text = json.dumps(args or {})
    salt = secrets.token_hex(16)
    ts = int(time.time())
    sig = channel_key.sign(gatemod.channel_message(op, text.encode(), ts, salt))
    return _raw_call(
        sock_path,
        {
            "v": 1,
            "id": "app",
            "op": op,
            "params": {"args": text, "ts": ts, "salt": salt, "signature": sig},
        },
    )


def _admin_call(
    sock_path: str, approval_key: SoftKey, channel_key: SoftKey, op: str, args: dict
) -> dict:
    challenge = _channel_call(sock_path, channel_key, "app_challenge")["result"][
        "challenge"
    ]
    text = json.dumps(args)
    sig = approval_key.sign(gatemod.admin_message(op, text.encode(), challenge))
    return _raw_call(
        sock_path,
        {
            "v": 1,
            "id": "app",
            "op": op,
            "params": {"args": text, "challenge": challenge, "signature": sig},
        },
    )


def _start_server(
    short_dir, app_keys, *, allowed_uids, peer_uid_of, app_uid=None, event_seconds=0.1
):
    approval, channel = app_keys
    state_dir = short_dir / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    service = MailService({})
    gate = Gate(
        service,
        lambda: (approval.pem, channel.pem),
        History(None),
        state_dir=str(state_dir),
        wait=0.2,
    )
    app_api = AppApi(gate, accounts=None, event_seconds=event_seconds)
    server = UnixServer(
        str(short_dir / "s"),
        service,
        allowed_uids,
        peer_uid_of=peer_uid_of,
        app_api=app_api,
        app_uid=app_uid,
    )
    server.bind()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, app_api


def _open_slow_bots(
    sock_path: str, count: int, *, allow_reject: bool = False
) -> list[socket.socket]:
    conns = []
    try:
        for _ in range(count):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conns.append(c)
            c.connect(sock_path)
            try:
                c.sendall(struct.pack(">I", 16))
            except (BrokenPipeError, ConnectionResetError):
                if not allow_reject:
                    raise
    except BaseException:
        for c in conns:
            c.close()
        raise
    return conns


def _wait_active(server: UnixServer, expected_bot: int, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with server._slot_lock:
            if server._bot_active >= expected_bot:
                return
        time.sleep(0.01)


def test_frames_receive_enforces_exact_deadline_on_one_byte_drip():
    s_srv, s_cli = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    stop = threading.Event()
    with s_srv, s_cli:
        s_srv.settimeout(0.5)

        def drip():
            s_cli.sendall(struct.pack(">I", 16))
            # Un-enforced per-recv timeout would wait 5 * 0.40s + 0.50s = 2.50s.
            for _ in range(5):
                if stop.wait(0.40):
                    return
                try:
                    s_cli.sendall(b"A")
                except OSError:
                    return

        t = threading.Thread(target=drip, daemon=True)
        t.start()
        try:
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                frames.receive(s_srv, limit=1024, timeout=0.5)
            elapsed = time.monotonic() - start
            assert elapsed < 1.2
            assert s_srv.gettimeout() == pytest.approx(0.5)
        finally:
            stop.set()
            s_cli.close()
            t.join(timeout=2)


def test_frames_receive_enforces_deadline_across_header_and_body_drips():
    s_srv, s_cli = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    stop = threading.Event()
    with s_srv, s_cli:
        s_srv.settimeout(5.0)

        def drip():
            # 18 bytes at 0.08s/byte = 1.44s total if deadline is not enforced across reads.
            for byte in struct.pack(">I", 14) + b"0123456789abcd":
                if stop.wait(0.08):
                    return
                try:
                    s_cli.sendall(bytes([byte]))
                except OSError:
                    return

        t = threading.Thread(target=drip, daemon=True)
        t.start()
        try:
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                frames.receive(s_srv, limit=1024, timeout=0.35)
            elapsed = time.monotonic() - start
            assert elapsed < 0.90
            assert s_srv.gettimeout() == pytest.approx(5.0)
        finally:
            stop.set()
            s_cli.close()
            t.join(timeout=2)


def test_single_uid_control_plane_succeeds_during_bot_flood(short_dir, app_keys):
    approval, channel = app_keys
    server, thread, _ = _start_server(
        short_dir, app_keys, allowed_uids=[501], peer_uid_of=lambda _: 501
    )
    bots = []
    try:
        bots = _open_slow_bots(server.path, MAX_CONCURRENT_GATE)
        _wait_active(server, MAX_CONCURRENT_GATE)

        # Control-plane operations succeed while all 32 bot slots are saturated.
        status = _channel_call(server.path, channel, "app_status")
        assert status["ok"] is True

        events = _channel_call(server.path, channel, "app_events", {"since": -1})
        assert events["ok"] is True

        mode = _admin_call(
            server.path,
            approval,
            channel,
            "app_set_mode",
            {"tool": "read_message", "mode": "off"},
        )
        assert mode["ok"] is True
        assert mode["result"]["modes"]["read_message"] == "off"

        # A bot request hitting the reserved pool is rejected without dispatching.
        bot_resp = _raw_call(
            server.path, {"v": 1, "id": "b1", "op": "list_accounts", "params": {}}
        )
        assert bot_resp["ok"] is False
        assert bot_resp["error"]["code"] == "RATE_LIMITED"
    finally:
        for c in bots:
            c.close()
        server.stop()
        thread.join(timeout=5)


@pytest.mark.parametrize("explicit_app_uid", [True, False])
def test_multi_uid_bot_flood_cannot_starve_app_uid(
    short_dir, app_keys, explicit_app_uid
):
    _, channel = app_keys
    current_uid = {"value": 501}
    server, thread, _ = _start_server(
        short_dir,
        app_keys,
        allowed_uids=[501, 502],
        peer_uid_of=lambda _: current_uid["value"],
        app_uid=502 if explicit_app_uid else None,
    )
    bots = []
    try:
        # Bot UID 501 opens more connections than bot + app pools combined.
        total_bots = MAX_CONCURRENT_GATE + MAX_CONCURRENT_APP + 4
        bots = _open_slow_bots(server.path, total_bots, allow_reject=True)
        _wait_active(server, MAX_CONCURRENT_GATE)
        with server._slot_lock:
            assert server._bot_active == MAX_CONCURRENT_GATE
        # Wait until the server has accepted and rejected every excess bot socket under UID 501.
        for c in bots[MAX_CONCURRENT_GATE:]:
            c.settimeout(2.0)
            try:
                assert c.recv(16) == b""
            except ConnectionResetError:
                pass

        # App UID 502 still succeeds immediately.
        current_uid["value"] = 502
        resp = _channel_call(server.path, channel, "app_status")
        assert resp["ok"] is True
    finally:
        for c in bots:
            c.close()
        server.stop()
        thread.join(timeout=5)


def test_peer_uid_fail_closed_does_not_consume_slots(short_dir, app_keys):
    _, channel = app_keys
    mode = {"behavior": "unauthorized"}

    def peer_uid_of(_conn):
        if mode["behavior"] == "oserror":
            raise OSError("no peer cred")
        if mode["behavior"] == "unauthorized":
            return 999
        return 501

    server, thread, _ = _start_server(
        short_dir, app_keys, allowed_uids=[501], peer_uid_of=peer_uid_of
    )
    try:
        for behavior in ("unauthorized", "oserror"):
            mode["behavior"] = behavior
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                c.settimeout(2.0)
                c.connect(server.path)
                assert c.recv(16) == b""
        with server._slot_lock:
            assert server._bot_active == 0
            assert server._app_active == 0
            assert server._uid_active == {}
        mode["behavior"] = "ok"
        assert _channel_call(server.path, channel, "app_status")["ok"] is True
    finally:
        server.stop()
        thread.join(timeout=5)


def test_respond_uses_bounded_response_deadline(short_dir):
    server = UnixServer(
        str(short_dir / "s"), MailService({}), [501], peer_uid_of=lambda _: 501
    )
    s_srv, s_cli = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with s_srv, s_cli:
        frames.send(
            s_cli,
            json.dumps(
                {"v": 1, "id": "1", "op": "list_accounts", "params": {}}
            ).encode(),
        )
        server._respond(s_srv, 501)
        assert s_srv.gettimeout() == pytest.approx(RESPONSE_DEADLINE)
        assert RESPONSE_DEADLINE <= 10.0
        reply = json.loads(frames.receive(s_cli, frames.MAX_RESPONSE_BYTES, 2.0))
        assert reply["ok"] is True
