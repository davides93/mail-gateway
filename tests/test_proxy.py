"""Unit test cross-platform per diagnostica proxy: GatewayClient, McpProxy e AttachmentStore."""

import base64
import errno
import hashlib
import json
import os
import socket
import stat

import pytest

from mailgw import frames
from mailgw.errors import GatewayError
from mailgw_proxy import attachments as attachments_mod
from mailgw_proxy import client as client_mod
from mailgw_proxy.attachments import AttachmentStore
from mailgw_proxy.client import GatewayClient
from mailgw_proxy.mcp import McpProxy


def _tool_call_error(proxy: McpProxy, name: str, arguments: dict) -> dict:
    resp = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert resp["result"]["isError"] is True
    return json.loads(resp["result"]["content"][0]["text"])


def _tools_list_error(proxy: McpProxy) -> dict:
    resp = proxy.handle(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    )
    assert "error" in resp and resp["error"]["code"] == -32000
    return resp["error"]


class _FakeSocket:
    def __init__(
        self, *, connect_exc=None, send_exc=None, recv_exc=None, response=None
    ):
        self._connect_exc = connect_exc
        self._send_exc = send_exc
        self._recv_exc = recv_exc
        self._response = response

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, timeout):
        pass

    def connect(self, path):
        if self._connect_exc is not None:
            raise self._connect_exc


def test_client_and_mcp_distinguish_socket_and_identity_errors(monkeypatch, tmp_path):
    secret_sock_path = str(tmp_path / "percorso-segreto" / "mailgw.sock")
    scenarios = [
        ("missing_uid", None, None, None, None, None),
        (
            "enoent",
            501,
            FileNotFoundError(errno.ENOENT, "no such file", secret_sock_path),
            None,
            None,
            501,
        ),
        (
            "econnrefused",
            501,
            ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
            None,
            None,
            501,
        ),
        (
            "eacces",
            501,
            PermissionError(errno.EACCES, "denied", secret_sock_path),
            None,
            None,
            501,
        ),
        ("timeout", 501, None, TimeoutError("timed out"), None, 501),
        ("bad_json", 501, None, None, b"{non-json", 501),
        ("peer_mismatch", 501, None, None, None, 999),
    ]

    messages = {}
    for (
        label,
        server_uid,
        connect_exc,
        recv_exc,
        raw_resp,
        actual_peer_uid,
    ) in scenarios:

        def make_socket(*args, _ce=connect_exc, _re=recv_exc, _rr=raw_resp, **kwargs):
            return _FakeSocket(connect_exc=_ce, recv_exc=_re, response=_rr)

        monkeypatch.setattr(socket, "socket", make_socket)
        monkeypatch.setattr(client_mod, "peer_uid", lambda s, _u=actual_peer_uid: _u)
        monkeypatch.setattr(frames, "send", lambda s, p: None)

        def fake_receive(s, max_bytes, timeout, _re=recv_exc, _rr=raw_resp):
            if _re is not None:
                raise _re
            if _rr is not None:
                return _rr
            return json.dumps({"v": 1, "id": "1", "ok": True, "result": {}}).encode()

        monkeypatch.setattr(frames, "receive", fake_receive)

        client = GatewayClient(secret_sock_path, server_uid=server_uid)
        proxy = McpProxy(client, AttachmentStore(None, 1024))

        call_err = _tool_call_error(proxy, "list_accounts", {})
        list_err = _tools_list_error(proxy)

        assert call_err["code"] == "SERVICE_UNAVAILABLE", label
        assert call_err["retryable"] is True, label
        assert list_err["message"] == call_err["message"], label
        assert secret_sock_path not in call_err["message"], label
        assert "percorso-segreto" not in call_err["message"], label
        messages[label] = call_err["message"]

    # Every error condition produces a distinct static Italian recovery message
    assert len(set(messages.values())) == len(scenarios), messages
    assert "mailgwclients" in messages["eacces"]
    assert "_mailgw" in messages["missing_uid"]
    assert "60s" in messages["timeout"]


def test_create_draft_preserves_draft_state_unknown_after_send(monkeypatch):
    draft_args = {
        "account_id": "pec",
        "to": ["a@example.test"],
        "subject": "oggetto",
        "body_text": "corpo",
    }

    for recv_exc in (
        TimeoutError("timed out"),
        ValueError("bad frame"),
        BrokenPipeError("eof"),
    ):
        monkeypatch.setattr(socket, "socket", lambda *a, **kw: _FakeSocket())
        monkeypatch.setattr(client_mod, "peer_uid", lambda s: 501)
        monkeypatch.setattr(frames, "send", lambda s, p: None)
        monkeypatch.setattr(
            frames, "receive", lambda s, m, t, _e=recv_exc: (_ for _ in ()).throw(_e)
        )

        proxy = McpProxy(
            GatewayClient("/tmp/s", server_uid=501), AttachmentStore(None, 1024)
        )
        err = _tool_call_error(proxy, "create_draft", draft_args)
        assert err["code"] == "DRAFT_STATE_UNKNOWN"
        assert err["retryable"] is False

    # Before send (e.g. ENOENT), create_draft returns SERVICE_UNAVAILABLE, not DRAFT_STATE_UNKNOWN
    monkeypatch.setattr(
        socket,
        "socket",
        lambda *a, **kw: _FakeSocket(
            connect_exc=FileNotFoundError(errno.ENOENT, "missing")
        ),
    )
    proxy = McpProxy(
        GatewayClient("/tmp/s", server_uid=501), AttachmentStore(None, 1024)
    )
    err = _tool_call_error(proxy, "create_draft", draft_args)
    assert err["code"] == "SERVICE_UNAVAILABLE"


def test_client_propagates_retry_after_and_expires_at(monkeypatch):
    payload = {
        "v": 1,
        "id": "1",
        "ok": False,
        "error": {
            "code": "APPROVAL_PENDING",
            "message": "in attesa di approvazione: ripetere la stessa identica richiesta",
            "retryable": True,
            "retry_after": 5,
            "expires_at": 1_800_000_300,
        },
    }
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _FakeSocket())
    monkeypatch.setattr(client_mod, "peer_uid", lambda s: 501)
    monkeypatch.setattr(frames, "send", lambda s, p: None)
    monkeypatch.setattr(frames, "receive", lambda s, m, t: json.dumps(payload).encode())

    proxy = McpProxy(
        GatewayClient("/tmp/s", server_uid=501), AttachmentStore(None, 1024)
    )
    err = _tool_call_error(
        proxy,
        "create_draft",
        {
            "account_id": "pec",
            "to": ["a@example.test"],
            "subject": "s",
            "body_text": "t",
        },
    )
    assert err["code"] == "APPROVAL_PENDING"
    assert err["retryable"] is True
    assert err["retry_after"] == 5
    assert err["expires_at"] == 1_800_000_300


def test_attachment_store_distinguishes_invalid_roots_and_existing_files(
    tmp_path, monkeypatch
):
    missing_dir = tmp_path / "manca-segreta"
    unsafe_dir = tmp_path / "permessi-larghi"
    unsafe_dir.mkdir(mode=0o755)
    os.chmod(unsafe_dir, 0o777)

    real_dir = tmp_path / "valida"
    real_dir.mkdir(mode=0o700)
    os.chmod(real_dir, 0o700)

    symlink_dir = tmp_path / "link-dir"
    symlink_dir.symlink_to(real_dir)

    not_a_dir = tmp_path / "file-non-dir"
    not_a_dir.write_text("x")

    cases = {
        "unset": None,
        "relative": "relativa/cartella",
        "missing": str(missing_dir),
        "unsafe_mode": str(unsafe_dir),
        "symlink": str(symlink_dir),
        "not_a_dir": str(not_a_dir),
    }

    messages = {}
    for label, root in cases.items():
        with pytest.raises(GatewayError) as exc:
            AttachmentStore(root, 1024).save("doc.pdf", b"hello")
        assert exc.value.code == "ATTACHMENTS_DISABLED", label
        assert exc.value.as_dict()["retryable"] is False, label
        if root:
            assert root not in exc.value.message, label
        messages[label] = exc.value.message

    distinct_categories = ("unset", "relative", "missing", "unsafe_mode", "symlink")
    assert len({messages[k] for k in distinct_categories}) == len(
        distinct_categories
    ), messages
    assert messages["symlink"] == messages["not_a_dir"]

    # Test FILE_EXISTS (regular file vs symlink) via McpProxy tools/call
    monkeypatch.setattr(attachments_mod, "_quarantine", lambda fd: None)
    data = b"contenuto-allegato"
    sha = hashlib.sha256(data).hexdigest()

    class _FetchClient:
        def call(self, op, params):
            assert op == "fetch_attachment"
            return {
                "filename": "fattura.pdf",
                "mime_type": "application/pdf",
                "size_bytes": len(data),
                "sha256": sha,
                "data_base64": base64.b64encode(data).decode(),
            }

    store = AttachmentStore(str(real_dir), 1024)
    proxy = McpProxy(_FetchClient(), store)
    args = {"account_id": "pec", "message_id": "m1", "attachment_id": "a1"}

    # First save succeeds with mode 0600
    first = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "save_attachment", "arguments": args},
        }
    )
    assert first["result"]["isError"] is False
    saved = json.loads(first["result"]["content"][0]["text"])
    saved_path = real_dir / saved["relative_path"]
    assert stat.S_IMODE(saved_path.stat().st_mode) == 0o600

    # Second save returns FILE_EXISTS with static recovery message
    dup_err = _tool_call_error(proxy, "save_attachment", args)
    assert dup_err["code"] == "FILE_EXISTS"
    assert dup_err["retryable"] is False
    assert str(real_dir) not in dup_err["message"]

    # Replacing target with symlink returns FILE_EXISTS without following
    victim = tmp_path / "victim"
    victim.write_text("INTACT")
    saved_path.unlink()
    saved_path.symlink_to(victim)
    link_err = _tool_call_error(proxy, "save_attachment", args)
    assert link_err["code"] == "FILE_EXISTS"
    assert link_err["retryable"] is False
    assert str(real_dir) not in link_err["message"]
    assert victim.read_text() == "INTACT"


def test_save_attachment_validates_root_before_fetching_from_daemon(
    tmp_path, monkeypatch
):
    missing_dir = tmp_path / "manca-segreta"

    unsafe_dir = tmp_path / "permessi-larghi"
    unsafe_dir.mkdir(mode=0o755)
    os.chmod(unsafe_dir, 0o777)

    unreadable_dir = tmp_path / "senza-permessi"
    unreadable_dir.mkdir(mode=0o700)
    os.chmod(unreadable_dir, 0o000)

    real_dir = tmp_path / "valida"
    real_dir.mkdir(mode=0o700)
    os.chmod(real_dir, 0o700)

    symlink_dir = tmp_path / "link-dir"
    symlink_dir.symlink_to(real_dir)

    not_a_dir = tmp_path / "file-non-dir"
    not_a_dir.write_text("x")

    root_with_symlink_subdir = tmp_path / "root-symlink-subdir"
    root_with_symlink_subdir.mkdir(mode=0o700)
    os.chmod(root_with_symlink_subdir, 0o700)
    (root_with_symlink_subdir / attachments_mod.SUBDIR).symlink_to(real_dir)

    root_with_dangling_subdir = tmp_path / "root-dangling-subdir"
    root_with_dangling_subdir.mkdir(mode=0o700)
    os.chmod(root_with_dangling_subdir, 0o700)
    (root_with_dangling_subdir / attachments_mod.SUBDIR).symlink_to(
        tmp_path / "non-esiste"
    )

    root_with_file_subdir = tmp_path / "root-file-subdir"
    root_with_file_subdir.mkdir(mode=0o700)
    os.chmod(root_with_file_subdir, 0o700)
    (root_with_file_subdir / attachments_mod.SUBDIR).write_text("x")

    root_with_unsafe_subdir = tmp_path / "root-unsafe-subdir"
    root_with_unsafe_subdir.mkdir(mode=0o700)
    os.chmod(root_with_unsafe_subdir, 0o700)
    bad_subdir = root_with_unsafe_subdir / attachments_mod.SUBDIR
    bad_subdir.mkdir(mode=0o755)
    os.chmod(bad_subdir, 0o775)

    class _RecordingClient:
        def __init__(self):
            self.calls = []

        def call(self, op, params):
            self.calls.append((op, params))
            raise AssertionError(f"unexpected daemon call: {op}")

    args = {"account_id": "pec", "message_id": "m1", "attachment_id": "a1"}
    cases = {
        "unset": None,
        "relative": "relativa/cartella",
        "missing": str(missing_dir),
        "unsafe_mode": str(unsafe_dir),
        "permission_denied": str(unreadable_dir),
        "symlink": str(symlink_dir),
        "not_a_dir": str(not_a_dir),
        "subdir_symlink": str(root_with_symlink_subdir),
        "subdir_dangling_symlink": str(root_with_dangling_subdir),
        "subdir_not_a_dir": str(root_with_file_subdir),
        "subdir_unsafe_mode": str(root_with_unsafe_subdir),
    }

    try:
        messages = {}
        for label, root in cases.items():
            client = _RecordingClient()
            proxy = McpProxy(client, AttachmentStore(root, 1024))
            err = _tool_call_error(proxy, "save_attachment", args)
            assert err["code"] == "ATTACHMENTS_DISABLED", label
            assert err["retryable"] is False, label
            assert client.calls == [], label
            if root:
                assert root not in err["message"], label
            messages[label] = err["message"]

        # Owner UID mismatch is also rejected before contacting the daemon
        other_uid = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other_uid)
        uid_client = _RecordingClient()
        uid_proxy = McpProxy(uid_client, AttachmentStore(str(real_dir), 1024))
        uid_err = _tool_call_error(uid_proxy, "save_attachment", args)
        assert uid_err["code"] == "ATTACHMENTS_DISABLED"
        assert uid_err["retryable"] is False
        assert uid_client.calls == []
        assert str(real_dir) not in uid_err["message"]
        assert uid_err["message"] == messages["unsafe_mode"]
        assert not (real_dir / attachments_mod.SUBDIR).exists()
        monkeypatch.undo()

        # Messages match _directory() categories
        assert messages["subdir_symlink"] == messages["symlink"]
        assert messages["subdir_dangling_symlink"] == messages["symlink"]
        assert messages["subdir_not_a_dir"] == messages["not_a_dir"]
        assert messages["subdir_unsafe_mode"] == messages["unsafe_mode"]
        distinct = (
            "unset",
            "relative",
            "missing",
            "unsafe_mode",
            "permission_denied",
            "symlink",
        )
        assert len({messages[k] for k in distinct}) == len(distinct), messages
    finally:
        os.chmod(unreadable_dir, 0o700)


def test_save_attachment_preflight_does_not_create_subdir_and_rechecks_at_write(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(attachments_mod, "_quarantine", lambda fd: None)
    root = tmp_path / "task"
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    subdir = root / attachments_mod.SUBDIR
    args = {"account_id": "pec", "message_id": "m1", "attachment_id": "a1"}

    # 1. Valid root passes preflight without creating mail-attachments/ while daemon returns APPROVAL_PENDING
    class _PendingClient:
        def __init__(self):
            self.calls = []

        def call(self, op, params):
            self.calls.append(op)
            assert not subdir.exists()
            raise GatewayError("APPROVAL_PENDING")

    pending_client = _PendingClient()
    pending_proxy = McpProxy(pending_client, AttachmentStore(str(root), 1024))
    err = _tool_call_error(pending_proxy, "save_attachment", args)
    assert err["code"] == "APPROVAL_PENDING"
    assert pending_client.calls == ["fetch_attachment"]
    assert not subdir.exists()

    # 2. If root permissions become unsafe after fetch_attachment returns, save() still rejects
    data = b"contenuto"
    sha = hashlib.sha256(data).hexdigest()

    class _RaceClient:
        def __init__(self, mutate):
            self._mutate = mutate

        def call(self, op, params):
            assert op == "fetch_attachment"
            assert not subdir.exists()
            self._mutate()
            return {
                "filename": "doc.pdf",
                "mime_type": "application/pdf",
                "size_bytes": len(data),
                "sha256": sha,
                "data_base64": base64.b64encode(data).decode(),
            }

    race_proxy = McpProxy(
        _RaceClient(lambda: os.chmod(root, 0o777)), AttachmentStore(str(root), 1024)
    )
    err = _tool_call_error(race_proxy, "save_attachment", args)
    assert err["code"] == "ATTACHMENTS_DISABLED"
    assert not subdir.exists()
    os.chmod(root, 0o700)

    # 3. If root is replaced with a symlink during fetch_attachment, save() still rejects
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    os.chmod(other, 0o700)

    def swap_with_symlink():
        root.rmdir()
        root.symlink_to(other)

    link_race_proxy = McpProxy(
        _RaceClient(swap_with_symlink), AttachmentStore(str(root), 1024)
    )
    err = _tool_call_error(link_race_proxy, "save_attachment", args)
    assert err["code"] == "ATTACHMENTS_DISABLED"
    assert not (other / attachments_mod.SUBDIR).exists()


def test_tools_list_advertises_save_attachment_with_root_hint_when_unset():
    class _CapsClient:
        def call(self, op, params):
            assert op == "get_capabilities"
            return {"enabled_tools": ["list_accounts", "save_attachment"]}

    proxy = McpProxy(_CapsClient(), AttachmentStore(None, 1024))
    resp = proxy.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    )
    tools = {t["name"]: t for t in resp["result"]["tools"]}
    assert "save_attachment" in tools
    assert "--attachments-root" in tools["save_attachment"]["description"]
