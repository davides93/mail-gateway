"""Tests for tools/live_check.py error handling, flags, and flexible tool validation."""

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIVE_CHECK_PATH = ROOT / "tools" / "live_check.py"


def _load_live_check():
    spec = importlib.util.spec_from_file_location("live_check_module", LIVE_CHECK_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _FakeProc:
    """Fake subprocess.Popen responding to JSON-RPC lines from stdin."""

    def __init__(self, responder, stderr_text: str = ""):
        self._responder = responder
        self._responses: list[str] = []
        self._stdin = _CallbackWriter(self._on_write)
        self.stdout = _QueueReader(self._responses)
        self.stderr = io.StringIO(stderr_text)
        self.waited = False
        self.killed = False

    @property
    def stdin(self):
        return self._stdin

    def _on_write(self, line: str) -> None:
        msg = json.loads(line)
        reply = self._responder(msg)
        if reply is not None:
            if isinstance(reply, str):
                self._responses.append(reply)
            else:
                self._responses.append(json.dumps(reply) + "\n")

    def wait(self, timeout=None):
        self.waited = True
        return 0

    def kill(self):
        self.killed = True


class _CallbackWriter:
    def __init__(self, on_line):
        self._on_line = on_line
        self.closed = False

    def write(self, data: str) -> int:
        for line in data.splitlines():
            if line.strip():
                self._on_line(line)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _QueueReader:
    def __init__(self, items: list[str]):
        self._items = items
        self.closed = False

    def readline(self) -> str:
        return self._items.pop(0) if self._items else ""

    def close(self) -> None:
        self.closed = True


def _ok_init(msg):
    return {
        "jsonrpc": "2.0",
        "id": msg["id"],
        "result": {"capabilities": {"tools": {}}},
    }


def _ok_accounts(msg, accounts=None):
    payload = {
        "accounts": accounts
        if accounts is not None
        else [{"account_id": "pec1", "provider": "pec", "status": "ready"}]
    }
    return {
        "jsonrpc": "2.0",
        "id": msg["id"],
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload)}],
            "isError": False,
        },
    }


def _patch_popen(monkeypatch, live_check, responder, *, stderr_text: str = ""):
    recorded = {}

    def fake_popen(cmd, **kwargs):
        recorded["cmd"] = cmd
        recorded["kwargs"] = kwargs
        return _FakeProc(responder, stderr_text=stderr_text)

    monkeypatch.setattr(live_check.subprocess, "Popen", fake_popen)
    return recorded


def test_live_check_handles_jsonrpc_error_32000_without_keyerror(monkeypatch, capsys):
    live_check = _load_live_check()

    def responder(msg):
        method = msg["method"]
        if method == "initialize":
            return _ok_init(msg)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32000, "message": "socket del servizio assente"},
            }
        raise AssertionError(f"unexpected method: {method}")

    _patch_popen(monkeypatch, live_check, responder)
    rc = live_check.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in out
    assert "-32000" in out
    assert "socket del servizio assente" in out


def test_live_check_handles_jsonrpc_error_on_initialize_and_call(monkeypatch, capsys):
    live_check = _load_live_check()

    def init_err_responder(msg):
        return {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "error": {"code": -32600, "message": "richiesta non valida"},
        }

    _patch_popen(monkeypatch, live_check, init_err_responder)
    assert live_check.main([]) == 1
    out = capsys.readouterr().out
    assert "-32600" in out
    assert "richiesta non valida" in out

    def call_err_responder(msg):
        method = msg["method"]
        if method == "initialize":
            return _ok_init(msg)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"tools": [{"name": "list_accounts"}]},
            }
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32000, "message": "servizio non raggiungibile"},
            }
        raise AssertionError(f"unexpected method: {method}")

    _patch_popen(monkeypatch, live_check, call_err_responder)
    assert live_check.main([]) == 1
    out = capsys.readouterr().out
    assert "-32000" in out
    assert "servizio non raggiungibile" in out


def test_live_check_passes_for_read_only_and_forwards_flags(monkeypatch, capsys):
    live_check = _load_live_check()
    ro_tools = sorted(live_check.READ_ONLY_TOOLS)

    def responder(msg):
        method = msg["method"]
        if method == "initialize":
            return _ok_init(msg)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"tools": [{"name": t} for t in ro_tools]},
            }
        if method == "tools/call":
            return _ok_accounts(msg)
        raise AssertionError(f"unexpected method: {method}")

    recorded = _patch_popen(monkeypatch, live_check, responder)
    rc = live_check.main(["--read-only", "--socket", "/tmp/custom.sock"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "--read-only" in recorded["cmd"]
    assert ["--socket", "/tmp/custom.sock"] == recorded["cmd"][
        recorded["cmd"].index("--socket") : recorded["cmd"].index("--socket") + 2
    ]
    assert "OK   tools/list = 8/10 tool validi" in out
    assert "--read-only" in out
    assert "OK   list_accounts" in out


def test_live_check_passes_without_registered_app_keys_and_explains_missing(
    monkeypatch, capsys
):
    live_check = _load_live_check()
    free_tools = sorted(live_check.READ_ONLY_TOOLS)

    def responder(msg):
        method = msg["method"]
        if method == "initialize":
            return _ok_init(msg)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"tools": [{"name": t} for t in free_tools]},
            }
        if method == "tools/call":
            return _ok_accounts(msg)
        raise AssertionError(f"unexpected method: {method}")

    _patch_popen(monkeypatch, live_check, responder)
    rc = live_check.main([])
    out = capsys.readouterr().out
    assert rc == 0
    assert "OK   tools/list = 8/10 tool validi" in out
    assert "create_draft" in out and "save_attachment" in out
    assert "MailGateway.app" in out


@pytest.mark.parametrize(
    "tools,extra_args,expected_fragment",
    [
        ([], [], "nessuno strumento"),
        (["list_accounts", "delete_all_mail"], [], "tool sconosciuti"),
        (
            ["list_accounts", "create_draft"],
            ["--read-only"],
            "non consentiti in --read-only",
        ),
    ],
)
def test_live_check_rejects_invalid_tool_sets(
    monkeypatch, capsys, tools, extra_args, expected_fragment
):
    live_check = _load_live_check()

    def responder(msg):
        method = msg["method"]
        if method == "initialize":
            return _ok_init(msg)
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"tools": [{"name": t} for t in tools]},
            }
        if method == "tools/call":
            return _ok_accounts(msg)
        raise AssertionError(f"unexpected method: {method}")

    _patch_popen(monkeypatch, live_check, responder)
    rc = live_check.main(extra_args)
    out = capsys.readouterr().out
    assert rc == 1
    assert expected_fragment in out


def test_live_check_handles_eof_from_proxy(monkeypatch, capsys):
    live_check = _load_live_check()

    def responder(_msg):
        return None

    _patch_popen(monkeypatch, live_check, responder)
    rc = live_check.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "EOF" in out


def test_live_check_subprocess_exits_cleanly_when_gateway_unavailable():
    proc = subprocess.run(
        [
            sys.executable,
            str(LIVE_CHECK_PATH),
            "--socket",
            "/tmp/nonexistent-mailgw-live-check.sock",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 1
    assert "KeyError" not in proc.stderr
    assert "Traceback" not in proc.stderr
    assert "FAIL" in proc.stdout
    assert "-32000" in proc.stdout
