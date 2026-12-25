"""Cross-platform CLI tests for mailgw-proxy packaging and --print-config helper."""

import json
import shlex
import shutil
import subprocess
import sys

import pytest

from mailgw.errors import GatewayError
from mailgw.gate import REQUESTER, Gate, validate_requester
from mailgw.service import MailService
from mailgw_proxy.__main__ import (
    DEFAULT_SOCKET,
    UVX_SOURCE,
    _format_http_url,
    main,
    render_client_config,
)
from mailgw_proxy.http_transport import StreamableHttpServer


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in (
        "MAILGW_SOCKET",
        "MAILGW_ATTACHMENTS_ROOT",
        "MAILGW_REQUESTER",
        "MAILGW_HTTP_TOKEN",
    ):
        monkeypatch.delenv(key, raising=False)


def _forbid_server_uid():
    raise AssertionError("service_uid must not be called for --print-config")


@pytest.mark.parametrize("client", ["claude-desktop", "cursor", "openmausbot"])
def test_print_config_json_defaults(client, capsys):
    rc = main(["--print-config", client], server_uid=_forbid_server_uid)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "mcpServers": {
            "mail-gateway": {
                "command": "mailgw-proxy",
                "args": [],
            }
        }
    }


@pytest.mark.parametrize("client", ["claude-desktop", "cursor", "openmausbot"])
def test_print_config_json_forwards_flags(client, capsys):
    rc = main(
        [
            "--print-config",
            client,
            "--attachments-root",
            "/Users/alice/mail-attachments-root",
            "--requester",
            "alice",
            "--socket",
            "/tmp/custom-mailgw.sock",
        ],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "mcpServers": {
            "mail-gateway": {
                "command": "mailgw-proxy",
                "args": [
                    "--attachments-root",
                    "/Users/alice/mail-attachments-root",
                    "--requester",
                    "alice",
                    "--socket",
                    "/tmp/custom-mailgw.sock",
                ],
            }
        }
    }


def test_print_config_omits_default_socket(capsys):
    rc = main(
        ["--print-config", "claude-desktop", "--socket", DEFAULT_SOCKET],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mcpServers"]["mail-gateway"]["args"] == []


def test_print_config_claude_code_default(capsys):
    rc = main(["--print-config", "claude-code"], server_uid=_forbid_server_uid)
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert out == "claude mcp add mail-gateway -- mailgw-proxy"


def test_print_config_claude_code_forwards_flags_and_quotes_paths(capsys):
    rc = main(
        [
            "--print-config",
            "claude-code",
            "--attachments-root",
            "/Users/alice/My Mail",
            "--requester",
            "alice",
            "--socket",
            "/tmp/custom mailgw.sock",
        ],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert shlex.split(out) == [
        "claude",
        "mcp",
        "add",
        "mail-gateway",
        "--",
        "mailgw-proxy",
        "--attachments-root",
        "/Users/alice/My Mail",
        "--requester",
        "alice",
        "--socket",
        "/tmp/custom mailgw.sock",
    ]


def test_print_config_invalid_client_exits_nonzero():
    with pytest.raises(SystemExit) as excinfo:
        main(["--print-config", "unknown-client"], server_uid=_forbid_server_uid)
    assert excinfo.value.code == 2


def test_console_script_entrypoint_runs_without_socket():
    script = shutil.which("mailgw-proxy")
    cmd = [script] if script else [sys.executable, "-m", "mailgw_proxy"]
    proc = subprocess.run(
        [*cmd, "--print-config", "cursor", "--attachments-root", "/tmp/mail-root"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["mcpServers"]["mail-gateway"] == {
        "command": "mailgw-proxy",
        "args": ["--attachments-root", "/tmp/mail-root"],
    }


def test_print_codex_config_preserves_read_only(capsys):
    import tomllib

    rc = main(
        ["--print-config", "codex", "--read-only", "--requester", "codex"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    config = tomllib.loads(captured.out)
    assert config["mcp_servers"]["mail-gateway"] == {
        "command": "mailgw-proxy",
        "args": ["--read-only", "--requester", "codex"],
    }


def test_print_config_vscode_schema(capsys):
    rc = main(
        [
            "--print-config",
            "vscode",
            "--attachments-root",
            "/Users/alice/att",
            "--read-only",
        ],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "servers": {
            "mail-gateway": {
                "type": "stdio",
                "command": "mailgw-proxy",
                "args": ["--read-only"],
            }
        }
    }


def test_print_config_windsurf_schema(capsys):
    rc = main(
        ["--print-config", "windsurf", "--requester", "windsurf"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data == {
        "mcpServers": {
            "mail-gateway": {
                "command": "mailgw-proxy",
                "args": ["--requester", "windsurf"],
            }
        }
    }


def test_print_config_streamable_http_never_leaks_live_token(monkeypatch, capsys):
    monkeypatch.setenv("MAILGW_HTTP_TOKEN", "super-secret-live-token")
    rc = main(["--print-config", "streamable-http"], server_uid=_forbid_server_uid)
    assert rc == 0
    raw = capsys.readouterr().out
    assert "super-secret-live-token" not in raw
    data = json.loads(raw)
    assert data == {
        "mcpServers": {
            "mail-gateway": {
                "type": "http",
                "url": "http://127.0.0.1:8765/mcp",
                "headers": {
                    "Authorization": "Bearer YOUR_MAILGW_HTTP_TOKEN",
                },
            }
        }
    }


def test_print_config_streamable_http_custom_loopback_and_rejects_non_loopback(capsys):
    rc = main(
        ["--print-config", "streamable-http", "--host", "::1", "--port", "9001"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mcpServers"]["mail-gateway"]["url"] == "http://[::1]:9001/mcp"

    rc_bad = main(
        ["--print-config", "streamable-http", "--host", "0.0.0.0"],
        server_uid=_forbid_server_uid,
    )
    assert rc_bad == 2
    assert "loopback" in capsys.readouterr().err


def test_print_config_uvx_mode_across_stdio_clients(capsys):
    import tomllib

    rc = main(
        ["--print-config", "vscode", "--uvx", "--read-only"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["servers"]["mail-gateway"] == {
        "type": "stdio",
        "command": "uvx",
        "args": ["--from", UVX_SOURCE, "mailgw-proxy", "--read-only"],
    }

    rc = main(["--print-config", "windsurf", "--uvx"], server_uid=_forbid_server_uid)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mcpServers"]["mail-gateway"] == {
        "command": "uvx",
        "args": ["--from", UVX_SOURCE, "mailgw-proxy"],
    }

    rc = main(
        ["--print-config", "claude-code", "--uvx", "--requester", "bot"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    assert shlex.split(capsys.readouterr().out.strip()) == [
        "claude",
        "mcp",
        "add",
        "mail-gateway",
        "--",
        "uvx",
        "--from",
        UVX_SOURCE,
        "mailgw-proxy",
        "--requester",
        "bot",
    ]

    rc = main(["--print-config", "codex", "--uvx"], server_uid=_forbid_server_uid)
    assert rc == 0
    cfg = tomllib.loads(capsys.readouterr().out)
    assert cfg["mcp_servers"]["mail-gateway"] == {
        "command": "uvx",
        "args": ["--from", UVX_SOURCE, "mailgw-proxy"],
    }


def test_cli_rejects_conflicting_check_and_json_flags(capsys):
    assert main(["--json"], server_uid=_forbid_server_uid) == 2
    assert "--check" in capsys.readouterr().err

    assert (
        main(["--check", "--print-config", "cursor"], server_uid=_forbid_server_uid)
        == 2
    )
    assert "esclusivi" in capsys.readouterr().err


# ---- --check diagnostics ----


def _make_fake_unix_gateway(
    sock_path: str, *, accounts_reply: dict | None = None, enabled_tools=None
):
    import socket as socket_mod
    import threading

    from mailgw import frames

    all_tools = (
        list(enabled_tools)
        if enabled_tools is not None
        else [
            "list_accounts",
            "list_folders",
            "search_messages",
            "read_message",
            "read_messages",
            "list_attachments",
            "save_attachment",
            "create_draft",
        ]
    )
    stop = threading.Event()
    srv = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)
    srv.settimeout(0.05)

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    raw = frames.receive(conn, frames.MAX_REQUEST_BYTES, 5)
                    req = json.loads(raw.decode("utf-8"))
                    op = req["op"]
                    if op == "get_capabilities":
                        reply = {
                            "v": 1,
                            "id": req["id"],
                            "ok": True,
                            "result": {"enabled_tools": all_tools},
                        }
                    elif op == "list_accounts":
                        if accounts_reply is not None:
                            reply = {"v": 1, "id": req["id"], **accounts_reply}
                        else:
                            reply = {
                                "v": 1,
                                "id": req["id"],
                                "ok": True,
                                "result": {
                                    "accounts": [
                                        {
                                            "account_id": "pec1",
                                            "provider": "pec",
                                            "address": "segreto@pec.test",
                                            "status": "ready",
                                        }
                                    ]
                                },
                            }
                    else:
                        reply = {
                            "v": 1,
                            "id": req["id"],
                            "ok": False,
                            "error": {"code": "INTERNAL", "message": "unexpected"},
                        }
                    frames.send(conn, json.dumps(reply).encode("utf-8"))
                except (OSError, ValueError):
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def close():
        stop.set()
        srv.close()
        thread.join(timeout=5)

    return close


def test_check_passes_and_is_strictly_readonly(tmp_path, monkeypatch, capsys):
    import os
    import tempfile

    monkeypatch.setattr("mailgw_proxy.client.peer_uid", lambda _sock: os.getuid())
    att_root = tmp_path / "att-root"
    att_root.mkdir(mode=0o700)
    os.chmod(att_root, 0o700)

    with tempfile.TemporaryDirectory(prefix="mgw-chk-") as sock_dir:
        sock_path = os.path.join(sock_dir, "mailgw.sock")
        close = _make_fake_unix_gateway(sock_path)
        try:
            rc = main(
                ["--check", "--socket", sock_path, "--attachments-root", str(att_root)],
                server_uid=os.getuid,
            )
            assert rc == 0
            out = capsys.readouterr().out
            assert "OK   service_user:" in out
            assert "OK   mcp_initialize:" in out
            assert "OK   socket_and_tools:" in out
            assert "OK   list_accounts:" in out
            assert "OK   attachments_root:" in out
            # Never leaks email addresses or creates mail-attachments subdir
            assert "segreto@pec.test" not in out
            assert not (att_root / "mail-attachments").exists()

            # JSON output mode
            rc_json = main(
                [
                    "--check",
                    "--json",
                    "--socket",
                    sock_path,
                    "--attachments-root",
                    str(att_root),
                ],
                server_uid=os.getuid,
            )
            assert rc_json == 0
            report = json.loads(capsys.readouterr().out)
            assert report["ok"] is True
            assert report["accounts"] == [
                {"account_id": "pec1", "provider": "pec", "status": "ready"}
            ]
            assert all(c["ok"] for c in report["checks"])
        finally:
            close()


def test_check_fails_when_service_user_missing(capsys):
    rc = main(["--check", "--json"], server_uid=lambda: None)
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["service_user"]["ok"] is False
    assert "install.sh" in by_name["service_user"]["hint"]
    assert by_name["socket_and_tools"]["ok"] is False
    assert by_name["list_accounts"]["ok"] is False


def test_check_fails_on_socket_errors_and_peer_uid_mismatch(
    tmp_path, monkeypatch, capsys
):
    import os
    import tempfile

    # Missing socket
    missing_sock = str(tmp_path / "missing.sock")
    rc = main(["--check", "--socket", missing_sock], server_uid=os.getuid)
    assert rc == 1
    out = capsys.readouterr().out
    assert "FAIL socket_and_tools:" in out
    assert "hint:" in out

    # Peer UID mismatch
    with tempfile.TemporaryDirectory(prefix="mgw-chk-") as sock_dir:
        sock_path = os.path.join(sock_dir, "mailgw.sock")
        close = _make_fake_unix_gateway(sock_path)
        try:
            monkeypatch.setattr(
                "mailgw_proxy.client.peer_uid", lambda _sock: os.getuid() + 999
            )
            rc_mismatch = main(
                ["--check", "--json", "--socket", sock_path], server_uid=os.getuid
            )
            assert rc_mismatch == 1
            report = json.loads(capsys.readouterr().out)
            by_name = {c["name"]: c for c in report["checks"]}
            assert by_name["socket_and_tools"]["ok"] is False
            assert "identità" in by_name["socket_and_tools"]["detail"]
        finally:
            close()


def test_check_fails_on_socket_permission_denied_with_mailgwclients_hint(
    monkeypatch, capsys
):
    import errno
    import os
    import socket as socket_mod

    class _DeniedSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, _t):
            pass

        def connect(self, _path):
            raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(socket_mod, "socket", lambda *a, **kw: _DeniedSocket())
    rc = main(
        ["--check", "--json", "--socket", "/tmp/denied.sock"], server_uid=os.getuid
    )
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["socket_and_tools"]["ok"] is False
    assert "mailgwclients" in by_name["socket_and_tools"]["hint"]


def test_check_validates_attachments_root_safety(tmp_path, monkeypatch, capsys):
    import os
    import tempfile

    monkeypatch.setattr("mailgw_proxy.client.peer_uid", lambda _sock: os.getuid())

    wide_755 = tmp_path / "wide-755"
    wide_755.mkdir()
    os.chmod(wide_755, 0o755)

    wide_777 = tmp_path / "wide-777"
    wide_777.mkdir()
    os.chmod(wide_777, 0o777)

    good_dir = tmp_path / "good"
    good_dir.mkdir()
    os.chmod(good_dir, 0o700)
    symlink_dir = tmp_path / "link-dir"
    symlink_dir.symlink_to(good_dir)

    with tempfile.TemporaryDirectory(prefix="mgw-chk-") as sock_dir:
        sock_path = os.path.join(sock_dir, "mailgw.sock")
        close = _make_fake_unix_gateway(sock_path)
        try:
            for bad_root in (
                "relative/path",
                str(tmp_path / "does-not-exist"),
                str(wide_755),
                str(wide_777),
                str(symlink_dir),
            ):
                rc = main(
                    [
                        "--check",
                        "--json",
                        "--socket",
                        sock_path,
                        "--attachments-root",
                        bad_root,
                    ],
                    server_uid=os.getuid,
                )
                assert rc == 1, bad_root
                report = json.loads(capsys.readouterr().out)
                by_name = {c["name"]: c for c in report["checks"]}
                assert by_name["attachments_root"]["ok"] is False, bad_root
                assert by_name["attachments_root"]["hint"], bad_root
        finally:
            close()


@pytest.mark.parametrize(
    "bad", ["Codex", "AIWorkspace", "app", "", "a" * 33, "Bad!", "codex\n"]
)
def test_print_config_rejects_invalid_requester_flag(bad, capsys):
    rc = main(
        ["--print-config", "codex", "--requester", bad], server_uid=_forbid_server_uid
    )
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("mailgw_proxy:")
    assert REQUESTER.pattern in captured.err
    assert "app" in captured.err


@pytest.mark.parametrize("bad", ["AIWorkspace", "Codex", "app", "", "a" * 33, "Bad!"])
def test_print_config_rejects_invalid_requester_env(bad, monkeypatch, capsys):
    monkeypatch.setenv("MAILGW_REQUESTER", bad)
    rc = main(["--print-config", "codex"], server_uid=_forbid_server_uid)
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("mailgw_proxy:")
    assert REQUESTER.pattern in captured.err
    assert "app" in captured.err


@pytest.mark.parametrize("bad", ["Codex", "app", "", "Bad!"])
@pytest.mark.parametrize("extra", [[], ["--transport", "streamable-http"]])
def test_startup_rejects_invalid_requester_flag_before_socket(bad, extra, capsys):
    rc = main([*extra, "--requester", bad], server_uid=_forbid_server_uid)
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("mailgw_proxy:")
    assert REQUESTER.pattern in captured.err
    assert "app" in captured.err


@pytest.mark.parametrize("bad", ["AIWorkspace", "app", ""])
def test_startup_rejects_invalid_requester_env_before_socket(bad, monkeypatch, capsys):
    monkeypatch.setenv("MAILGW_REQUESTER", bad)
    rc = main([], server_uid=_forbid_server_uid)
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("mailgw_proxy:")
    assert REQUESTER.pattern in captured.err
    assert "app" in captured.err


@pytest.mark.parametrize("bad", ["Codex", "app", "", "a" * 33, "Bad!"])
def test_render_client_config_rejects_invalid_requester(bad):
    with pytest.raises(ValueError) as excinfo:
        render_client_config("codex", requester=bad)
    message = str(excinfo.value)
    assert REQUESTER.pattern in message
    assert "app" in message


def test_help_mentions_requester_format_and_reserved_name(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"], server_uid=_forbid_server_uid)
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    assert REQUESTER.pattern in help_text
    assert "app" in help_text


@pytest.mark.parametrize("good", ["codex", "ai-workspace", "a", "a" * 32, "bot_1"])
def test_shared_requester_validation_accepts_valid_names_in_cli_and_gate(good, capsys):
    assert validate_requester(good) == good
    rc = main(
        ["--print-config", "codex", "--requester", good], server_uid=_forbid_server_uid
    )
    assert rc == 0
    assert f'"--requester", "{good}"' in capsys.readouterr().out

    gate = Gate(
        MailService({}), lambda: (_ for _ in ()).throw(OSError()), None, state_dir=None
    )
    result = gate.dispatch("get_capabilities", {}, requester=good)
    assert "enabled_tools" in result


@pytest.mark.parametrize(
    "bad", ["Codex", "AIWorkspace", "app", "", "a" * 33, "Bad!", 123]
)
def test_shared_requester_validation_rejects_invalid_names_in_helper_and_gate(bad):
    with pytest.raises(ValueError):
        validate_requester(bad)
    gate = Gate(
        MailService({}), lambda: (_ for _ in ()).throw(OSError()), None, state_dir=None
    )
    with pytest.raises(GatewayError) as excinfo:
        gate.dispatch("get_capabilities", {}, requester=bad)
    assert excinfo.value.code == "INVALID_ARGUMENT"


@pytest.mark.parametrize(
    "extra_args,expected_flag",
    [
        (["--transport", "streamable-http"], "--transport streamable-http"),
        (["--host", "127.0.0.1"], "--host"),
        (["--host", "::1"], "--host"),
        (["--port", "8765"], "--port"),
        (["--port", "0"], "--port"),
        (["--auth-token-file", "/tmp/token"], "--auth-token-file"),
        (
            ["--transport", "streamable-http", "--host", "127.0.0.1", "--port", "9000"],
            "--port",
        ),
    ],
)
def test_print_config_rejects_http_flags(extra_args, expected_flag, capsys):
    rc = main(["--print-config", "cursor", *extra_args], server_uid=_forbid_server_uid)
    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--print-config" in captured.err
    assert "stdio" in captured.err
    assert expected_flag in captured.err


def test_print_config_accepts_explicit_stdio_transport(capsys):
    rc = main(
        ["--print-config", "cursor", "--transport", "stdio"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out)["mcpServers"]["mail-gateway"]["args"] == []


def test_print_config_read_only_omits_attachments_root_and_warns_stderr(capsys):
    import tomllib

    rc = main(
        ["--print-config", "codex", "--read-only", "--attachments-root", "/tmp/att"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    captured = capsys.readouterr()
    config = tomllib.loads(captured.out)
    assert config["mcp_servers"]["mail-gateway"] == {
        "command": "mailgw-proxy",
        "args": ["--read-only"],
    }
    assert "--attachments-root" not in captured.out
    assert "--attachments-root" in captured.err
    assert "--read-only" in captured.err


def test_render_client_config_omits_attachments_root_when_read_only():
    rendered = render_client_config(
        "cursor", read_only=True, attachments_root="/tmp/att"
    )
    data = json.loads(rendered)
    assert data["mcpServers"]["mail-gateway"]["args"] == ["--read-only"]


def test_print_config_read_only_warns_for_env_attachments_root(monkeypatch, capsys):
    monkeypatch.setenv("MAILGW_ATTACHMENTS_ROOT", "/tmp/env-att")
    rc = main(
        ["--print-config", "cursor", "--read-only"], server_uid=_forbid_server_uid
    )
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["mcpServers"]["mail-gateway"]["args"] == ["--read-only"]
    assert "--attachments-root" in captured.err


def test_format_http_url_brackets_ipv6():
    assert _format_http_url("127.0.0.1", 8765) == "http://127.0.0.1:8765/mcp"
    assert _format_http_url("localhost", 8765) == "http://localhost:8765/mcp"
    assert _format_http_url("::1", 8765) == "http://[::1]:8765/mcp"


@pytest.mark.parametrize(
    "read_only,expected_mode", [(False, "read-write"), (True, "read-only")]
)
def test_streamable_http_prints_bound_url_and_mode_without_token(
    monkeypatch, capsys, read_only, expected_mode
):
    import re

    token = "super-secret-token-never-print-me"
    monkeypatch.setenv("MAILGW_HTTP_TOKEN", token)
    bound_ports: list[int] = []

    def fake_serve_forever(self):
        bound_ports.append(self.bound_port)

    monkeypatch.setattr(StreamableHttpServer, "serve_forever", fake_serve_forever)
    argv = ["--transport", "streamable-http", "--port", "0"]
    if read_only:
        argv.append("--read-only")
    rc = main(argv, server_uid=lambda: None)
    assert rc == 0
    assert len(bound_ports) == 1 and bound_ports[0] > 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"http://127.0.0.1:{bound_ports[0]}/mcp" in captured.err
    assert f"({expected_mode})" in captured.err
    assert re.search(r"http://127\.0\.0\.1:\d+/mcp", captured.err)
    assert token not in captured.err
    assert token not in captured.out


def test_streamable_http_subprocess_flushes_readiness_line_immediately():
    import signal
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    token = "subprocess-secret-token-12345"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mailgw_proxy",
            "--transport",
            "streamable-http",
            "--port",
            "0",
            "--read-only",
        ],
        cwd=root,
        env={
            "PYTHONPATH": str(root / "src"),
            "MAILGW_HTTP_TOKEN": token,
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stderr.readline()
        assert "http://127.0.0.1:" in line
        assert "/mcp" in line
        assert "(read-only)" in line
        assert token not in line
    finally:
        proc.send_signal(signal.SIGINT)
        out, _ = proc.communicate(timeout=5)
        assert out == ""
