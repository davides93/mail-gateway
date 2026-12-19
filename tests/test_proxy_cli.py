"""Cross-platform CLI tests for mailgw-proxy packaging and --print-config helper."""

import json
import shlex
import shutil
import subprocess
import sys

import pytest

from mailgw_proxy.__main__ import DEFAULT_SOCKET, main


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for key in ("MAILGW_SOCKET", "MAILGW_ATTACHMENTS_ROOT", "MAILGW_REQUESTER"):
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
        ["--print-config", "codex", "--read-only", "--requester", "Codex"],
        server_uid=_forbid_server_uid,
    )
    assert rc == 0
    config = tomllib.loads(capsys.readouterr().out)
    assert config["mcp_servers"]["mail-gateway"] == {
        "command": "mailgw-proxy",
        "args": ["--read-only", "--requester", "Codex"],
    }
