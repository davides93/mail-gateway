"""Strumenti attivabili: spenti = assenti da tools/list del proxy E rifiutati dal servizio sul socket."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mailgw import config
from mailgw.errors import ConfigError
from mailgw.service import ALL_TOOLS, MailService, parse_enabled_tools
from test_flow import DRAFT, SIX, attachment_args, first_message, raw_call

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "set-tools.sh"


def listed(w):
    return [t["name"] for t in w.proxy.rpc("tools/list")["result"]["tools"]]


def socket_op(w, op, params):
    return raw_call(w, {"v": 1, "id": "t", "op": op, "params": params})


@pytest.mark.macos
def test_default_is_all_six_and_contract_names(world):
    assert listed(world) == SIX and tuple(SIX) == ALL_TOOLS


@pytest.mark.macos
def test_get_capabilities_is_internal_not_a_tool(world):
    reply = socket_op(world, "get_capabilities", {})
    assert reply["ok"] and reply["result"] == {"enabled_tools": SIX}
    assert "get_capabilities" not in listed(world)
    assert "error" in world.proxy.rpc(
        "tools/call", {"name": "get_capabilities", "arguments": {}}
    )
    assert not socket_op(world, "get_capabilities", {"x": 1})["ok"]


@pytest.mark.macos
def test_disabled_tools_hidden_in_proxy_and_refused_by_service(world):
    args = attachment_args(world, "pec")  # prima di spegnere
    world.server._service.set_enabled_tools(
        ["list_accounts", "search_messages", "read_message"]
    )
    assert listed(world) == ["list_accounts", "search_messages", "read_message"]
    # il proxy inoltra comunque e il servizio rifiuta
    failed, err = world.proxy.tool("create_draft", **DRAFT)
    assert failed and err["code"] == "TOOL_DISABLED" and err["retryable"] is False
    failed, err = world.proxy.tool("save_attachment", **args)
    assert failed and err["code"] == "TOOL_DISABLED"
    assert not (world.attachments.exists() and any(world.attachments.iterdir()))
    # direttamente sul socket (aggira il proxy): create_draft e fetch_attachment bloccati
    assert socket_op(world, "create_draft", DRAFT)["error"]["code"] == "TOOL_DISABLED"
    assert (
        socket_op(world, "fetch_attachment", args)["error"]["code"] == "TOOL_DISABLED"
    )
    assert (
        socket_op(
            world,
            "list_attachments",
            {k: args[k] for k in ("account_id", "message_id")},
        )["error"]["code"]
        == "TOOL_DISABLED"
    )
    # quelli accesi funzionano
    assert world.proxy.tool("list_accounts")[0] is False
    assert first_message(world, "pec")


@pytest.mark.macos
def test_read_only_pure_and_reenable(world):
    world.server._service.set_enabled_tools(
        ["list_accounts", "search_messages", "read_message", "list_attachments"]
    )
    assert socket_op(world, "create_draft", DRAFT)["error"]["code"] == "TOOL_DISABLED"
    world.server._service.set_enabled_tools(None)
    assert listed(world) == SIX
    assert world.proxy.tool("create_draft", **DRAFT)[0] is False


@pytest.mark.macos
def test_everything_off_even_list_accounts(world):
    world.server._service.set_enabled_tools([])
    assert listed(world) == []
    assert socket_op(world, "list_accounts", {})["error"]["code"] == "TOOL_DISABLED"
    assert socket_op(world, "get_capabilities", {})["result"] == {"enabled_tools": []}


@pytest.mark.parametrize(
    "bad",
    [
        "list_accounts",
        ["send_message"],
        ["fetch_attachment"],
        ["get_capabilities"],
        ["list_accounts", "list_accounts"],
        [1],
        {"a": 1},
        ["LIST_ACCOUNTS"],
        [None],
    ],
)
def test_invalid_enabled_tools_rejected(bad):
    with pytest.raises(ValueError):
        parse_enabled_tools(bad)
    with pytest.raises(ConfigError):
        config.build(
            {
                "socket_path": "/x",
                "allowed_uids": [1],
                "accounts": {},
                "enabled_tools": bad,
            }
        )
    with pytest.raises(ValueError):
        MailService({}, enabled_tools=bad)


def test_config_default_and_subset():
    base = {"socket_path": "/x", "allowed_uids": [1], "accounts": {}}
    assert config.build(base).enabled_tools == frozenset(ALL_TOOLS)
    assert config.build({**base, "enabled_tools": ["read_message"]}).enabled_tools == {
        "read_message"
    }


def test_proxy_fails_closed_when_service_cannot_say(world):
    # servizio che non risponde a get_capabilities: errore, non l'elenco completo
    class Old:
        def call(self, op, params):
            from mailgw.errors import GatewayError

            raise GatewayError("INVALID_ARGUMENT")

    from mailgw_proxy.mcp import McpProxy

    reply = McpProxy(Old(), None).handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert "error" in reply and "result" not in reply


# --- set-tools.sh (prova senza root) ---
@pytest.fixture
def root(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "config.json").write_text(
        json.dumps({"socket_path": "/x", "allowed_uids": [501], "accounts": {}})
    )
    return tmp_path


def sh(root, *args):
    env = {
        "PATH": "/usr/bin:/bin",
        "MAILGW_TEST_ROOT": str(root),
        "MAILGW_TEST_PY": sys.executable,
    }
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def cfg(root):
    return json.loads((root / "etc" / "config.json").read_text())


def test_script_set_all_none_show(root):
    assert sh(root, "show").stdout.strip() == "attivi: tutti (default)"
    assert sh(root, "set", "list_accounts,read_message").returncode == 0
    assert cfg(root)["enabled_tools"] == ["list_accounts", "read_message"]
    assert cfg(root)["socket_path"] == "/x"
    assert "list_accounts, read_message" in sh(root, "show").stdout
    assert sh(root, "set", "none").returncode == 0 and cfg(root)["enabled_tools"] == []
    assert sh(root, "show").stdout.strip() == "attivi: nessuno"
    assert sh(root, "all").returncode == 0 and "enabled_tools" not in cfg(root)
    assert oct((root / "etc" / "config.json").stat().st_mode & 0o777) == "0o644"
    assert not list((root / "etc").glob(".config.*"))
    # il risultato è accettato dal servizio
    config.build({**cfg(root), "enabled_tools": ["create_draft"]})


@pytest.mark.parametrize(
    "args",
    [
        ("set", "send_message"),
        ("set", "list_accounts,list_accounts,x"),
        ("set", "fetch_attachment"),
        ("set", "a;b"),
        ("set", ""),
        ("set",),
        ("frob",),
        ("all", "x"),
        ("set", "../x"),
    ],
)
def test_script_rejects_bad_input(root, args):
    before = (root / "etc" / "config.json").read_text()
    assert sh(root, *args).returncode == 2
    assert (root / "etc" / "config.json").read_text() == before


def test_sighup_reload_keeps_previous_list_when_file_is_invalid():
    from mailgw.__main__ import reload_enabled_tools

    service = MailService({}, enabled_tools=["read_message"])
    good = config.build(
        {
            "socket_path": "/x",
            "allowed_uids": [1],
            "accounts": {},
            "enabled_tools": ["list_accounts"],
        }
    )
    assert reload_enabled_tools(service, lambda: good) is True
    assert service.dispatch("get_capabilities", {}) == {
        "enabled_tools": ["list_accounts"]
    }

    def broken():
        raise ConfigError("enabled_tools: no")

    assert reload_enabled_tools(service, broken) is False
    assert service.dispatch("get_capabilities", {}) == {
        "enabled_tools": ["list_accounts"]
    }
