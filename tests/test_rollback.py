"""Ritorno a una versione precedente e riaggiornamento.

Le versioni precedenti sono riprodotte qui dalle sole regole che contano (lettori di stato e scrittura
di `set-tools.sh`): otto strumenti senza `read_attachment_text`, oppure sei più `settings.json`.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mailgw import config, migrate
from mailgw.errors import ConfigError
from mailgw.gate import (
    ATTACHMENT_TEXT_MODE_NAME,
    DEFAULT_MODES,
    split_attachment_text_mode,
)
from mailgw.service import ALL_TOOLS

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "set-tools.sh"
NEW = "read_attachment_text"
KEY = "read_attachment_text_ceiling"
EIGHT = tuple(t for t in ALL_TOOLS if t != NEW)
SIX = tuple(t for t in EIGHT if t not in ("list_folders", "read_messages"))
BASE = {"socket_path": "/x", "allowed_uids": [501], "accounts": {}}


def old_set_tools(cfg, names):
    """`set-tools.sh` precedente: tocca solo `enabled_tools`. None = `all`."""
    out = dict(cfg)
    if names is None:
        out.pop("enabled_tools", None)
    else:
        out["enabled_tools"] = list(names)
    return out


def six_tool_modes(state):
    """Lettore di `modes.json` della versione a sei strumenti: un nome sconosciuto spegne tutto."""
    path = state / "modes.json"
    stored = json.loads(path.read_text())["modes"] if path.exists() else {}
    if set(stored) - set(SIX):
        return dict.fromkeys(SIX, "off")
    return {tool: stored.get(tool, DEFAULT_MODES[tool]) for tool in SIX}


def put_state(state, name, data):
    path = state / name
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    os.chmod(path, 0o600)


def get_state(state, name):
    return json.loads((state / name).read_text())


@pytest.fixture
def state(tmp_path):
    path = tmp_path / "state"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def granted(names):
    """Configurazione in cui root ha incluso il nuovo strumento insieme a `names`."""
    return {**BASE, "enabled_tools": list(names), KEY: list(names)}


# ---- tetto di root -------------------------------------------------------------------------

LIST = ["list_accounts", "read_message"]

CASES = {
    "no list, no key": ({}, True),
    "no list, stale key": ({KEY: LIST}, True),
    "list, no key": ({"enabled_tools": LIST}, False),
    "matching key": ({"enabled_tools": LIST, KEY: LIST}, True),
    "old boolean is ignored": (
        {"enabled_tools": LIST, "read_attachment_text_enabled": True},
        False,
    ),
    "reordered list": ({"enabled_tools": LIST[::-1], KEY: LIST}, False),
    "shorter list": ({"enabled_tools": LIST[:1], KEY: LIST}, False),
    "longer list": ({"enabled_tools": [*LIST, "create_draft"], KEY: LIST}, False),
    "emptied list": ({"enabled_tools": [], KEY: LIST}, False),
    "empty and matching": ({"enabled_tools": [], KEY: []}, True),
    "list names the tool": ({"enabled_tools": [*LIST, NEW], KEY: []}, True),
}

MALFORMED = [
    None,
    True,
    "list_accounts",
    {},
    [1],
    [["x"]],
    ["nope"],
    [NEW],
    ["list_accounts", "list_accounts"],
]


def run_script(root, *args):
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


def script_root(tmp_path, cfg):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "config.json").write_text(json.dumps(cfg))
    return tmp_path


@pytest.mark.parametrize("name", CASES)
def test_ceiling_rule_is_the_same_in_service_upgrade_and_script(tmp_path, name):
    fields, allowed = CASES[name]
    cfg = {**BASE, **fields}
    assert (NEW in config.build(cfg).enabled_tools) is allowed
    assert (
        NEW in config.build(migrate.migrate(cfg, "/state")).enabled_tools
    ) is allowed
    result = run_script(script_root(tmp_path, cfg), "show")
    assert result.returncode == 0, result.stderr
    shown = result.stdout.strip().removeprefix("attivi: ")
    assert (shown == "tutti (default)" or NEW in shown.split(", ")) is allowed


@pytest.mark.parametrize("value", MALFORMED)
@pytest.mark.parametrize("fields", [{}, {"enabled_tools": LIST}])
def test_malformed_snapshot_is_refused_and_can_be_rewritten(tmp_path, value, fields):
    cfg = {**BASE, **fields, KEY: value}
    with pytest.raises(ConfigError):
        config.build(cfg)
    with pytest.raises(ConfigError):
        migrate.migrate(cfg, "/state")
    root = script_root(tmp_path, cfg)
    assert run_script(root, "show").returncode != 0
    assert run_script(root, "set", "list_accounts").returncode == 0
    config.build(json.loads((root / "etc" / "config.json").read_text()))


@pytest.mark.parametrize("names", [[], ["list_accounts"], [*LIST, "create_draft"]])
def test_old_script_changing_the_list_keeps_the_new_tool_closed_for_good(names):
    back = migrate.migrate(old_set_tools(granted(LIST), names), "/state")
    assert KEY not in back
    assert config.build(back).enabled_tools == set(names)
    # Tornare per caso alla lista di prima non riapre lo strumento.
    assert NEW not in config.build(old_set_tools(back, LIST)).enabled_tools


def test_old_script_all_opens_everything_and_drops_the_snapshot():
    back = migrate.migrate(old_set_tools(granted(LIST), None), "/state")
    assert KEY not in back
    assert config.build(back).enabled_tools == set(ALL_TOOLS)


@pytest.mark.parametrize("names", [LIST, []])
def test_migrate_alone_cannot_detect_an_identical_rewrite(names):
    # Con la lista vuota è `set read_attachment_text`, poi il vecchio `set none`. Il confronto tra le
    # liste non lo vede: lo chiude `deploy/revoke-stale-permit.sh`, che `upgrade.sh` esegue prima
    # della migrazione quando il codice da sostituire non conosce il campo (vedi test_deploy.py).
    back = migrate.migrate(old_set_tools(granted(names), names), "/state")
    assert NEW in config.build(back).enabled_tools


def test_upgrade_takes_a_new_snapshot_when_the_list_names_the_tool():
    out = migrate.migrate(
        {**BASE, "enabled_tools": ["read_message", NEW], KEY: LIST}, "/state"
    )
    assert out["enabled_tools"] == ["read_message"] and out[KEY] == ["read_message"]


# ---- settings.json -------------------------------------------------------------------------


@pytest.mark.parametrize("enabled", [list(SIX), ["list_accounts"], []])
@pytest.mark.parametrize("mode", ["ask", "free"])
def test_settings_without_the_new_name_turn_it_off(state, enabled, mode):
    put_state(state, ATTACHMENT_TEXT_MODE_NAME, {"mode": mode})
    put_state(state, "settings.json", {"enabled_tools": enabled})
    assert migrate.migrate_settings(str(state)) is True
    assert get_state(state, ATTACHMENT_TEXT_MODE_NAME) == {"mode": "off"}


@pytest.mark.parametrize("settings", [{}, {"enabled_tools": [NEW]}])
def test_settings_that_allow_the_new_tool_keep_its_mode(state, settings):
    put_state(state, ATTACHMENT_TEXT_MODE_NAME, {"mode": "ask"})
    put_state(state, "settings.json", settings)
    assert migrate.migrate_settings(str(state)) is True
    assert get_state(state, ATTACHMENT_TEXT_MODE_NAME) == {"mode": "ask"}


def test_settings_migration_without_a_dedicated_file_creates_none(state):
    put_state(state, "settings.json", {"enabled_tools": []})
    assert migrate.migrate_settings(str(state)) is True
    assert not (state / ATTACHMENT_TEXT_MODE_NAME).exists()


def test_settings_migration_replaces_an_unreadable_dedicated_file_with_off(state):
    put_state(state, ATTACHMENT_TEXT_MODE_NAME, "garbage")
    put_state(state, "settings.json", {"enabled_tools": []})
    assert migrate.migrate_settings(str(state)) is True
    assert get_state(state, ATTACHMENT_TEXT_MODE_NAME) == {"mode": "off"}


@pytest.mark.parametrize("fail_at", [1, 2, 3, 4])
def test_interrupted_settings_migration_stays_closed_and_converges(
    state, monkeypatch, fail_at
):
    """Scritture: file dedicato (scorporo), modes.json normalizzato, file dedicato off, modes.json."""
    put_state(
        state,
        "modes.json",
        {"modes": {**DEFAULT_MODES, NEW: "free", "read_message": "ask"}},
    )
    put_state(state, "settings.json", {"enabled_tools": ["read_message"]})
    write, calls = config.write_json_atomic, []

    def failing(path, data):
        calls.append(path)
        if len(calls) == fail_at:
            raise OSError("disco pieno")
        write(path, data)

    monkeypatch.setattr(config, "write_json_atomic", failing)
    with pytest.raises(OSError):
        migrate.migrate_settings(str(state))
    assert (state / "settings.json").exists()
    # Il nuovo strumento non è mai più aperto di prima del guasto.
    if fail_at == 4:
        assert get_state(state, ATTACHMENT_TEXT_MODE_NAME) == {"mode": "off"}

    monkeypatch.setattr(config, "write_json_atomic", write)
    assert migrate.migrate_settings(str(state)) is True
    assert get_state(state, ATTACHMENT_TEXT_MODE_NAME) == {"mode": "off"}
    modes = get_state(state, "modes.json")["modes"]
    assert modes["read_message"] == "ask"
    assert all(modes[tool] == "off" for tool in EIGHT if tool != "read_message")


# ---- modes.json ----------------------------------------------------------------------------


def test_upgrade_makes_an_eight_name_modes_file_readable_by_the_six_tool_version(state):
    written_by_eight = {
        **{t: DEFAULT_MODES[t] for t in EIGHT},
        "search_messages": "off",
        "read_message": "ask",
    }
    put_state(state, "modes.json", {"modes": written_by_eight})
    assert set(six_tool_modes(state).values()) == {"off"}
    assert migrate.migrate_settings(str(state)) is False
    assert get_state(state, "modes.json") == {
        "modes": {"search_messages": "off", "read_message": "ask"}
    }
    assert six_tool_modes(state) == {
        **{t: DEFAULT_MODES[t] for t in SIX},
        "search_messages": "off",
        "read_message": "ask",
    }
    assert not (state / ATTACHMENT_TEXT_MODE_NAME).exists()


def test_normalized_modes_file_is_not_rewritten(state, monkeypatch):
    put_state(state, "modes.json", {"modes": {"read_message": "ask"}})
    monkeypatch.setattr(
        config, "write_json_atomic", lambda *a: pytest.fail("scrittura inutile")
    )
    split_attachment_text_mode(str(state))


def test_known_limit_six_tool_version_rejects_a_mode_the_eight_tool_version_needs(
    state,
):
    put_state(state, "modes.json", {"modes": {"list_folders": "ask"}})
    assert migrate.migrate_settings(str(state)) is False
    assert set(six_tool_modes(state).values()) == {"off"}  # chiuso
    assert get_state(state, "modes.json") == {
        "modes": {"list_folders": "ask"}
    }  # recuperabile
