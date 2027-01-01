"""Ripristino di una versione precedente: lo stato attuale deve restare leggibile e non riaprirsi."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fakes import install_six_tool_code
from mailgw import config, migrate
from mailgw.errors import ConfigError, GatewayError
from mailgw.gate import DEFAULT_MODES, Gate, read_mode_overrides
from mailgw.history import History
from mailgw.service import MailService

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "fit-state.sh"
ASIDE = config.SET_ASIDE_NAME

GMAIL = {"type": "gmail", "address": "a@example.com", "refresh_token_name": "a-token"}
OUTLOOK = {
    "type": "outlook",
    "address": "b@example.com",
    "refresh_token_name": "b-token",
}
POSTE = {
    "type": "pec",
    "address": "c@postecert.it",
    "host": "mail.postecert.it",
    "port": 993,
    "drafts_folder": "Bozze",
    "secret_name": "c-password",
}
ARUBA = {
    "type": "pec",
    "address": "d@pec.it",
    "host": "imaps.pec.aruba.it",
    "port": 993,
    "drafts_folder": "INBOX.Drafts",
    "secret_name": "d-password",
}
CUSTOM = {**ARUBA, "address": "e@example.org", "host": "imap.example.org"}
NOTES = {"description": "Posta di lavoro", "default": True}
ACCOUNTS = {
    "uno": {**GMAIL, **NOTES},
    "due": {**OUTLOOK, "tenant": "consumers"},
    "poste": {**POSTE, "sent_folder": "Inviata", "description": "PEC"},
    "aruba": {**ARUBA, "description": "Altra PEC"},
}
MODES = {
    "list_folders": "off",
    "read_messages": "ask",
    "read_thread": "off",
    "read_message": "ask",
    "create_draft": "off",
}


class Install:
    """Cartelle di un'installazione: codice a sei strumenti in `old`, quello attuale in `new`."""

    def __init__(self, root: Path):
        self.old, self.new = root / "old", ROOT / "src"
        install_six_tool_code(self.old)
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o700)
        self.cfg = root / "config.json"
        self.write_config()

    def write_config(self, **fields):
        base = {
            "socket_path": "/x",
            "allowed_uids": [501],
            "accounts": {},
            "secrets_dir": str(self.cfg.parent / "secrets"),
            "providers": migrate.DEFAULT_PROVIDERS,
        }
        self.cfg.write_text(json.dumps({**base, **fields}))

    def put(self, name, data):
        path = self.state / name
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        path.chmod(0o600)

    def get(self, name):
        return json.loads((self.state / name).read_text())

    def accounts(self):
        return self.get("accounts.json")["accounts"]

    def modes(self):
        return {**DEFAULT_MODES, **read_mode_overrides(str(self.state))}

    def fit(self, app=None):
        return subprocess.run(
            [
                "/bin/bash",
                str(SCRIPT),
                str(app or self.old),
                str(self.cfg),
                str(self.state),
                sys.executable,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def upgrade(self):
        migrate.migrate_settings(str(self.state))
        return migrate.restore_set_aside(
            str(self.state), str(self.state / "accounts.json"), str(self.cfg)
        )

    def files(self):
        return {p.name: p.read_bytes() for p in self.state.iterdir()}


@pytest.fixture
def box(tmp_path):
    install = Install(tmp_path)
    install.put("modes.json", {"modes": MODES})
    install.put("accounts.json", {"accounts": ACCOUNTS})
    return install


def test_older_version_reads_everything_it_can_and_the_rest_is_set_aside(box):
    res = box.fit()
    assert res.returncode == 0, res.stderr
    assert box.get("modes.json") == {
        "modes": {"read_message": "ask", "create_draft": "off"}
    }
    assert box.accounts() == {
        "uno": GMAIL,
        "due": {**OUTLOOK, "tenant": "consumers"},
        "poste": {**POSTE, "sent_folder": "Inviata"},
    }
    assert "aruba" in res.stdout and "list_folders" in res.stdout
    assert box.get(ASIDE) == {
        "modes": {"list_folders": "off", "read_messages": "ask", "read_thread": "off"},
        "fields": {
            "uno": {"address": "a@example.com", "fields": NOTES},
            "poste": {"address": "c@postecert.it", "fields": {"description": "PEC"}},
        },
        "accounts": {"aruba": ACCOUNTS["aruba"]},
    }
    assert {p.stat().st_mode & 0o777 for p in box.state.iterdir()} == {0o600}


def test_going_back_and_forth_gives_the_same_state(box):
    assert box.fit().returncode == 0
    assert box.fit().returncode == 0  # rieseguito: non perde ciò che è già da parte
    messages = box.upgrade()
    assert any("aruba" in line for line in messages)
    assert box.accounts() == ACCOUNTS
    assert box.get("modes.json") == {"modes": MODES}
    assert not (box.state / ASIDE).exists()
    assert box.upgrade() == []


def test_same_version_and_absent_state_are_left_alone(box, tmp_path):
    before = box.files()
    res = box.fit(box.new)
    assert res.returncode == 0 and res.stdout == "", res.stderr
    assert box.files() == before
    for name in before:
        (box.state / name).unlink()
    assert box.fit().returncode == 0 and box.files() == {}
    shutil.rmtree(box.state)
    assert box.fit().returncode == 0 and not box.state.exists()


def test_account_whose_sent_folder_stops_the_older_version_is_set_aside(box):
    item = {**POSTE, "sent_folder": "Sent Items"}
    box.put("accounts.json", {"accounts": {"poste": item, "uno": GMAIL}})
    assert box.fit().returncode == 0
    assert box.accounts() == {"uno": GMAIL}
    box.upgrade()
    assert box.accounts() == {"poste": item, "uno": GMAIL}


def test_host_allowed_only_by_the_replaced_config(box):
    """Il salvataggio riporta un config.json senza il server: la casella non deve fermare il servizio."""
    box.put("accounts.json", {"accounts": {"altra": CUSTOM, "uno": GMAIL}})
    assert box.fit(box.new).returncode == 0
    assert box.accounts() == {"uno": GMAIL}
    assert any("ancora da parte" in line for line in box.upgrade())
    assert box.get(ASIDE)["accounts"] == {"altra": CUSTOM}
    box.write_config(allowed_imap_hosts=["imap.example.org"])
    box.upgrade()
    assert box.accounts() == {"altra": CUSTOM, "uno": GMAIL}
    assert not (box.state / ASIDE).exists()


def test_choices_made_in_the_older_version_win(box):
    assert box.fit().returncode == 0
    # Nella versione a sei strumenti: una casella tolta, una rifatta con un altro indirizzo, la PEC
    # ricollegata con un altro nome, tutti gli strumenti spenti tranne uno.
    again = {**GMAIL, "address": "nuova@example.com"}
    box.put("accounts.json", {"accounts": {"uno": again, "pec2": ARUBA}})
    box.put("settings.json", {"enabled_tools": ["read_message"]})
    box.upgrade()
    assert box.accounts() == {"uno": again, "pec2": ARUBA}
    modes = box.modes()
    assert modes.pop("read_message") == "ask"
    assert set(modes.values()) == {"off"}


def test_second_default_account_is_not_restored(box):
    assert box.fit().returncode == 0
    accounts = box.accounts()
    accounts["due"]["default"] = True
    box.put("accounts.json", {"accounts": accounts})
    box.upgrade()
    assert "default" not in box.accounts()["uno"]
    assert box.accounts()["uno"]["description"] == NOTES["description"]
    config.load_accounts_file(str(box.state / "accounts.json"))


@pytest.mark.parametrize("current", [None, "free", "ask", "off"])
def test_mode_set_aside_never_reopens_while_it_waits(box, current):
    """Vale subito, anche per la versione nuova ancora in funzione durante il ripristino."""
    box.put("modes.json", {"modes": {"read_messages": current} if current else {}})
    box.put(
        ASIDE,
        {
            "modes": {"read_messages": "ask", "futuro": "off"},
            "fields": {},
            "accounts": {},
        },
    )
    expected = "off" if current == "off" else "ask"
    assert box.modes()["read_messages"] == expected
    box.upgrade()
    assert box.get("modes.json")["modes"]["read_messages"] == expected
    # Il nome che neppure questa versione conosce resta per quella che lo conosce.
    assert box.get(ASIDE)["modes"] == {"futuro": "off"}


@pytest.mark.parametrize(
    "content",
    [
        "{non json",
        "[]",
        "null",
        "{}",
        '{"modes": {"read_thread": "x"}, "fields": {}, "accounts": {}}',
        '{"modes": {}, "fields": {"uno": {}}, "accounts": {}}',
        '{"modes": {}, "fields": {}, "accounts": {"uno": 1}}',
    ],
)
def test_unreadable_set_aside_file_closes_and_stops_the_upgrade(box, content):
    box.put(ASIDE, content)
    with pytest.raises(ConfigError):
        read_mode_overrides(str(box.state))
    with pytest.raises(ConfigError):
        box.upgrade()
    assert (box.state / ASIDE).read_text() == content


@pytest.mark.parametrize("fail_at", [1, 2, 3])
def test_interrupted_upgrade_keeps_the_set_aside_state_and_converges(
    box, monkeypatch, fail_at
):
    box.put(
        "modes.json", {"modes": {**MODES, "futuro": "off"}}
    )  # lascia un resto: tre scritture
    assert box.fit().returncode == 0
    write, calls = config.write_json_atomic, []

    def failing(path, data):
        calls.append(path)
        if len(calls) == fail_at:
            raise OSError("disco pieno")
        write(path, data)

    monkeypatch.setattr(config, "write_json_atomic", failing)
    with pytest.raises(OSError):
        box.upgrade()
    assert box.modes()["list_folders"] == "off"
    monkeypatch.setattr(config, "write_json_atomic", write)
    box.upgrade()
    assert box.accounts() == ACCOUNTS
    assert box.get("modes.json") == {"modes": MODES}


@pytest.mark.parametrize(
    "first,second,kept",
    [("off", "free", "off"), ("ask", "free", "ask"), ("free", "ask", "ask")],
)
def test_running_again_keeps_the_stricter_mode(box, first, second, kept):
    for mode in (first, second):
        box.put("modes.json", {"modes": {"list_folders": mode}})
        assert box.fit().returncode == 0
    assert box.get(ASIDE)["modes"] == {"list_folders": kept}


@pytest.mark.parametrize("damaged", [False, True])
def test_mode_change_waits_while_modes_are_set_aside(box, damaged):
    """Il servizio nuovo resta in funzione fino al riavvio: non deve disfare il ripristino."""
    assert box.fit().returncode == 0
    if damaged:
        box.put(ASIDE, "{non json")
    before = box.files()
    gate = Gate(
        MailService({}), lambda: (b"k1", b"k2"), History(None), state_dir=str(box.state)
    )
    with pytest.raises(GatewayError) as refused:
        gate.set_mode("read_message", "free")
    assert refused.value.code == "INTERNAL"
    assert box.files() == before
    if not damaged:
        box.upgrade()
        gate.set_mode("read_message", "free")
        assert gate.modes()["read_message"] == "free"


@pytest.mark.parametrize("name", ["modes.json", "accounts.json", ASIDE])
def test_null_is_reported_by_the_older_version_and_never_overwritten(box, name):
    """Le versioni precedenti leggono `null` come file assente."""
    box.put(name, "null")
    res = box.fit()
    assert res.returncode != 0 and "stato non adattato" in res.stderr
    assert (box.state / name).read_text() == "null"


@pytest.mark.parametrize("name", ["modes.json", "accounts.json"])
def test_one_unreadable_file_is_reported_and_the_other_is_still_fixed(box, name):
    box.put(name, "{non json")
    res = box.fit()
    assert res.returncode != 0 and "stato non adattato" in res.stderr
    assert (box.state / name).read_text() == "{non json"
    if name == "modes.json":
        assert set(box.accounts()) == {"uno", "due", "poste"}
    else:
        assert "list_folders" not in box.get("modes.json")["modes"]


@pytest.mark.parametrize("broken", ["code", "config"])
def test_nothing_is_touched_when_the_restored_version_cannot_judge(box, broken):
    if broken == "code":
        (box.old / "mailgw/service.py").unlink()
    else:
        box.cfg.write_text("{non json")
    before = box.files()
    res = box.fit()
    assert res.returncode != 0 and "stato non adattato" in res.stderr
    assert box.files() == before


def test_linked_state_file_is_refused(box, tmp_path):
    target = tmp_path / "altrove.json"
    target.write_text(json.dumps({"modes": MODES}))
    target.chmod(0o600)
    (box.state / "modes.json").unlink()
    os.symlink(target, box.state / "modes.json")
    before = target.read_text()
    assert box.fit(box.new).returncode != 0
    assert target.read_text() == before
