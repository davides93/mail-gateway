"""read_thread: modo mai più libero della lettura, Cestino e Spam, niente messaggi persi in silenzio."""

import json

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap
from mailgw import config
from mailgw import gate as gatemod
from mailgw.errors import GatewayError
from mailgw.history import History
from mailgw.providers import gmail, imap_pec, outlook
from mailgw.service import ALL_TOOLS, MailService
from test_threads import _make_email

ROOT = "<root@example.test>"


def _msg(
    i: int, *, message_id=None, sender="a@example.test", subject=None, body=None
) -> bytes:
    return _make_email(
        sender=sender,
        to="io@pec.example.test",
        subject=subject or f"S{i}",
        body=body or f"Testo {i}",
        date=f"Mon, 07 Dec 2026 {i // 60:02d}:{i % 60:02d}:00 +0000",
        message_id=message_id or (ROOT if i == 0 else f"<m{i}@example.test>"),
        references=None if i == 0 else ROOT,
    )


def _entry(uid: int, i: int, raw: bytes | None = None):
    return uid, f" 7-Dec-2026 {i // 60:02d}:{i % 60:02d}:00 +0000", raw or _msg(i)


def _thread_id(service, account: str) -> str:
    found = service.dispatch("search_messages", {"account_id": account})
    return next(m["thread_id"] for m in found["messages"] if m["thread_id"])


def _read_all(service, account: str, tid: str, **extra) -> tuple[list[str], dict]:
    subjects, cursor, pages = [], None, 0
    while True:
        params = {"account_id": account, "thread_id": tid, "max_messages": 20, **extra}
        if cursor:
            params["cursor"] = cursor
        page = service.dispatch("read_thread", params)
        subjects += [m["untrusted_content"]["subject"] for m in page["messages"]]
        cursor, pages = page["next_cursor"], pages + 1
        if not cursor:
            return subjects, page
        assert pages < 100


@pytest.fixture
def pec():
    fake = fake_imap()
    fake.folders = {"INBOX": [_entry(1, 0)], "Sent": []}
    provider = imap_provider(fake)
    try:
        yield fake, MailService({"pec1": provider})
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()


def _gate(tmp_path, service, ceiling=ALL_TOOLS, stored=None):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    if stored is not None:
        config.write_json_atomic(str(state / "modes.json"), {"modes": stored})
    return gatemod.Gate(
        service,
        lambda: (b"k1", b"k2"),
        History(str(tmp_path / "h.sqlite3")),
        state_dir=str(state),
        ceiling=lambda: frozenset(ceiling),
        wait=2.0,
    )


def _old_modes(**changed):
    """modes.json di una versione senza read_thread."""
    return {
        **{t: gatemod.DEFAULT_MODES[t] for t in ALL_TOOLS if t != "read_thread"},
        **changed,
    }


# ---- modo effettivo --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changed,expected",
    [
        ({}, "free"),
        ({"read_message": "ask"}, "ask"),
        ({"read_messages": "ask"}, "ask"),
        ({"read_message": "off"}, "off"),
        ({"read_messages": "off"}, "off"),
        ({"read_message": "ask", "read_messages": "off"}, "off"),
    ],
)
def test_old_modes_file_read_thread_follows_reading(pec, tmp_path, changed, expected):
    fake, service = pec
    tid = _thread_id(service, "pec1")
    gate = _gate(tmp_path, service, stored=_old_modes(**changed))
    assert gate.modes()["read_thread"] == expected
    capabilities = gate.dispatch("get_capabilities", {}, "bot1")["enabled_tools"]
    assert ("read_thread" in capabilities) == (expected != "off")
    params = {"account_id": "pec1", "thread_id": tid}
    if expected == "free":
        assert gate.dispatch("read_thread", params, "bot1")["returned_messages"] == 1
        return
    fake.commands.clear()
    with pytest.raises(GatewayError) as caught:
        gate.dispatch("read_thread", params, "bot1")
    assert caught.value.code == (
        "APPROVAL_PENDING" if expected == "ask" else "TOOL_DISABLED"
    )
    if expected == "off":
        assert fake.commands == []


def test_later_reading_change_still_limits_read_thread(pec, tmp_path):
    _, service = pec
    tid = _thread_id(service, "pec1")
    gate = _gate(tmp_path, service)
    gate.set_mode("read_thread", gatemod.FREE)  # salvato esplicitamente libero
    params = {"account_id": "pec1", "thread_id": tid}
    assert gate.dispatch("read_thread", params, "bot1")["returned_messages"] == 1
    gate.set_mode("read_messages", gatemod.ASK)
    assert gate.modes()["read_thread"] == "ask"
    gate.set_mode("read_thread", gatemod.FREE)
    assert gate.modes()["read_thread"] == "ask"
    with pytest.raises(GatewayError) as caught:
        gate.dispatch("read_thread", params, "bot1")
    assert caught.value.code == "APPROVAL_PENDING"
    assert [p["op"] for p in gate.pending()] == ["read_thread"]
    gate.set_mode("read_message", gatemod.OFF)  # la richiesta aperta decade
    assert gate.pending() == []
    assert gate.modes()["read_thread"] == "off"


def test_read_thread_more_restrictive_than_reading_is_kept(pec, tmp_path):
    _, service = pec
    gate = _gate(tmp_path, service)
    gate.set_mode("read_thread", gatemod.ASK)
    assert gate.modes()["read_thread"] == "ask"
    assert gate.modes()["read_message"] == "free"


def test_root_ceiling_on_reading_closes_read_thread(pec, tmp_path):
    _, service = pec
    gate = _gate(
        tmp_path, service, ceiling=[t for t in ALL_TOOLS if t != "read_messages"]
    )
    assert gate.modes()["read_thread"] == "off"


@pytest.mark.parametrize("missing", ["read_message", "read_messages"])
def test_reading_disabled_in_service_disables_read_thread(pec, missing):
    _, service = pec
    tid = _thread_id(service, "pec1")
    service.set_enabled_tools([t for t in ALL_TOOLS if t != missing])
    assert (
        "read_thread" not in service.dispatch("get_capabilities", {})["enabled_tools"]
    )
    with pytest.raises(GatewayError) as caught:
        service.dispatch("read_thread", {"account_id": "pec1", "thread_id": tid})
    assert caught.value.code == "TOOL_DISABLED"


def test_read_thread_counts_in_the_reading_limit(pec, tmp_path):
    _, service = pec
    tid = _thread_id(service, "pec1")
    gate = _gate(tmp_path, service)
    for n in range(3):
        gate.dispatch(
            "read_thread",
            {
                "account_id": "pec1",
                "thread_id": tid,
                "max_messages": 20,
                "max_chars": 100 + n,
            },
            "bot1",
        )
    with pytest.raises(GatewayError) as caught:
        gate.dispatch(
            "read_thread",
            {"account_id": "pec1", "thread_id": tid, "max_messages": 20},
            "bot1",
        )
    assert caught.value.code == "RATE_LIMITED"


# ---- Gmail: Cestino e Spam -------------------------------------------------------------------


def _gmail(labels: dict[str, list[str]]):
    fake = fake_http()
    fake.gmail_messages, items = {}, []
    for n, (mid, label_ids) in enumerate(labels.items()):
        date = str(1796634000000 + n * 1000)
        fake.gmail_messages[mid] = {
            "raw": _msg(n, subject=mid),
            "internalDate": date,
            "threadId": "T1",
            "subject": mid,
            "from": "a@example.test",
        }
        items.append(
            {"id": mid, "threadId": "T1", "internalDate": date, "labelIds": label_ids}
        )
    fake.gmail_threads = {"T1": items}
    return fake


def test_gmail_trash_and_spam_only_on_request():
    fake = _gmail(
        {"inbox": ["INBOX"], "trash": ["TRASH"], "spam": ["SPAM"], "sent": ["SENT"]}
    )
    try:
        service = MailService({"g": http_provider(gmail, gmail.GmailProvider, fake)})
        tid = _thread_id(service, "g")
        page = service.dispatch("read_thread", {"account_id": "g", "thread_id": tid})
        assert [m["untrusted_content"]["subject"] for m in page["messages"]] == [
            "inbox",
            "sent",
        ]
        assert page["total_messages"] == 2
        assert page["trash_and_spam_included"] is False
        assert page["limits"] == []
        everything = service.dispatch(
            "read_thread",
            {"account_id": "g", "thread_id": tid, "include_trash_and_spam": True},
        )
        assert everything["total_messages"] == 4
        assert everything["trash_and_spam_included"] is True
    finally:
        fake.shutdown()
        fake.server_close()


def test_gmail_thread_only_in_trash_says_so():
    fake = _gmail({"trash": ["TRASH"]})
    try:
        service = MailService({"g": http_provider(gmail, gmail.GmailProvider, fake)})
        tid = _thread_id(service, "g")
        with pytest.raises(GatewayError) as caught:
            service.dispatch("read_thread", {"account_id": "g", "thread_id": tid})
        assert caught.value.code == "NOT_FOUND"
        assert "include_trash_and_spam" in str(caught.value.as_dict())
    finally:
        fake.shutdown()
        fake.server_close()


@pytest.mark.parametrize("flag", ["yes", 1, None])
def test_include_flag_must_be_boolean(pec, flag):
    _, service = pec
    tid = _thread_id(service, "pec1")
    with pytest.raises(GatewayError) as caught:
        service.dispatch(
            "read_thread",
            {"account_id": "pec1", "thread_id": tid, "include_trash_and_spam": flag},
        )
    assert caught.value.code == "INVALID_ARGUMENT"


# ---- Outlook ---------------------------------------------------------------------------------


def _outlook(folders: list[str]):
    fake = fake_http()
    # id delle cartelle di una casella italiana: il server non dà wellKnownName né nomi inglesi
    fake.outlook_special = {
        "deleteditems": "id-posta-eliminata",
        "junkemail": "id-posta-indesiderata",
    }
    fake.outlook_messages = {
        f"om{n:03d}": {
            "raw": _msg(n),
            "conversationId": "conv1",
            "parentFolderId": folder,
            "receivedDateTime": f"2026-12-07T{n // 60:02d}:{n % 60:02d}:00Z",
            "subject": f"S{n}",
            "from": "a@example.test",
        }
        for n, folder in enumerate(folders)
    }
    return fake


def test_outlook_italian_trash_folders_and_subfolders_excluded():
    fake = _outlook(
        [
            "id-inbox",
            "id-posta-eliminata",
            "id-posta-indesiderata",
            "id-sotto",
            "id-inbox",
        ]
    )
    fake.outlook_children = {"id-posta-eliminata": ["id-sotto"]}
    try:
        service = MailService(
            {"o": http_provider(outlook, outlook.OutlookProvider, fake)}
        )
        tid = _thread_id(service, "o")
        page = service.dispatch("read_thread", {"account_id": "o", "thread_id": tid})
        assert [m["untrusted_content"]["subject"] for m in page["messages"]] == [
            "S0",
            "S4",
        ]
        assert page["total_messages"] == 2
        assert not any("wellKnownName" in target for _, _, target, _ in fake.requests)
        everything = service.dispatch(
            "read_thread",
            {"account_id": "o", "thread_id": tid, "include_trash_and_spam": True},
        )
        assert everything["total_messages"] == 5
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_unknown_trash_folder_is_an_error_not_an_inclusion():
    fake = _outlook(["id-inbox", "id-posta-eliminata"])
    del fake.outlook_special["junkemail"]
    try:
        service = MailService(
            {"o": http_provider(outlook, outlook.OutlookProvider, fake)}
        )
        tid = _thread_id(service, "o")
        with pytest.raises(GatewayError) as caught:
            service.dispatch("read_thread", {"account_id": "o", "thread_id": tid})
        assert caught.value.code == "PROVIDER_UNAVAILABLE"
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_message_without_folder_is_an_error():
    fake = _outlook(["id-inbox", None])
    try:
        service = MailService(
            {"o": http_provider(outlook, outlook.OutlookProvider, fake)}
        )
        tid = _thread_id(service, "o")
        with pytest.raises(GatewayError) as caught:
            service.dispatch("read_thread", {"account_id": "o", "thread_id": tid})
        assert caught.value.code == "PROVIDER_UNAVAILABLE"
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_follows_next_link():
    fake = _outlook(["id-inbox"] * 45)
    fake.outlook_page_cap = 10
    try:
        service = MailService(
            {"o": http_provider(outlook, outlook.OutlookProvider, fake)}
        )
        tid = _thread_id(service, "o")
        subjects, last = _read_all(service, "o", tid)
        assert subjects == [f"S{n}" for n in range(45)]
        assert last["total_messages"] == 45 and last["limits"] == []
    finally:
        fake.shutdown()
        fake.server_close()


def test_outlook_scan_limit_is_declared(monkeypatch):
    monkeypatch.setattr(outlook, "MAX_THREAD_SCAN", 20)
    fake = _outlook(["id-inbox"] * 45)
    fake.outlook_page_cap = 10
    try:
        service = MailService(
            {"o": http_provider(outlook, outlook.OutlookProvider, fake)}
        )
        tid = _thread_id(service, "o")
        _, last = _read_all(service, "o", tid)
        assert last["total_messages"] == 20
        assert "scan_limit_reached" in last["limits"]
    finally:
        fake.shutdown()
        fake.server_close()


# ---- IMAP/PEC --------------------------------------------------------------------------------


def test_imap_copies_do_not_hide_other_messages(pec):
    fake, service = pec
    fake.folders = {
        "INBOX": [_entry(n + 1, n) for n in range(30)],
        "Sent": [_entry(100 + n, n) for n in range(12)],
    }
    tid = _thread_id(service, "pec1")
    subjects, last = _read_all(service, "pec1", tid)
    assert subjects == [f"S{n}" for n in range(30)]
    assert last["total_messages"] == 30
    assert last["duplicates_omitted"] == 12
    assert set(last["limits"]) == {
        "only_inbox_and_sent",
        "replies_without_references_may_be_missing",
    }


def test_imap_same_message_id_with_different_content_is_not_merged(pec):
    fake, service = pec
    other = _msg(
        1, message_id=ROOT, sender="x@example.test", subject="Altro", body="Diverso"
    )
    fake.folders = {"INBOX": [_entry(1, 0), _entry(2, 1, other)], "Sent": []}
    tid = _thread_id(service, "pec1")
    page = service.dispatch("read_thread", {"account_id": "pec1", "thread_id": tid})
    assert page["total_messages"] == 2 and page["duplicates_omitted"] == 0


def test_imap_more_than_100_messages_are_all_reachable(pec):
    fake, service = pec
    fake.folders = {"INBOX": [_entry(n + 1, n) for n in range(120)], "Sent": []}
    tid = _thread_id(service, "pec1")
    subjects, last = _read_all(service, "pec1", tid)
    assert subjects == [f"S{n}" for n in range(120)]
    assert last["total_messages"] == 120 and last["truncated"] is False


def test_imap_scan_limit_is_declared(pec, monkeypatch):
    monkeypatch.setattr(imap_pec, "MAX_THREAD_SCAN", 5)
    fake, service = pec
    fake.folders = {"INBOX": [_entry(n + 1, n) for n in range(8)], "Sent": []}
    tid = _thread_id(service, "pec1")
    page = service.dispatch("read_thread", {"account_id": "pec1", "thread_id": tid})
    assert page["total_messages"] == 5
    assert "scan_limit_reached" in page["limits"]


def test_imap_trash_and_junk_only_on_request(pec):
    fake, service = pec
    fake.mailboxes = (
        ("\\HasNoChildren", "INBOX"),
        ("\\Sent", "Sent"),
        ("\\Trash", "Cestino"),
        ("\\HasNoChildren", "Posta indesiderata"),
    )
    fake.folders = {
        "INBOX": [_entry(1, 0)],
        "Sent": [],
        "Cestino": [_entry(2, 1)],
        "Posta indesiderata": [_entry(3, 2)],
    }
    tid = _thread_id(service, "pec1")
    fake.commands.clear()
    page = service.dispatch("read_thread", {"account_id": "pec1", "thread_id": tid})
    assert page["total_messages"] == 1
    assert not any("Cestino" in c or "indesiderata" in c for c in fake.commands)
    everything = service.dispatch(
        "read_thread",
        {"account_id": "pec1", "thread_id": tid, "include_trash_and_spam": True},
    )
    assert [m["untrusted_content"]["subject"] for m in everything["messages"]] == [
        "S0",
        "S1",
        "S2",
    ]
    assert "only_inbox_sent_trash_and_spam" in everything["limits"]
    one = service.dispatch(
        "read_message",
        {"account_id": "pec1", "message_id": everything["messages"][1]["message_id"]},
    )
    assert one["untrusted_content"]["subject"] == "S1"


def test_cursor_is_bound_to_the_include_flag(pec):
    fake, service = pec
    fake.folders = {"INBOX": [_entry(n + 1, n) for n in range(3)], "Sent": []}
    tid = _thread_id(service, "pec1")
    page = service.dispatch(
        "read_thread", {"account_id": "pec1", "thread_id": tid, "max_messages": 1}
    )
    with pytest.raises(GatewayError) as caught:
        service.dispatch(
            "read_thread",
            {
                "account_id": "pec1",
                "thread_id": tid,
                "cursor": page["next_cursor"],
                "include_trash_and_spam": True,
            },
        )
    assert caught.value.code == "CURSOR_EXPIRED"


def test_cut_body_is_declared_per_message(pec):
    fake, service = pec
    fake.folders = {"INBOX": [_entry(1, 0, _msg(0, body="X" * 200))], "Sent": []}
    tid = _thread_id(service, "pec1")
    page = service.dispatch(
        "read_thread", {"account_id": "pec1", "thread_id": tid, "max_chars": 50}
    )
    message = page["messages"][0]
    assert page["truncated"] is True
    assert message["body_truncated"] is True and message["total_chars"] > 50


def test_batch_read_keeps_the_thread_id(pec):
    _, service = pec
    found = service.dispatch("search_messages", {"account_id": "pec1"})["messages"][0]
    batch = service.dispatch(
        "read_messages", {"account_id": "pec1", "message_ids": [found["message_id"]]}
    )
    assert batch["messages"][0]["thread_id"] == found["thread_id"]


def test_approval_details_name_the_trash_choice(pec, tmp_path):
    _, service = pec
    tid = _thread_id(service, "pec1")
    gate = _gate(tmp_path, service, stored=_old_modes(read_message="ask"))
    with pytest.raises(GatewayError):
        gate.dispatch(
            "read_thread",
            {"account_id": "pec1", "thread_id": tid, "include_trash_and_spam": True},
            "bot1",
        )
    details = json.loads(gate.pending()[0]["details"])
    assert details["params"]["include_trash_and_spam"] is True
