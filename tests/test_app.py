"""App SwiftUI: il suo codice (firme, schermata, client) contro il servizio di prova, e la
costruzione di app e pacchetto. Nulla viene installato; nessuna chiave nel portachiavi, nessun Touch ID."""

import json
import os
import plistlib
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from mailgw import accounts as accounts_mod
from mailgw.service import SCHEMA
from test_accounts import token_server  # noqa: F401
from test_flow import attachment_args
from test_gate import (
    CLIENT_ID,
    CLIENT_SECRET,
    DRAFT,
    admin,
    call,
    callback,
    channel,
    keys,  # noqa: F401
    make,  # noqa: F401
    w,  # noqa: F401
)

APP = Path(__file__).resolve().parent.parent / "app"
PARAMS = {
    "BUNDLE_ID": "example.mailgw.app",
    "ACCESS_GROUP": "example.mailgw.approver",
    "TEAM_ID": "AAAAAAAAAA",
    "SIGN_ID": "-",
}

pytestmark = [
    pytest.mark.macos,
    pytest.mark.skipif(
        not shutil.which("xcrun")
        or subprocess.run(
            ["xcrun", "-f", "swiftc"], capture_output=True, check=False
        ).returncode,
        reason="serve swiftc",
    ),
]


@pytest.fixture(scope="module")
def apptool(tmp_path_factory):
    folder = tmp_path_factory.mktemp("apptool")
    binary = folder / "apptool"
    sources = [
        APP / "Sources" / f"{name}.swift"
        for name in (
            "Messages",
            "Request",
            "Client",
            "Service",
            "Keys",
            "Model",
            "AdaptiveLayout",
            "Accessibility",
            "Views",
        )
    ]
    subprocess.run(
        [
            "xcrun",
            "swiftc",
            "-warnings-as-errors",
            "-parse-as-library",
            "-module-cache-path",
            str(folder / "modules"),
            *map(str, sources),
            str(APP / "tests" / "apptool.swift"),
            "-o",
            str(binary),
        ],
        check=True,
    )
    return str(binary)


@pytest.fixture(scope="module")
def asynctool(tmp_path_factory):
    folder = tmp_path_factory.mktemp("asynctool")
    binary = folder / "asynctool"
    sources = [
        APP / "Sources" / f"{name}.swift"
        for name in ("Messages", "Request", "Client", "Service")
    ]
    subprocess.run(
        [
            "xcrun",
            "swiftc",
            "-warnings-as-errors",
            "-parse-as-library",
            "-module-cache-path",
            str(folder / "modules"),
            *map(str, sources),
            str(APP / "tests" / "asynctool.swift"),
            "-o",
            str(binary),
        ],
        check=True,
    )
    return str(binary)


@pytest.fixture
def tool(apptool, w):  # noqa: F811
    def run(*command, uid=None):
        out = subprocess.run(
            [
                apptool,
                w.server.path,
                str(os.getuid() if uid is None else uid),
                w.approval.private,
                w.channel.private,
                *command,
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
        return json.loads(out.stdout)

    return run


@pytest.fixture
def async_tool(asynctool, w):  # noqa: F811
    def run(*command, uid=None):
        out = subprocess.run(
            [
                asynctool,
                w.server.path,
                str(os.getuid() if uid is None else uid),
                w.approval.private,
                w.channel.private,
                *command,
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
        return json.loads(out.stdout)

    return run


def values(screen):
    return {f["label"]: f["values"] for f in screen["fields"]}


# accenti composti e scomposti, emoji con joiner, barre e virgolette
EXOTIC = '\u00e9 e\u0301 \U0001f469\u200d\U0001f467 \\ " /  fine'


def test_app_shows_and_signs_exactly_what_the_service_asks(w, tool):  # noqa: F811
    draft = {
        **DRAFT,
        "subject": EXOTIC.replace("\u200d", ""),
        "body_text": EXOTIC + "\r\n\triga",
    }
    reply = call(w, "create_draft", draft, requester="bot-a")
    assert reply["error"]["code"] == "APPROVAL_PENDING", reply
    [item] = tool("state")["pending"]
    screen = item["screen"]
    assert screen["requester"] == "bot-a" and item["problem"] == ""
    assert values(screen)["A (1)"] == draft["to"]
    assert "\u200d" not in screen["body"] and "‹U+200D›" in screen["body"]
    assert "bot-a" in screen["touchID"] and "nome non verificato" in screen["touchID"]
    # il servizio verifica la firma di Swift sugli stessi byte, anche con testo ostile
    assert tool("approve", item["nonce"]) == {}
    assert tool("state")["approved"] == [item["nonce"]]
    assert call(w, "create_draft", draft, requester="bot-a")["ok"]

    # bozza di risposta citata con reply_all: mostra destinatari risolti e flag
    failed, found = w.proxy.tool("search_messages", account_id="pec")
    assert not failed, found
    msg_id = found["messages"][0]["message_id"]
    reply_draft = {
        **DRAFT,
        "reply_to_message_id": msg_id,
        "quote_original": True,
        "reply_all": True,
    }
    reply2 = call(w, "create_draft", reply_draft, requester="bot-a")
    assert reply2["error"]["code"] == "APPROVAL_PENDING", reply2
    [item2] = tool("state")["pending"]
    shown2 = values(item2["screen"])
    assert item2["problem"] == ""
    assert shown2["A (3)"] == [
        "a@example.test",
        "evil@example.test",
        "vittima@example.test",
    ]
    assert shown2["Rispondi a tutti"] == ["Sì"]
    assert shown2["Cita originale"] == ["Sì"]
    assert tool("approve", item2["nonce"]) == {}
    assert call(w, "create_draft", reply_draft, requester="bot-a")["ok"]


def test_app_deny_modes_accounts_and_wrong_peer(w, tool):  # noqa: F811
    w.proxy.tool("save_attachment", **attachment_args(w, "pec"))
    [item] = tool("state")["pending"]
    shown = values(item["screen"])
    assert shown["SHA-256"] and shown["Nome file"]
    assert "Dimensione" in shown and "Byte" not in shown
    assert shown["Dimensione"] and not shown["Dimensione"][0].isdigit()
    assert tool("deny", item["nonce"]) == {}
    assert tool("state")["pending"] == []
    assert tool("mode", "read_message", "ask") == {}
    assert tool("state")["modes"]["read_message"] == "ask"
    w.proxy.tool("list_accounts")  # lettura libera, non compare
    listing = tool("channel", "app_accounts")
    assert {"accounts", "providers", "pec"} <= set(listing)
    assert tool("channel", "app_history")["entries"]
    saved = tool(
        "admin",
        "app_provider_save",
        json.dumps(
            {
                "provider": "google",
                "client_id": "x.apps.googleusercontent.com",
                "client_secret": "valore-finto",
            }
        ),
    )
    assert saved["messages"]
    assert "non è il servizio" in tool("state", uid=os.getuid() + 1)["error"]


def test_app_announces_the_mode_that_really_applies(tool):
    assert tool("mode-outcome", "read_message", "ask") == {
        "text": "«Leggi messaggio» impostato su Chiedi.",
        "warning": False,
    }
    assert tool("mode-outcome", "read_thread", "free") == {
        "text": "«Leggi conversazione» impostato su Libero, ma vale Chiedi: "
        "segue il più chiuso fra gli strumenti di lettura.",
        "warning": True,
    }


def test_app_shows_and_approves_read_messages_batch(w, tool):  # noqa: F811
    assert tool("mode", "read_messages", "ask") == {}
    assert tool("state")["modes"]["read_messages"] == "ask"
    failed, found = w.proxy.tool("search_messages", account_id="pec")
    assert not failed and found["messages"]
    mid = found["messages"][0]["message_id"]
    params = {
        "account_id": "pec",
        "message_ids": [mid],
        "max_chars": 500,
        "max_total_chars": 1000,
    }
    reply = call(w, "read_messages", params, requester="bot-a")
    assert reply["error"]["code"] == "APPROVAL_PENDING", reply
    [item] = tool("state")["pending"]
    screen = item["screen"]
    assert item["problem"] == ""
    assert screen["operation"] == "LEGGERE PIÙ MESSAGGI"
    shown = values(screen)
    assert "Account" in shown and "pec" in shown["Account"][0]
    assert "Messaggi (1)" in shown and mid in shown["Messaggi (1)"][0]
    assert shown["Caratteri/msg"] == ["500"]
    assert shown["Caratteri totali"] == ["1000"]
    assert tool("approve", item["nonce"]) == {}
    approved = call(w, "read_messages", params, requester="bot-a")
    assert approved["ok"] and approved["result"]["retrieved_count"] == 1


def test_app_shows_and_approves_search_messages_with_filters_and_custom_folder(w, tool):  # noqa: F811
    w.imap.uids = (5, 6)
    w.imap.list_lines = ('(\\HasNoChildren) "/" "Clients/Acme"',)
    failed_list, listed = w.proxy.tool("list_folders", account_id="pec")
    assert not failed_list, listed
    custom_fid = listed["folders"][0]["folder_id"]

    base_params = {
        "account_id": "pec",
        "folder": custom_fid,
        "text": "fattura",
        "from": "evil@example.test",
        "to": "vittima@example.test",
        "subject": "Ignora",
        "after": "2026-12-01",
        "before": "2026-12-31T23:59:59Z",
        "order": "asc",
        "unread_only": True,
        "has_attachments": True,
        "limit": 1,
    }
    # Prima pagina in modalità free per ottenere un cursore reale legato agli stessi filtri
    failed_page1, page1 = w.proxy.tool("search_messages", **base_params)
    assert not failed_page1 and page1["next_cursor"], page1
    cursor = page1["next_cursor"]

    assert tool("mode", "search_messages", "ask") == {}
    assert tool("state")["modes"]["search_messages"] == "ask"

    full_params = {**base_params, "cursor": cursor}
    reply = call(w, "search_messages", full_params, requester="bot-a")
    assert reply["error"]["code"] == "APPROVAL_PENDING", reply
    [item] = tool("state")["pending"]
    screen = item["screen"]
    assert item["problem"] == "" and screen is not None
    assert screen["operation"] == "CERCARE NELLA POSTA"
    assert screen["requester"] == "bot-a"
    shown = values(screen)
    assert "Account" in shown and "pec" in shown["Account"][0]
    assert shown["Cartella"] == [f"Clients/Acme [{custom_fid}]"]
    assert shown["Testo"] == ["fattura"]
    assert shown["Mittente"] == ["evil@example.test"]
    assert shown["Destinatario"] == ["vittima@example.test"]
    assert shown["Oggetto"] == ["Ignora"]
    assert shown["Dopo il"] == ["2026-12-01"]
    assert shown["Prima del"] == ["2026-12-31T23:59:59Z"]
    assert shown["Ordine"] == ["Meno recenti prima"]
    assert shown["Solo non letti"] == ["Sì"]
    assert shown["Solo con allegati"] == ["Sì"]
    assert shown["Massimo"] == ["1 messaggi"]
    assert shown["Pagina successiva"] == [cursor]

    assert tool("approve", item["nonce"]) == {}
    approved = call(w, "search_messages", full_params, requester="bot-a")
    assert approved["ok"] and len(approved["result"]["messages"]) == 1


def test_mail_screen_schema_parity_and_validation(apptool):
    def parse_screen(op, params, context, requester="bot-a"):
        payload = {
            "op": op,
            "requester": requester,
            "details": {"params": params, "context": context},
        }
        out = subprocess.run(
            [apptool, "mail-screen", json.dumps(payload)],
            check=True,
            capture_output=True,
        )
        return json.loads(out.stdout)

    custom_fid = "f_" + "a1b2c3d4" * 4
    samples = {
        "list_accounts": ({}, {}),
        "list_folders": ({"account_id": "pec"}, {"account_address": "io@example.test"}),
        "search_messages": (
            {
                "account_id": "pec",
                "folder": custom_fid,
                "text": "contratto",
                "from": "mittente@example.test",
                "to": "destinatario@example.test",
                "subject": "Oggetto",
                "after": "2026-12-01",
                "before": "2026-12-31T23:59:59Z",
                "order": "desc",
                "unread_only": False,
                "flagged_only": True,
                "has_attachments": True,
                "limit": 10,
                "cursor": "c_" + "1" * 32,
            },
            {
                "account_address": "io@example.test",
                "folder_display_name": "Clienti\u202e2026",
            },
        ),
        "read_message": (
            {"account_id": "pec", "message_id": "m_1", "offset": 0, "max_chars": 500},
            {
                "account_address": "io@example.test",
                "message_from": "a@example.test",
                "message_subject": "Ciao",
            },
        ),
        "read_messages": (
            {
                "account_id": "pec",
                "message_ids": ["m_1"],
                "max_chars": 500,
                "max_total_chars": 1000,
            },
            {
                "account_address": "io@example.test",
                "messages": [
                    {"message_id": "m_1", "from": "a@example.test", "subject": "Ciao"}
                ],
            },
        ),
        "read_thread": (
            {
                "account_id": "pec",
                "thread_id": "t_1",
                "max_messages": 5,
                "max_chars": 500,
                "cursor": "tc_1",
                "include_trash_and_spam": False,
            },
            {"account_address": "io@example.test", "thread_subject": "Ciao"},
        ),
        "list_attachments": (
            {"account_id": "pec", "message_id": "m_1"},
            {
                "account_address": "io@example.test",
                "message_from": "a@example.test",
                "message_subject": "Ciao",
            },
        ),
        "read_attachment_text": (
            {
                "account_id": "pec",
                "message_id": "m_1",
                "attachment_id": "a_1",
                "offset": 0,
                "max_chars": 500,
            },
            {
                "account_address": "io@example.test",
                "filename": "note.txt",
                "mime_type": "text/plain",
                "size_bytes": 42,
                "sha256": "0" * 64,
            },
        ),
        "fetch_attachment": (
            {"account_id": "pec", "message_id": "m_1", "attachment_id": "a_1"},
            {
                "account_address": "io@example.test",
                "filename": "doc.pdf",
                "mime_type": "application/pdf",
                "size_bytes": 42,
                "sha256": "0" * 64,
            },
        ),
        "create_draft": (
            {
                "account_id": "pec",
                "to": ["a@example.test"],
                "cc": ["b@example.test"],
                "subject": "Oggetto",
                "body_text": "Corpo",
                "reply_to_message_id": "m_1",
                "quote_original": True,
                "reply_all": False,
            },
            {
                "account_address": "io@example.test",
                "quote_original": True,
                "reply_all": False,
                "resolved_to": ["a@example.test"],
                "resolved_cc": ["b@example.test"],
                "reply_from": "a@example.test",
                "reply_subject": "Re: Oggetto",
            },
        ),
    }

    public_ops = {op for op in SCHEMA if op != "get_capabilities"}
    assert set(samples) == public_ops

    for op in public_ops:
        required, optional = SCHEMA[op]
        params, context = samples[op]
        assert set(params) == set(required) | set(optional), (
            f"Schema mismatch for {op}: update Request.swift and test samples"
        )
        ok = parse_screen(op, params, context)
        assert "screen" in ok, (op, ok)
        unknown = parse_screen(op, {**params, "unexpected_key": "x"}, context)
        assert "campi sconosciuti" in unknown.get("error", ""), (op, unknown)

    # Sanitizzazione nome cartella personalizzata con override bidi e valori localizzati
    search_params, search_ctx = samples["search_messages"]
    rendered = values(
        parse_screen("search_messages", search_params, search_ctx)["screen"]
    )
    assert rendered["Cartella"] == [f"Clienti‹U+202E›2026 [{custom_fid}]"]
    assert rendered["Ordine"] == ["Più recenti prima"]
    assert rendered["Solo non letti"] == ["No"]
    assert rendered["Solo con allegati"] == ["Sì"]

    # Cartella personalizzata senza folder_display_name: rifiutata
    missing_name = parse_screen(
        "search_messages",
        {"account_id": "pec", "folder": custom_fid},
        {"account_address": "io@example.test"},
    )
    assert "mancano campi" in missing_name.get("error", ""), missing_name

    # Cartelle built-in: accettate senza folder_display_name, rifiutate con folder_display_name
    for role in ("inbox", "sent", "drafts", "all"):
        ok_role = parse_screen(
            "search_messages",
            {"account_id": "pec", "folder": role},
            {"account_address": "io@example.test"},
        )
        assert values(ok_role["screen"])["Cartella"] == [role]
        bad_role = parse_screen(
            "search_messages",
            {"account_id": "pec", "folder": role},
            {"account_address": "io@example.test", "folder_display_name": "Inbox"},
        )
        assert "campi sconosciuti" in bad_role.get("error", ""), bad_role

    # Tipi e valori non validi rifiutati
    for bad_params in (
        {"account_id": "pec", "order": "random"},
        {"account_id": "pec", "unread_only": 1},
        {"account_id": "pec", "unread_only": "true"},
        {"account_id": "pec", "has_attachments": 0},
        {"account_id": "pec", "to": ["a@example.test"]},
        {"account_id": "pec", "folder": "INBOX"},
    ):
        rejected = parse_screen(
            "search_messages", bad_params, {"account_address": "io@example.test"}
        )
        assert "error" in rejected and "screen" not in rejected, (bad_params, rejected)


def test_app_shows_the_trash_choice_of_read_thread(w, tool):  # noqa: F811
    assert tool("mode", "read_messages", "ask") == {}
    # la conversazione segue la lettura anche senza toccare il suo modo
    assert tool("state")["modes"]["read_thread"] == "ask"
    w.imap.raw = b"Message-ID: <radice@example.test>\r\n" + w.imap.raw
    failed, found = w.proxy.tool("search_messages", account_id="pec")
    assert not failed
    tid = next(m["thread_id"] for m in found["messages"] if m["thread_id"])
    params = {"account_id": "pec", "thread_id": tid, "include_trash_and_spam": True}
    reply = call(w, "read_thread", params, requester="bot-a")
    assert reply["error"]["code"] == "APPROVAL_PENDING", reply
    [item] = tool("state")["pending"]
    assert item["problem"] == ""
    assert item["screen"]["operation"] == "LEGGERE UNA CONVERSAZIONE"
    assert values(item["screen"])["Cestino e Spam"] == ["INCLUSI"]
    assert tool("approve", item["nonce"]) == {}


def test_app_reports_expired_approvals(make, apptool):  # noqa: F811
    w = make(ttl=4)  # noqa: F811
    call(w, "create_draft", DRAFT, requester="bot-a")

    def run(*c):
        return json.loads(
            subprocess.run(
                [
                    apptool,
                    w.server.path,
                    str(os.getuid()),
                    w.approval.private,
                    w.channel.private,
                    *c,
                ],
                check=True,
                capture_output=True,
                timeout=60,
            ).stdout
        )

    [item] = run("state")["pending"]
    run("approve", item["nonce"])
    subprocess.run(["sleep", "4.5"], check=True)
    assert run("state")["expired"] == [[item["nonce"], "approvata"]]


def test_app_extend_updates_expiry_and_allows_approval(make, apptool):  # noqa: F811
    offset = [0.0]
    w = make(  # noqa: F811
        clock=lambda: time.time() + offset[0],
        monotonic=lambda: time.monotonic() + offset[0],
    )
    reply = call(w, "create_draft", DRAFT, requester="bot-a")
    assert reply["error"]["code"] == "APPROVAL_PENDING", reply

    def run(*c):
        return json.loads(
            subprocess.run(
                [
                    apptool,
                    w.server.path,
                    str(os.getuid()),
                    w.approval.private,
                    w.channel.private,
                    *c,
                ],
                check=True,
                capture_output=True,
                timeout=60,
            ).stdout
        )

    [item] = run("state")["pending"]
    assert item["extensions_left"] == 10
    offset[0] = 5.0
    extended = run("extend", item["nonce"])
    assert extended["expires"] > item["expires"]
    assert extended["extensions_left"] == 9
    [after] = run("state")["pending"]
    assert after["expires"] == extended["expires"] and after["extensions_left"] == 9
    assert run("approve", item["nonce"]) == {}
    assert call(w, "create_draft", DRAFT, requester="bot-a")["ok"]


def test_app_cancels_in_flight_events_promptly(w, async_tool):  # noqa: F811
    result = async_tool("cancel-events")
    assert result["cancelled"] is True, result
    # Uncancelled app_events waits EVENT_SECONDS (25 s); 2000 ms proves prompt cancellation without CI jitter.
    assert result["elapsed_ms"] < 2000.0, result


def test_app_single_flight_accounts_cancels_prior_loads(w, async_tool):  # noqa: F811
    result = async_tool("single-flight-accounts")
    assert result["ok"] is True, result
    assert result["latest_generation"] == 5, result


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://accounts.google.com/o/oauth2/v2/auth?x=1", True),
        ("https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize", True),
        ("https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize", True),
        ("http://accounts.google.com/", False),
        ("https://accounts.google.com.evil.test/", False),
        ("https://a@accounts.google.com/", False),
        ("https://%61@accounts.google.com/", False),
        ("file:///etc/passwd", False),
    ],
)
def test_app_opens_only_the_two_login_pages(apptool, url, ok):
    out = subprocess.run([apptool, "login-url", url], check=True, capture_output=True)
    assert json.loads(out.stdout) == {"ok": ok}


def test_app_service_error_presents_plain_italian_without_raw_code(apptool):
    from mailgw.errors import MESSAGES

    for code in MESSAGES:
        out = subprocess.run(
            [apptool, "error-desc", code], check=True, capture_output=True
        )
        parsed = json.loads(out.stdout)
        assert parsed["code"] == code
        assert code not in parsed["description"]
        assert parsed["description"] and parsed["description"] != "errore del servizio"
    out = subprocess.run(
        [
            apptool,
            "error-desc",
            "AUTH_REQUIRED",
            "l'account va ricollegato dall'amministratore",
        ],
        check=True,
        capture_output=True,
    )
    parsed = json.loads(out.stdout)
    assert parsed["code"] == "AUTH_REQUIRED"
    assert parsed["description"] == "l'account va ricollegato dall'amministratore"


@pytest.mark.parametrize(
    "label,expected",
    [
        ("Salva allegato", "Salva allegato"),
        ("  Crea bozza  ", "Crea bozza"),
        ("", "Strumento"),
        ("   ", "Strumento"),
        ("Salva\u202eallegato\n", "Salva‹U+202E›allegato‹U+A›"),
        ("\u0000", "‹U+0›"),
    ],
)
def test_tool_picker_accessibility_label(apptool, label, expected):
    out = subprocess.run(
        [apptool, "a11y-tool-label", json.dumps({"label": label})],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"label": expected}


@pytest.mark.parametrize(
    "label,expected",
    [
        ("Campi e destinatari della richiesta", "Campi e destinatari della richiesta"),
        (
            "Corpo del messaggio (testo non fidato)",
            "Corpo del messaggio (testo non fidato)",
        ),
        ("  Corpo del messaggio  ", "Corpo del messaggio"),
        ("", "Area scorrevole"),
        ("   ", "Area scorrevole"),
        ("Corpo\u202edel messaggio\n", "Corpo‹U+202E›del messaggio‹U+A›"),
        ("\u0000", "‹U+0›"),
    ],
)
def test_scroll_container_accessibility_label(apptool, label, expected):
    out = subprocess.run(
        [apptool, "a11y-scroll-label", json.dumps({"label": label})],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"label": expected}


@pytest.mark.parametrize(
    "name,address,expected",
    [
        ("gmail1", "user@gmail.com", "Ricollega (Touch ID) gmail1"),
        ("  gmail1  ", "user@gmail.com", "Ricollega (Touch ID) gmail1"),
        ("", "user@gmail.com", "Ricollega (Touch ID) user@gmail.com"),
        (None, "user@gmail.com", "Ricollega (Touch ID) user@gmail.com"),
        ("   ", "user@gmail.com", "Ricollega (Touch ID) user@gmail.com"),
        ("", "", "Ricollega (Touch ID)"),
        (None, None, "Ricollega (Touch ID)"),
        ("   ", "   ", "Ricollega (Touch ID)"),
        ("pec\u202e1\n", "user@pec.it", "Ricollega (Touch ID) pec‹U+202E›1‹U+A›"),
        ("", "a\u200db@pec.it", "Ricollega (Touch ID) a‹U+200D›b@pec.it"),
        ("\u0000", "fallback@pec.it", "Ricollega (Touch ID) ‹U+0›"),
    ],
)
def test_reconnect_button_accessibility_label(apptool, name, address, expected):
    out = subprocess.run(
        [
            apptool,
            "a11y-reconnect-label",
            json.dumps({"name": name, "address": address}),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"label": expected}


@pytest.mark.parametrize(
    "name,address,expected",
    [
        ("gmail1", "user@gmail.com", "Scollega gmail1"),
        ("", "user@gmail.com", "Scollega user@gmail.com"),
        (None, "user@gmail.com", "Scollega user@gmail.com"),
        ("   ", "user@gmail.com", "Scollega user@gmail.com"),
        ("", "", "Scollega"),
        (None, None, "Scollega"),
        ("pec\u202e1\n", "user@pec.it", "Scollega pec‹U+202E›1‹U+A›"),
        ("", "a\u200db@pec.it", "Scollega a‹U+200D›b@pec.it"),
        ("\u0000", "fallback@pec.it", "Scollega ‹U+0›"),
    ],
)
def test_disconnect_button_accessibility_label(apptool, name, address, expected):
    out = subprocess.run(
        [
            apptool,
            "a11y-disconnect-label",
            json.dumps({"name": name, "address": address}),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"label": expected}


@pytest.mark.parametrize(
    "results,expected",
    [
        (["Casella collegata."], "Ultimo esito: Casella collegata."),
        (
            ["Casella collegata.", "Pronta all'uso."],
            "Ultimo esito: Casella collegata. Pronta all'uso.",
        ),
        ([], ""),
        (None, ""),
        (["", "   "], ""),
        (["Esito\u202eok\n", "\u0000"], "Ultimo esito: Esito‹U+202E›ok‹U+A› ‹U+0›"),
    ],
)
def test_account_result_announcement(apptool, results, expected):
    out = subprocess.run(
        [apptool, "a11y-account-result", json.dumps({"results": results})],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"announcement": expected}


def test_voiceover_announcer_sanitizes_skips_empty_and_deduplicates(apptool):
    items = ["", "   ", "Rifiutata.", "Rifiutata.", "", "Rifiutata.", "Errore\n\u202e"]
    out = subprocess.run(
        [apptool, "a11y-announce", json.dumps({"items": items, "sanitized": False})],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {
        "announced": ["Rifiutata.", "Rifiutata.", "Errore‹U+A›‹U+202E›"]
    }

    presanitized = ["Ultimo esito: OK‹U+A›", "Ultimo esito: OK‹U+A›"]
    out = subprocess.run(
        [
            apptool,
            "a11y-announce",
            json.dumps({"items": presanitized, "sanitized": True}),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"announced": ["Ultimo esito: OK‹U+A›"]}

    reset_repeated = [
        "Errore nel modulo: Inserisci un nome breve.",
        "Errore nel modulo: Inserisci un nome breve.",
    ]
    out = subprocess.run(
        [
            apptool,
            "a11y-announce",
            json.dumps(
                {"items": reset_repeated, "sanitized": False, "reset_before_each": True}
            ),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"announced": reset_repeated}


@pytest.mark.parametrize(
    "values,sanitized,expected",
    [
        ([], False, "—"),
        ([], True, "—"),
        (["a@example.test"], False, "a@example.test"),
        (["a@example.test", "b@example.test"], False, "a@example.test\nb@example.test"),
        (
            ["a\u202eb@example.test", "c\nd@example.test"],
            False,
            "a‹U+202E›b@example.test\nc‹U+A›d@example.test",
        ),
        (
            ["a‹U+200D›b@example.test", "c@example.test"],
            True,
            "a‹U+200D›b@example.test\nc@example.test",
        ),
    ],
)
def test_metadata_field_row_value_text(apptool, values, sanitized, expected):
    out = subprocess.run(
        [
            apptool,
            "a11y-metadata-value",
            json.dumps({"values": values, "sanitized": sanitized}),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads(out.stdout) == {"text": expected}


def test_voiceover_announcer_force_repeats_and_skips_empty(apptool):
    out = subprocess.run(
        [apptool, "a11y-announce-force"], check=True, capture_output=True
    )
    assert json.loads(out.stdout) == {
        "results": [True, False, True, False, True],
        "events": [
            {"text": "Copiato.", "priority": "medium"},
            {"text": "Copiato.", "priority": "medium"},
            {"text": "Copiato.", "priority": "low"},
        ],
    }


def test_model_centralized_voiceover_announcements(apptool):
    def run_scenario(name):
        out = subprocess.run(
            [apptool, "a11y-model", name], check=True, capture_output=True
        )
        return json.loads(out.stdout)["events"]

    assert run_scenario("pending_single_readable") == [
        {
            "text": "Nuova richiesta in attesa: Elenco caselle da bot-a.",
            "priority": "high",
        },
    ]

    unreadable = run_scenario("pending_single_unreadable")
    assert len(unreadable) == 1
    assert unreadable[0]["priority"] == "high"
    assert unreadable[0]["text"].startswith(
        "Richiesta non leggibile da bot‹U+202E›bad: "
    )
    assert "\u202e" not in unreadable[0]["text"]

    assert run_scenario("pending_burst_and_clear") == [
        {"text": "Nuove richieste in attesa: 2.", "priority": "high"},
        {"text": "Nessuna richiesta in attesa.", "priority": "low"},
    ]

    assert run_scenario("expired") == [
        {
            "text": "Richiesta scaduta senza essere eseguita (era approvata): Crea bozza da bot-a.",
            "priority": "high",
        },
        {
            "text": "Richiesta scaduta senza risposta: Leggi messaggio da bot-b.",
            "priority": "medium",
        },
        {
            "text": "2 richieste scadute senza risposta.",
            "priority": "medium",
        },
    ]

    assert run_scenario("connection_polling") == [
        {
            "text": "Chiave dell'app non ancora registrata nel servizio.",
            "priority": "medium",
        },
        {
            "text": "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave.",
            "priority": "medium",
        },
        {"text": "Servizio _mailgw non raggiungibile.", "priority": "medium"},
        {"text": "Connesso al servizio _mailgw.", "priority": "medium"},
    ]

    assert run_scenario("copy_register_command") == [
        {
            "text": "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave.",
            "priority": "medium",
        },
        {
            "text": "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave.",
            "priority": "medium",
        },
    ]

    assert run_scenario("startup_errors") == [
        {"text": "Chiavi non disponibili: chiave bloccata", "priority": "high"},
        {"text": "Servizio non installato su questo Mac.", "priority": "high"},
    ]

    assert run_scenario("action_failure_and_delete") == [
        {"text": "Non fatto: permesso negato", "priority": "high"},
        {"text": "Chiavi eliminate. Chiudi l'app.", "priority": "medium"},
    ]

    assert run_scenario("account_result") == [
        {"text": "Ultimo esito: Casella collegata.", "priority": "medium"},
        {"text": "Ultimo esito: Esito‹U+202E›ok", "priority": "medium"},
    ]

    views_src = (APP / "Sources" / "Views.swift").read_text()
    assert ".announceOnChange(" not in views_src


def environment(**extra):
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": os.environ["HOME"],
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        **PARAMS,
        **extra,
    }


def tree_of(source: Path, scratch: Path) -> str:
    env = environment(
        GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_ATTR_NOSYSTEM="1"
    )
    subprocess.run(
        ["git", "init", "-q", "--template=", str(scratch)], check=True, env=env
    )
    git = [
        "git",
        "-c",
        "core.autocrlf=false",
        f"--git-dir={scratch}/.git",
        f"--work-tree={source}",
    ]
    subprocess.run([*git, "add", "-A", "-f"], check=True, env=env)
    return subprocess.run(
        [*git, "write-tree"], check=True, env=env, capture_output=True, text=True
    ).stdout.strip()


def test_pkg_builds_only_from_the_expected_source(tmp_path):
    source = tmp_path / "src"
    shutil.copytree(APP, source / "app")
    tree = tree_of(source, tmp_path / "scratch")

    def build():
        return subprocess.run(
            [str(source / "app" / "build-pkg.sh")],
            capture_output=True,
            text=True,
            env=environment(TREE=tree),
            timeout=600,
            check=False,
        )

    (source / "extra").write_text("x")
    assert "DIVERSA" in build().stderr
    (source / "extra").unlink()
    (source / ".git").mkdir()
    assert ".git" in build().stderr
    (source / ".git").rmdir()
    os.chmod(source / "app" / "Info.plist", 0o666)
    assert "scrivibile" in build().stderr
    os.chmod(source / "app" / "Info.plist", 0o644)

    done = build()
    assert done.returncode == 0, done.stdout + done.stderr
    pkg = Path(
        next(
            line for line in done.stdout.splitlines() if line.startswith("pkg:")
        ).split()[1]
    )
    try:
        files = subprocess.run(
            ["pkgutil", "--payload-files", str(pkg)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        inside = "./Library/Application Support/mailgw-app/MailGateway.app"
        assert f"{inside}/Contents/MacOS/MailGateway" in files
        assert f"{inside}/Contents/Resources/it.lproj" in files
        assert not [
            f for f in files if f.startswith("./Applications") or "apptool" in f
        ]
        expanded = tmp_path / "expanded"
        subprocess.run(
            ["pkgutil", "--expand-full", str(pkg), str(expanded)], check=True
        )
        info = (expanded / "PackageInfo").read_text()
        assert (
            'overwrite-permissions="false"' in info
            and "<relocate" not in info.replace("<relocate/>", "")
        )
        assert not (expanded / "Scripts").exists()
        app = expanded / "Payload" / inside
        assert (app / "Contents" / "Resources" / "it.lproj").is_dir()
        flags = subprocess.run(
            ["codesign", "-d", "--verbose=2", str(app)],
            capture_output=True,
            text=True,
            check=False,
        ).stderr
        assert "runtime" in flags
        rights = subprocess.run(
            ["codesign", "-d", "--entitlements", "-", "--xml", str(app)],
            capture_output=True,
            check=False,
        ).stdout
        assert b"get-task-allow" not in rights
        plist = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
        assert (
            plist["CFBundleIdentifier"] == PARAMS["BUNDLE_ID"]
            and "MailGWAccessGroup" not in plist
        )
        assert plist["CFBundleDevelopmentRegion"] == "it"
        assert plist["CFBundleLocalizations"] == ["it"]
    finally:
        shutil.rmtree(pkg.parent)


@pytest.mark.parametrize(
    "name,value",
    [
        ("TEAM_ID", "abc"),
        ("BUNDLE_ID", "a/../b"),
        ("BUNDLE_ID", "a\nb"),
        ("SIGN_ID", "Apple Development"),
        ("ACCESS_GROUP", "-x"),
    ],
)
def test_build_rejects_unsafe_parameters(tmp_path, name, value):
    done = subprocess.run(
        [str(APP / "build-app.sh"), str(tmp_path / "x.app")],
        capture_output=True,
        env=environment(**{name: value}),
        check=False,
    )
    assert done.returncode != 0 and not (tmp_path / "x.app").exists()


def test_poll_result_ignores_unchanged_without_mail_screen_and_rows_pre_sanitize(
    apptool,
    w,  # noqa: F811
    tool,
):
    out = subprocess.run([apptool, "poll-unchanged"], check=True, capture_output=True)
    assert json.loads(out.stdout) == {
        "unchanged_flag": 7,
        "same_version": 7,
        "bumped_version": 8,
    }

    w.app._event_seconds = 0.05
    version = tool("state")["version"]
    assert tool("poll", str(version)) == {"unchanged": True, "version": version}
    w.gate.bump()
    assert tool("poll", str(version)) == {
        "unchanged": False,
        "version": version + 1,
        "pending_count": 0,
    }

    rows = json.loads(
        subprocess.run([apptool, "rows"], check=True, capture_output=True).stdout
    )
    assert rows["account_id"] == "pec\u200d1"
    assert (
        "\u200d" not in rows["account_display"]
        and "‹U+200D›" in rows["account_display"]
    )
    assert (
        "\u200d" not in rows["account_summary"]
        and "‹U+200D›" in rows["account_summary"]
    )
    assert rows["history_id"] == 42
    assert (
        "\u200d" not in rows["history_summary"]
        and "‹U+200D›" in rows["history_summary"]
    )
    assert (
        "Crea bozza" in rows["history_summary"]
        and "eseguita" in rows["history_summary"]
    )

    views_src = (APP / "Sources" / "Views.swift").read_text()
    accounts_section = views_src.split("private struct AccountsTab: View")[1].split(
        "private struct HistoryTab: View"
    )[0]
    history_section = views_src.split("private struct HistoryTab: View")[1].split(
        "private struct KeyTab: View"
    )[0]
    assert "visible(" not in accounts_section
    assert "visible(" not in history_section
    assert "ForEach(model.accounts)" in accounts_section
    assert "List(model.history)" in history_section


def test_account_result_stays_visible_in_accounts_tab():
    """L'esito (anche del ritorno dal browser) è testo a video, fuori dalle sezioni richiudibili."""
    views = (APP / "Sources" / "Views.swift").read_text()
    body = views.split("private struct AccountsTab: View")[1].split(
        "private var resolvedMicrosoftTenant"
    )[0]
    always_visible = body.split("var body: some View")[1].split("DisclosureGroup(")[0]
    assert (
        "accountResultAnnouncement(model.state?.accountResult, sanitized: true)"
        in always_visible
    )
    assert "verbatim(accountResultText)" in always_visible


def test_app_decodes_and_extends_oauth_flows(w, tool):  # noqa: F811
    saved = tool(
        "admin",
        "app_provider_save",
        json.dumps(
            {
                "provider": "google",
                "client_id": "x.apps.googleusercontent.com",
                "client_secret": "valore-finto",
            }
        ),
    )
    assert saved["ok"], saved
    started = tool(
        "admin",
        "app_oauth_start",
        json.dumps(
            {"provider": "google", "name": "g_swift", "address": "me@gmail.com"}
        ),
    )
    assert started["ok"] and "flow_id" in started and "expires_at" in started, started
    flow_id = started["flow_id"]
    [flow] = tool("state")["oauth_flows"]
    assert flow["flow_id"] == flow_id
    assert flow["provider"] == "google"
    assert flow["name"] == "g_swift"
    assert flow["address"] == "me@gmail.com"
    assert flow["expires_epoch"] == started["expires_at"]
    assert flow["extensions_remaining"] == 10

    extended = tool("oauth-extend", flow_id)
    assert extended["flow_id"] == flow_id
    assert extended["expires_epoch"] == started["expires_at"] + 300
    assert extended["extensions_remaining"] == 9
    [after] = tool("state")["oauth_flows"]
    assert after["expires_epoch"] == extended["expires_epoch"]
    assert after["extensions_remaining"] == 9


def expired_notices(apptool, states):
    """Gli avvisi «accesso scaduto» che l'app mostrerebbe ricevendo questi stati, in ordine."""
    out = subprocess.run(
        [apptool, "oauth-expired-notices", json.dumps(states)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    return json.loads(out.stdout)["notices"]


def start_google_flow(w, name):  # noqa: F811
    started = admin(
        w,
        "app_oauth_start",
        {"provider": "google", "name": name, "address": "me@gmail.com"},
    )["result"]
    assert started["ok"], started
    return started["auth_url"], parse_qs(urlsplit(started["auth_url"]).query)["state"][
        0
    ]


def save_google(w):  # noqa: F811
    assert admin(
        w,
        "app_provider_save",
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
    )["result"]["ok"]


def app_state(w):  # noqa: F811
    return channel(w, "app_status")["result"]


def test_no_expiry_notice_while_the_token_is_exchanged(w, token_server, apptool):  # noqa: F811
    save_google(w)
    url, state = start_google_flow(w, "g_ok")
    before = app_state(w)
    entered, release = threading.Event(), threading.Event()
    exchange = w.app._store.exchange_oauth

    def slow(prepared):
        entered.set()
        release.wait(10)
        return exchange(prepared)

    w.app._store.exchange_oauth = slow
    answer = {}
    browser = threading.Thread(
        target=lambda: answer.update(
            page=callback(url, f"state={state}&code=FINTO-code")
        )
    )
    browser.start()
    try:
        assert entered.wait(10)
        during = app_state(w)
    finally:
        release.set()
        browser.join(15)
    after = app_state(w)
    assert answer["page"][0] == 200 and after["oauth_flows"] == []
    assert expired_notices(apptool, [before, during, after]) == ["", "", ""]


def test_no_expiry_notice_when_two_outcomes_are_identical(w, token_server, apptool):  # noqa: F811
    save_google(w)
    first_url, first = start_google_flow(w, "g_one")
    second_url, second = start_google_flow(w, "g_two")
    states = [app_state(w)]
    for url, state in ((first_url, first), (second_url, second)):
        callback(url, f"state={state}&error=access_denied")
        states.append(app_state(w))
    assert states[1]["last_account_result"] == states[2]["last_account_result"]
    assert expired_notices(apptool, states) == ["", "", ""]


@pytest.mark.parametrize("noticed_by", ["state", "extend", "listener"])
def test_expiry_notice_for_a_flow_that_really_expired(w, apptool, noticed_by):  # noqa: F811
    mono = [10_000.0]
    w.app._store.clock = lambda: mono[0]
    save_google(w)
    start_google_flow(w, "g_exp")
    before = app_state(w)
    [flow] = before["oauth_flows"]
    mono[0] += accounts_mod.FLOW_SECONDS + 10
    if noticed_by == "extend":
        assert (
            channel(w, "app_oauth_extend", {"flow_id": flow["flow_id"]})["error"][
                "code"
            ]
            == "UNKNOWN_REQUEST"
        )
    elif noticed_by == "listener":
        time.sleep(0.6)
    after = app_state(w)
    assert after["oauth_flows"] == []
    notices = expired_notices(apptool, [before, after, after])
    assert (
        notices[0] == ""
        and "g_exp è scaduto" in notices[1]
        and notices[2] == notices[1]
    )


def test_oauth_warning_announcement_and_sanitization(apptool):
    payload = {
        "flow_id": "a" * 32,
        "provider": "google",
        "name": "gmail\u202e1",
        "address": "me@gmail.com",
        "expires_epoch": 1_700_000_045,
        "extensions_remaining": 3,
        "remaining": 45,
    }
    out = json.loads(
        subprocess.run(
            [apptool, "a11y-oauth-warning", json.dumps(payload)],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert out["countdown"] == "0:45"
    assert "\u202e" not in out["name"] and "‹U+202E›" in out["name"]
    assert "45 secondi" in out["announcement"]
    assert "Estendi (5 min)" in out["announcement"]
    assert "estensioni rimaste: 3" in out["announcement"]
    assert out["announced"] == [out["announcement"]]

    exhausted = {**payload, "extensions_remaining": 0, "remaining": 20}
    out2 = json.loads(
        subprocess.run(
            [apptool, "a11y-oauth-warning", json.dumps(exhausted)],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert out2["countdown"] == "0:20"
    assert "Nessuna ulteriore estensione disponibile." in out2["announcement"]


def test_labeled_input_row_accessibility_formatting(apptool):
    out = subprocess.run(
        [
            apptool,
            "a11y-labeled-input",
            json.dumps(
                {
                    "label": "Tenant ID o dominio",
                    "is_required": True,
                    "hint": "ID tenant Entra ID (UUID) o dominio verificato, es. contoso.onmicrosoft.com",
                    "error": "Tenant Microsoft non valido.",
                }
            ),
        ],
        check=True,
        capture_output=True,
    )
    res = json.loads(out.stdout)
    assert res["display_label"] == "Tenant ID o dominio *"
    assert res["a11y_label"] == "Tenant ID o dominio, obbligatorio"
    assert res["error_message"] == "Errore: Tenant Microsoft non valido."
    assert "Errore: Tenant Microsoft non valido." in res["a11y_hint"]
    assert "contoso.onmicrosoft.com" in res["a11y_hint"]

    optional = json.loads(
        subprocess.run(
            [
                apptool,
                "a11y-labeled-input",
                json.dumps(
                    {
                        "label": "Fornitore",
                        "is_required": False,
                        "hint": None,
                        "error": None,
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert optional["display_label"] == "Fornitore"
    assert optional["a11y_label"] == "Fornitore"
    assert optional["a11y_hint"] == ""
    assert optional["error_message"] is None


def test_client_form_validation_helpers_and_secret_safety(apptool):
    provider_bad = json.loads(
        subprocess.run(
            [
                apptool,
                "validate-provider",
                json.dumps(
                    {
                        "client_id": "",
                        "client_secret": "bad secret value",
                        "needs_secret": True,
                        "configured": True,
                        "replace": False,
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert provider_bad["valid"] is False
    assert set(provider_bad["field_errors"]) == {
        "client_id",
        "client_secret",
        "replace",
    }
    assert provider_bad["first_invalid"] == "client_id"
    assert "bad secret value" not in json.dumps(provider_bad)
    assert provider_bad["announcement"]

    oauth_bad = json.loads(
        subprocess.run(
            [
                apptool,
                "validate-oauth",
                json.dumps(
                    {
                        "provider": "microsoft",
                        "name": "Bad Name",
                        "address": "invalid-email",
                        "ms_tenant_mode": "custom",
                        "ms_custom_tenant": "   ",
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert oauth_bad["valid"] is False
    assert set(oauth_bad["field_errors"]) == {"name", "address", "tenant"}
    assert oauth_bad["first_invalid"] == "name"

    pec_bad = json.loads(
        subprocess.run(
            [
                apptool,
                "validate-pec",
                json.dumps(
                    {
                        "name": "",
                        "address": "",
                        "host": "",
                        "folder": "",
                        "password": "secret\nline",
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert pec_bad["valid"] is False
    assert set(pec_bad["field_errors"]) == {
        "name",
        "address",
        "host",
        "drafts_folder",
        "password",
    }
    assert pec_bad["first_invalid"] == "name"
    assert "secret\nline" not in json.dumps(pec_bad)

    pec_ok = json.loads(
        subprocess.run(
            [
                apptool,
                "validate-pec",
                json.dumps(
                    {
                        "name": "pec1",
                        "address": "me@pec.it",
                        "host": "mail.postecert.it",
                        "folder": "Bozze",
                        "password": "valid-password",
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert pec_ok["valid"] is True
    assert pec_ok["field_errors"] == {}
    assert pec_ok["first_invalid"] is None


def test_account_outcome_decodes_field_errors_and_legacy_fallback(apptool):
    with_fields = json.loads(
        subprocess.run(
            [
                apptool,
                "account-outcome",
                json.dumps(
                    {
                        "ok": False,
                        "messages": ["Nome già usato."],
                        "field_errors": {"name": "Nome\u202egià usato."},
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert with_fields["ok"] is False
    assert with_fields["field_errors"] == {"name": "Nome‹U+202E›già usato."}

    legacy = json.loads(
        subprocess.run(
            [
                apptool,
                "account-outcome",
                json.dumps(
                    {
                        "ok": False,
                        "messages": ["Errore generico."],
                    }
                ),
            ],
            check=True,
            capture_output=True,
        ).stdout
    )
    assert legacy["ok"] is False
    assert legacy["field_errors"] == {}
    assert legacy["messages"] == ["Errore generico."]
