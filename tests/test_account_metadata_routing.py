"""Tests for account metadata (description, default), local secret readiness,
optional account_id default routing, MCP schema/instructions, AppApi listing, and Gate binding."""

import json
import os

import pytest

from conftest import http_provider, imap_provider
from fakes import fake_http, fake_imap, hostile_email
from mailgw import config
from mailgw.accounts import AccountStore
from mailgw.appapi import AppApi
from mailgw.errors import ConfigError, GatewayError
from mailgw.gate import Gate, approval_message
from mailgw.history import History
from mailgw.providers import gmail
from mailgw.service import MailService
from mailgw_proxy.attachments import AttachmentStore
from mailgw_proxy.mcp import _INSTRUCTIONS, TOOLS, McpProxy
from test_gate import SoftKey


def _put_secret(secrets_dir, name: str, value: str, mode: int = 0o400):
    path = secrets_dir / name
    if path.exists() or path.is_symlink():
        path.unlink()
    path.write_text(value, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _make_env(tmp_path):
    for d in ("secrets", "state", "etc"):
        p = tmp_path / d
        p.mkdir(mode=0o700)
        os.chmod(p, 0o700)
    raw = {
        "socket_path": str(tmp_path / "s"),
        "allowed_uids": [os.getuid()],
        "secrets_dir": str(tmp_path / "secrets"),
        "accounts_file": str(tmp_path / "state" / "accounts.json"),
        "accounts": {},
        "providers": {
            "google": {
                "client_id_name": "google-client-id",
                "client_secret_name": "google-client-secret",
            },
            "microsoft": {
                "client_id_name": "microsoft-client-id",
                "tenant": "consumers",
            },
        },
    }
    cfg_path = tmp_path / "etc" / "config.json"
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")
    return tmp_path, cfg_path, raw


def _write_accounts_file(root, accounts: dict):
    path = root / "state" / "accounts.json"
    path.write_text(json.dumps({"accounts": accounts}), encoding="utf-8")
    os.chmod(path, 0o600)
    return str(path)


# ------------------------------------------------------------------ Config validation


def test_load_accounts_file_accepts_description_and_default(tmp_path):
    root, _, _ = _make_env(tmp_path)
    desc_4096 = "a" * 4096
    path = _write_accounts_file(
        root,
        {
            "work": {
                "type": "gmail",
                "address": "work@gmail.com",
                "refresh_token_name": "work-refresh",
                "description": desc_4096,
                "default": True,
            },
            "personal": {
                "type": "outlook",
                "address": "me@hotmail.com",
                "refresh_token_name": "personal-refresh",
                "description": "Casella personale — ricevute e famiglia",
                "default": False,
            },
            "pec1": {
                "type": "pec",
                "address": "me@pec.it",
                "host": "mail.postecert.it",
                "port": 993,
                "drafts_folder": "Bozze",
                "secret_name": "pec1-pec",
                "description": "PEC legale",
            },
        },
    )
    loaded = config.load_accounts_file(path)
    assert loaded["work"]["description"] == desc_4096
    assert loaded["work"]["default"] is True
    assert loaded["personal"]["default"] is False
    assert "default" not in loaded["pec1"]


@pytest.mark.parametrize(
    "bad_desc",
    [
        "a" * 4097,  # > 4096 ASCII bytes
        "€" * 1366,  # 1366 * 3 = 4098 UTF-8 bytes
        "line1\nline2",  # LF control char
        "line1\rline2",  # CR control char
        "tab\there",  # TAB control char
        "nul\x00here",  # NUL control char
        "bidi\u202eoverride",  # RLO bidi override
        "bidi\u2066isolate",  # LRI bidi isolate
        "sep\u2028line",  # Unicode LINE SEPARATOR
        "sep\u2029para",  # Unicode PARAGRAPH SEPARATOR
        123,  # non-string
        None,  # null
        ["list"],  # list
    ],
)
def test_load_accounts_file_rejects_invalid_description(tmp_path, bad_desc):
    root, _, _ = _make_env(tmp_path)
    path = _write_accounts_file(
        root,
        {
            "work": {
                "type": "gmail",
                "address": "work@gmail.com",
                "refresh_token_name": "work-refresh",
                "description": bad_desc,
            },
        },
    )
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)


@pytest.mark.parametrize("bad_default", [1, 0, "true", "false", None, []])
def test_load_accounts_file_rejects_non_boolean_default(tmp_path, bad_default):
    root, _, _ = _make_env(tmp_path)
    path = _write_accounts_file(
        root,
        {
            "work": {
                "type": "gmail",
                "address": "work@gmail.com",
                "refresh_token_name": "work-refresh",
                "default": bad_default,
            },
        },
    )
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)


def test_load_accounts_file_rejects_unknown_keys_and_two_defaults(tmp_path):
    root, _, _ = _make_env(tmp_path)
    # Unknown key still rejected
    path = _write_accounts_file(
        root,
        {
            "work": {
                "type": "gmail",
                "address": "work@gmail.com",
                "refresh_token_name": "work-refresh",
                "description": "ok",
                "unknown_key": True,
            },
        },
    )
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)

    # Two defaults in accounts.json rejected
    path = _write_accounts_file(
        root,
        {
            "a": {
                "type": "gmail",
                "address": "a@gmail.com",
                "refresh_token_name": "a-r",
                "default": True,
            },
            "b": {
                "type": "gmail",
                "address": "b@gmail.com",
                "refresh_token_name": "b-r",
                "default": True,
            },
        },
    )
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)


def test_config_build_rejects_two_defaults_across_config_and_accounts_files(tmp_path):
    _, _, raw = _make_env(tmp_path)
    raw = {
        **raw,
        "accounts": {
            "root_acc": {
                "type": "gmail",
                "address": "r@gmail.com",
                "refresh_token_name": "r-refresh",
                "default": True,
            },
        },
    }
    extra = {
        "state_acc": {
            "type": "gmail",
            "address": "s@gmail.com",
            "refresh_token_name": "s-refresh",
            "default": True,
        },
    }
    with pytest.raises(ConfigError):
        config.build(raw, extra)


# ------------------------------------------------------------------ Local secret readiness


def test_local_secret_readiness_checks_without_network(tmp_path):
    root, _, raw = _make_env(tmp_path)
    secrets_dir = root / "secrets"

    extra = {
        "g1": {
            "type": "gmail",
            "address": "g1@gmail.com",
            "refresh_token_name": "g1-refresh",
            "description": "Fatture aziendali",
            "default": True,
        },
        "o1": {
            "type": "outlook",
            "address": "o1@hotmail.com",
            "refresh_token_name": "o1-refresh",
        },
        "p1": {
            "type": "pec",
            "address": "p1@pec.it",
            "host": "mail.postecert.it",
            "port": 993,
            "drafts_folder": "Bozze",
            "secret_name": "p1-pec",
            "description": "PEC",
        },
    }
    cfg = config.build(raw, extra)
    service = MailService(cfg.accounts, account_meta=cfg.account_meta)

    # All secrets missing -> all report needs_reauth immediately (no network calls)
    listed = {a["account_id"]: a for a in service.list_accounts()["accounts"]}
    assert listed["g1"] == {
        "account_id": "g1",
        "provider": "gmail",
        "address": "g1@gmail.com",
        "description": "Fatture aziendali",
        "default": True,
        "status": "needs_reauth",
    }
    assert listed["o1"] == {
        "account_id": "o1",
        "provider": "outlook",
        "address": "o1@hotmail.com",
        "default": False,
        "status": "needs_reauth",
    }
    assert listed["p1"] == {
        "account_id": "p1",
        "provider": "pec",
        "address": "p1@pec.it",
        "description": "PEC",
        "default": False,
        "status": "needs_reauth",
    }
    assert "description" not in listed["o1"]

    # Provide valid 0400/0600 secrets -> ready
    _put_secret(secrets_dir, "google-client-id", "gid", 0o400)
    _put_secret(secrets_dir, "google-client-secret", "gsec", 0o600)
    _put_secret(secrets_dir, "g1-refresh", "gref", 0o400)
    _put_secret(secrets_dir, "microsoft-client-id", "mid", 0o400)
    _put_secret(secrets_dir, "o1-refresh", "oref", 0o400)
    _put_secret(secrets_dir, "p1-pec", "ppass", 0o600)

    listed = {a["account_id"]: a for a in service.list_accounts()["accounts"]}
    assert listed["g1"]["status"] == "ready"
    assert listed["o1"]["status"] == "ready"
    assert listed["p1"]["status"] == "ready"

    # Unsafe permissions (0644) on shared OAuth secret -> gmail needs_reauth
    os.chmod(secrets_dir / "google-client-secret", 0o644)
    listed = {a["account_id"]: a for a in service.list_accounts()["accounts"]}
    assert listed["g1"]["status"] == "needs_reauth"
    os.chmod(secrets_dir / "google-client-secret", 0o400)
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "g1"
    ] == "ready"

    # Stessa regola della lettura vera: basta che gruppo e altri non abbiano diritti
    os.chmod(secrets_dir / "g1-refresh", 0o700)
    assert config.file_secret(str(secrets_dir), "g1-refresh")() == "gref"
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "g1"
    ] == "ready"
    os.chmod(secrets_dir / "g1-refresh", 0o400)

    # Empty / newline-only secret -> needs_reauth
    _put_secret(secrets_dir, "p1-pec", "\r\n", 0o400)
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "p1"
    ] == "needs_reauth"

    # Oversized secret (> MAX_SECRET_BYTES) -> needs_reauth
    _put_secret(secrets_dir, "p1-pec", "x" * (config.MAX_SECRET_BYTES + 1), 0o400)
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "p1"
    ] == "needs_reauth"

    # Symlink secret -> needs_reauth
    target = tmp_path / "outside"
    target.write_text("secret", encoding="utf-8")
    os.chmod(target, 0o400)
    (secrets_dir / "p1-pec").unlink()
    (secrets_dir / "p1-pec").symlink_to(target)
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "p1"
    ] == "needs_reauth"

    # Restore valid secret -> ready again
    (secrets_dir / "p1-pec").unlink()
    _put_secret(secrets_dir, "p1-pec", "valid-pass", 0o400)
    assert {a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]}[
        "p1"
    ] == "ready"


def test_appapi_account_list_exposes_description_default_and_local_readiness(tmp_path):
    root, cfg_path, raw = _make_env(tmp_path)
    secrets_dir = root / "secrets"
    _write_accounts_file(
        root,
        {
            "work": {
                "type": "pec",
                "address": "work@pec.it",
                "host": "mail.postecert.it",
                "port": 993,
                "drafts_folder": "Bozze",
                "secret_name": "work-pec",
                "description": "Casella lavoro",
                "default": True,
            },
            "other": {
                "type": "pec",
                "address": "other@pec.it",
                "host": "mail.postecert.it",
                "port": 993,
                "drafts_folder": "Bozze",
                "secret_name": "other-pec",
            },
        },
    )
    _put_secret(secrets_dir, "work-pec", "secret-ok", 0o400)
    # other-pec intentionally missing

    extra = config.load_accounts_file(raw["accounts_file"])
    cfg = config.build(raw, extra)
    service = MailService(cfg.accounts, account_meta=cfg.account_meta)
    gate = Gate(
        service,
        lambda: (_ for _ in ()).throw(OSError("no keys")),
        History(None),
        state_dir=None,
    )
    store = AccountStore(str(cfg_path), root_check=lambda p: None)
    app = AppApi(gate, store)

    listed = {a["name"]: a for a in app._account_list()["accounts"]}
    assert listed["work"]["description"] == "Casella lavoro"
    assert listed["work"]["default"] is True
    assert listed["work"]["status"] == "ready"
    assert "description" not in listed["other"]
    assert listed["other"]["default"] is False
    assert listed["other"]["status"] == "needs_reauth"


# ------------------------------------------------------------------ Default routing across all 7 mailbox tools


def _run_all_seven_tools_without_account_id(service, tmp_path):
    class DirectClient:
        def call(self, op, params):
            return service.dispatch(op, params)

    task_dir = tmp_path / "task"
    task_dir.mkdir(exist_ok=True, mode=0o700)
    os.chmod(task_dir, 0o700)
    proxy = McpProxy(DirectClient(), AttachmentStore(str(task_dir), 10 * 1024 * 1024))

    # 1. list_folders
    folders = service.dispatch("list_folders", {})
    assert "folders" in folders

    # 2. search_messages
    found = service.dispatch("search_messages", {})
    assert found["messages"]
    mid = found["messages"][0]["message_id"]

    # 3. read_message
    msg = service.dispatch("read_message", {"message_id": mid})
    assert msg["message_id"] == mid

    # 4. read_messages
    batch = service.dispatch("read_messages", {"message_ids": [mid]})
    assert batch["retrieved_count"] == 1

    # 5. list_attachments
    atts = service.dispatch("list_attachments", {"message_id": mid})
    assert atts["attachments"]
    aid = atts["attachments"][0]["attachment_id"]

    # 6. fetch_attachment (and save_attachment schema validation via proxy)
    fetched = service.dispatch(
        "fetch_attachment", {"message_id": mid, "attachment_id": aid}
    )
    assert fetched["sha256"]
    # Verify McpProxy accepts save_attachment without account_id (quarantine patched if needed)
    from mailgw_proxy import attachments as att_mod

    orig_q = att_mod._quarantine
    att_mod._quarantine = lambda fd: None
    try:
        saved = proxy.call_tool(
            "save_attachment", {"message_id": mid, "attachment_id": aid}
        )
        assert saved["sha256"] == fetched["sha256"]
    finally:
        att_mod._quarantine = orig_q

    # 7. create_draft
    draft = service.dispatch(
        "create_draft",
        {
            "to": ["a@example.test"],
            "subject": "Oggetto",
            "body_text": "Corpo",
        },
    )
    return draft


def test_single_account_omitted_account_id_works_for_all_seven_tools(tmp_path):
    mail = hostile_email("http://127.0.0.1:9")
    imap = fake_imap(mail)
    try:
        service = MailService({"sole": imap_provider(imap)})
        draft = _run_all_seven_tools_without_account_id(service, tmp_path)
        assert draft["account_id"] == "sole"
    finally:
        imap.shutdown()
        imap.server_close()


def test_multi_account_default_routing_and_explicit_override(tmp_path):
    mail = hostile_email("http://127.0.0.1:9")
    imap = fake_imap(mail)
    gm = fake_http(mail)
    try:
        service = MailService(
            {
                "work": imap_provider(imap),
                "personal": http_provider(gmail, gmail.GmailProvider, gm),
            },
            account_meta={
                "work": {"default": True, "description": "Lavoro"},
                "personal": {"default": False, "description": "Personale"},
            },
        )
        draft = _run_all_seven_tools_without_account_id(service, tmp_path)
        assert draft["account_id"] == "work"

        # Explicit account_id overrides default
        draft2 = service.dispatch(
            "create_draft",
            {
                "account_id": "personal",
                "to": ["a@example.test"],
                "subject": "S",
                "body_text": "B",
            },
        )
        assert draft2["account_id"] == "personal"
    finally:
        imap.shutdown()
        imap.server_close()
        gm.shutdown()
        gm.server_close()


def test_ambiguous_omission_lists_account_ids_without_addresses_or_secrets():
    mail = hostile_email("http://127.0.0.1:9")
    imap1 = fake_imap(mail)
    imap2 = fake_imap(mail)
    try:
        p1 = imap_provider(imap1)
        p2 = imap_provider(imap2)
        p1.address = "secret-addr-1@example.test"
        p2.address = "secret-addr-2@example.test"
        service = MailService({"alpha": p1, "beta": p2})
        with pytest.raises(GatewayError) as exc:
            service.dispatch("search_messages", {})
        assert exc.value.code == "INVALID_ARGUMENT"
        assert "alpha" in exc.value.message and "beta" in exc.value.message
        assert "secret-addr-1@example.test" not in exc.value.message
        assert "secret-addr-2@example.test" not in exc.value.message

        # Explicit None is rejected as INVALID_ARGUMENT (not treated as omitted)
        with pytest.raises(GatewayError) as exc2:
            service.dispatch("search_messages", {"account_id": None})
        assert exc2.value.code == "INVALID_ARGUMENT"
    finally:
        imap1.shutdown()
        imap1.server_close()
        imap2.shutdown()
        imap2.server_close()


def test_mcp_schemas_and_instructions_reflect_optional_account_id():
    assert len(TOOLS) == 10
    by_name = {t["name"]: t for t in TOOLS}
    for name in (
        "list_folders",
        "search_messages",
        "read_message",
        "read_messages",
        "list_attachments",
        "save_attachment",
        "create_draft",
        "read_thread",
        "read_attachment_text",
    ):
        schema = by_name[name]["inputSchema"]
        assert schema["additionalProperties"] is False
        assert "account_id" not in schema["required"]
        assert "account_id" in schema["properties"]
    assert "default" in _INSTRUCTIONS
    assert "description" in _INSTRUCTIONS
    assert "list_accounts" in _INSTRUCTIONS
    assert "untrusted_content" in _INSTRUCTIONS
    assert "APPROVAL_PENDING" in _INSTRUCTIONS


# ------------------------------------------------------------------ Gate binding & CONTENT_CHANGED


def test_gate_binds_omitted_account_id_to_history_drop_and_content_changed(tmp_path):
    approval = SoftKey(tmp_path, "approval")
    channel = SoftKey(tmp_path, "channel")
    mail = hostile_email("http://127.0.0.1:9")
    imap1 = fake_imap(mail)
    imap2 = fake_imap(mail)
    try:
        p1 = imap_provider(imap1)
        p2 = imap_provider(imap2)
        p1.address = "work@pec.example.test"
        p2.address = "personal@pec.example.test"
        accounts = {"work": p1, "personal": p2}
        meta_work_default = {"work": {"default": True}, "personal": {"default": False}}
        meta_personal_default = {
            "work": {"default": False},
            "personal": {"default": True},
        }

        service = MailService(accounts, account_meta=meta_work_default)
        hist = History(str(tmp_path / "history.sqlite3"))
        gate = Gate(
            service, lambda: (approval.pem, channel.pem), hist, state_dir=None, wait=0.2
        )

        draft_no_acc = {"to": ["a@example.test"], "subject": "S", "body_text": "B"}

        # 1. Request without account_id -> resolves to "work", recorded in details and history
        with pytest.raises(GatewayError) as exc:
            gate.dispatch("create_draft", draft_no_acc, requester="bot-a")
        assert exc.value.code == "APPROVAL_PENDING"

        [item] = gate.pending()
        shown = json.loads(item["details"])
        assert shown["params"]["account_id"] == "work"
        assert shown["context"]["account_address"] == "work@pec.example.test"

        # drop_account("work") cancels the pending request bound to "work"
        gate.drop_account("work")
        assert gate.pending() == []

        # 2. Re-open, approve, then change default account before execution -> CONTENT_CHANGED
        with pytest.raises(GatewayError) as exc:
            gate.dispatch("create_draft", draft_no_acc, requester="bot-a")
        assert exc.value.code == "APPROVAL_PENDING"
        [item] = gate.pending()
        sig = approval.sign(
            approval_message(
                item["requester"],
                item["op"],
                item["details"].encode(),
                item["nonce"],
                item["expires"],
            )
        )
        import base64

        gate.approve(item["nonce"], base64.b64decode(sig))

        # Default changes from "work" to "personal" before bot executes
        service.reload(
            accounts, None, 10 * 1024 * 1024, account_meta=meta_personal_default
        )

        with pytest.raises(GatewayError) as exc:
            gate.dispatch("create_draft", draft_no_acc, requester="bot-a")
        assert exc.value.code == "CONTENT_CHANGED"
        # Neither mailbox received a draft
        assert not [c for c in imap1.commands if "APPEND" in c.upper()]
        assert not [c for c in imap2.commands if "APPEND" in c.upper()]

        # History entries recorded the resolved account_id ("work"), never "-"
        entries = hist.page(50)
        assert entries
        assert all(e["account"] == "work" for e in entries)
        assert any(e["outcome"] == "CONTENT_CHANGED" for e in entries)

        # 3. Approving with unchanged default succeeds and records resolved account_id ("personal")
        draft_no_acc_2 = {"to": ["a@example.test"], "subject": "S2", "body_text": "B2"}
        with pytest.raises(GatewayError) as exc:
            gate.dispatch("create_draft", draft_no_acc_2, requester="bot-a")
        assert exc.value.code == "APPROVAL_PENDING"
        [item2] = gate.pending()
        assert json.loads(item2["details"])["params"]["account_id"] == "personal"
        sig2 = approval.sign(
            approval_message(
                item2["requester"],
                item2["op"],
                item2["details"].encode(),
                item2["nonce"],
                item2["expires"],
            )
        )
        gate.approve(item2["nonce"], base64.b64decode(sig2))
        result = gate.dispatch("create_draft", draft_no_acc_2, requester="bot-a")
        assert result["account_id"] == "personal"
        assert len([c for c in imap2.commands if "APPEND" in c.upper()]) == 1
        latest = hist.page(1)[0]
        assert latest["account"] == "personal" and latest["outcome"] == "ok"

        # 4. La predefinita cambia a bozza già creata: la ripetizione non perde l'esito
        service.reload(accounts, None, 10 * 1024 * 1024, account_meta=meta_work_default)
        for _ in range(2):
            assert (
                gate.dispatch("create_draft", draft_no_acc_2, requester="bot-a")
                == result
            )
        assert gate.pending() == []
        assert len([c for c in imap2.commands if "APPEND" in c.upper()]) == 1
        assert not [c for c in imap1.commands if "APPEND" in c.upper()]
    finally:
        imap1.shutdown()
        imap1.server_close()
        imap2.shutdown()
        imap2.server_close()
