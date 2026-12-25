"""Persistent account health and always-available reconnect tests (cross-platform)."""

import json
import os
import stat

import pytest

from mailgw import accounts, appapi, config
from mailgw.errors import GatewayError
from mailgw.service import ALL_TOOLS, MailService
from test_accounts import (
    CLIENT_ID,
    CLIENT_SECRET,
    G_SCOPE,  # noqa: F401
    REFRESH,
    id_token,  # noqa: F401
    token_server,  # noqa: F401
)


def put(root, name, value):
    path = root / "secrets" / name
    path.write_text(value, encoding="utf-8")
    os.chmod(path, 0o400)


def write_accounts(root, data):
    path = root / "state" / "accounts.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o600)


class StubProvider:
    def __init__(
        self,
        kind: str,
        address: str,
        *,
        fail_code: str | None = None,
        fail_detail: str = "SECRET-ERR",
    ):
        self.kind = kind
        self.address = address
        self.supports_reply = False
        self.fail_code = fail_code
        self.fail_detail = fail_detail

    def search(self, criteria, limit, cursor):
        if self.fail_code is not None:
            raise GatewayError(self.fail_code, self.fail_detail)
        return [], None


def _setup_dirs(tmp_path):
    for d in ("secrets", "state", "etc"):
        (tmp_path / d).mkdir(mode=0o700)
    raw = {
        "socket_path": str(tmp_path / "mailgw.sock"),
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
    cfg_path.write_text(json.dumps(raw))
    return tmp_path, cfg_path, raw


def test_mailservice_persists_needs_reauth_across_restart_and_never_leaks_secrets(
    tmp_path,
):
    root, _, _ = _setup_dirs(tmp_path)
    state_dir = str(root / "state")
    secrets_dir = str(root / "secrets")

    p_gmail = StubProvider(
        "gmail",
        "me@gmail.com",
        fail_code="AUTH_REQUIRED",
        fail_detail="REFRESH-TOKEN-LEAK",
    )
    p_pec = StubProvider("pec", "me@pec.it")
    service = MailService(
        {"g1": p_gmail, "p1": p_pec}, state_dir=state_dir, secrets_dir=secrets_dir
    )

    with pytest.raises(GatewayError) as exc:
        service.dispatch("search_messages", {"account_id": "g1"})
    assert exc.value.code == "AUTH_REQUIRED"

    statuses = {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    }
    assert statuses == {"g1": "needs_reauth", "p1": "ready"}

    health_file = root / "state" / config.HEALTH_NAME
    assert health_file.exists()
    assert stat.S_IMODE(health_file.stat().st_mode) == 0o600
    raw_text = health_file.read_text(encoding="utf-8")
    assert json.loads(raw_text) == {"g1": "needs_reauth"}
    assert "REFRESH-TOKEN-LEAK" not in raw_text

    # Simulate a full daemon restart with a brand new MailService instance
    restarted = MailService(
        {
            "g1": StubProvider("gmail", "me@gmail.com"),
            "p1": StubProvider("pec", "me@pec.it"),
        },
        state_dir=state_dir,
        secrets_dir=secrets_dir,
    )
    restarted_statuses = {
        a["account_id"]: a["status"] for a in restarted.list_accounts()["accounts"]
    }
    assert restarted_statuses == {"g1": "needs_reauth", "p1": "ready"}

    # Transient PROVIDER_UNAVAILABLE must not overwrite persisted needs_reauth
    restarted_unavail = MailService(
        {"g1": StubProvider("gmail", "me@gmail.com", fail_code="PROVIDER_UNAVAILABLE")},
        state_dir=state_dir,
        secrets_dir=secrets_dir,
    )
    with pytest.raises(GatewayError) as exc2:
        restarted_unavail.dispatch("search_messages", {"account_id": "g1"})
    assert exc2.value.code == "PROVIDER_UNAVAILABLE"
    assert restarted_unavail.list_accounts()["accounts"][0]["status"] == "needs_reauth"

    # Successful dispatch clears needs_reauth in memory and on disk
    restarted.dispatch("search_messages", {"account_id": "g1"})
    assert {
        a["account_id"]: a["status"] for a in restarted.list_accounts()["accounts"]
    } == {"g1": "ready", "p1": "ready"}
    assert json.loads(health_file.read_text(encoding="utf-8")) == {}


def test_startup_missing_secret_reports_needs_reauth_without_network(tmp_path):
    root, _, raw = _setup_dirs(tmp_path)
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    put(root, "p_ok-pec", "VALID-PWD")
    extra = {
        "g_missing": {
            "type": "gmail",
            "address": "lost@gmail.com",
            "refresh_token_name": "g_missing-refresh",
        },
        "p_ok": {
            "type": "pec",
            "address": "ok@pec.it",
            "host": "mail.postecert.it",
            "port": 993,
            "drafts_folder": "Bozze",
            "secret_name": "p_ok-pec",
        },
    }
    cfg = config.build(raw, extra_accounts=extra)
    assert cfg.missing_secrets == frozenset({"g_missing"})

    service = MailService(
        cfg.accounts,
        enabled_tools=sorted(cfg.enabled_tools),
        state_dir=str(root / "state"),
        secrets_dir=cfg.secrets_dir,
        initial_status={n: "needs_reauth" for n in cfg.missing_secrets},
    )
    statuses = {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    }
    assert statuses == {"g_missing": "needs_reauth", "p_ok": "ready"}


def test_reload_preserves_unfixed_needs_reauth_clears_reconnected_and_prunes_removed(
    tmp_path,
):
    root, cfg_path, raw = _setup_dirs(tmp_path)
    state_dir = str(root / "state")
    secrets_dir = str(root / "secrets")
    put(root, "p1-pec", "OLD-PWD")
    put(root, "p2-pec", "OLD-PWD-2")
    write_accounts(
        root,
        {
            "accounts": {
                "p1": {
                    "type": "pec",
                    "address": "a@pec.it",
                    "host": "mail.postecert.it",
                    "port": 993,
                    "drafts_folder": "Bozze",
                    "secret_name": "p1-pec",
                },
                "p2": {
                    "type": "pec",
                    "address": "b@pec.it",
                    "host": "mail.postecert.it",
                    "port": 993,
                    "drafts_folder": "Bozze",
                    "secret_name": "p2-pec",
                },
            }
        },
    )
    config.set_account_health(state_dir, secrets_dir, "p1", "needs_reauth")
    config.set_account_health(state_dir, secrets_dir, "p2", "needs_reauth")

    service = MailService(
        {"p1": StubProvider("pec", "a@pec.it"), "p2": StubProvider("pec", "b@pec.it")},
        state_dir=state_dir,
        secrets_dir=secrets_dir,
    )
    assert {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    } == {"p1": "needs_reauth", "p2": "needs_reauth"}

    # Tool-toggle reload must keep both accounts in needs_reauth
    service.reload(service._accounts, list(ALL_TOOLS), service._max_attachment)
    assert {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    } == {"p1": "needs_reauth", "p2": "needs_reauth"}

    # Reconnecting p1 via SetupApp.commit_account clears p1 on disk, and reload updates memory
    def do_reload(_state_dir):
        cfg = config.build(raw, config.load_accounts_file(raw["accounts_file"]))
        service.reload(
            cfg.accounts,
            sorted(cfg.enabled_tools),
            cfg.max_attachment_bytes,
            missing_secrets=cfg.missing_secrets,
        )
        return True

    app = accounts.AccountStore(
        str(cfg_path),
        root_check=lambda p: None,
        reload_service=do_reload,
        pec_check=lambda *a: True,
    )
    app.add_pec(
        {
            "name": "p1",
            "address": "a@pec.it",
            "host": "mail.postecert.it",
            "drafts_folder": "Bozze",
            "password": "NEW-PWD",
        }
    )
    assert {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    } == {"p1": "ready", "p2": "needs_reauth"}
    assert config.load_health(state_dir, secrets_dir) == {"p2": "needs_reauth"}

    # Removing p2 prunes it from both memory and persisted health.json
    service.reload(
        {"p1": StubProvider("pec", "a@pec.it")},
        list(ALL_TOOLS),
        service._max_attachment,
    )
    assert config.load_health(state_dir, secrets_dir) == {}
    assert {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    } == {"p1": "ready"}


def test_appapi_account_list_returns_pec_fields_and_missing_secret_status(tmp_path):
    root, cfg_path, _raw = _setup_dirs(tmp_path)
    state_dir = str(root / "state")
    secrets_dir = str(root / "secrets")
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    put(root, "g_ok-refresh", REFRESH)
    put(root, "p_ok-pec", "PWD-1")
    write_accounts(
        root,
        {
            "accounts": {
                "g_ok": {
                    "type": "gmail",
                    "address": "ok@gmail.com",
                    "refresh_token_name": "g_ok-refresh",
                },
                "g_lost": {
                    "type": "gmail",
                    "address": "lost@gmail.com",
                    "refresh_token_name": "g_lost-refresh",
                },
                "p_ok": {
                    "type": "pec",
                    "address": "ok@pec.it",
                    "host": "mail.postecert.it",
                    "port": 993,
                    "drafts_folder": "Bozze",
                    "secret_name": "p_ok-pec",
                },
            }
        },
    )
    config.set_account_health(state_dir, secrets_dir, "g_ok", "needs_reauth")

    # Even if g_lost is NOT loaded into MailService, AppApi._account_list must report needs_reauth
    # instead of unavailable when its secret file is missing.
    service = MailService(
        {
            "g_ok": StubProvider("gmail", "ok@gmail.com"),
            "p_ok": StubProvider("pec", "ok@pec.it"),
        },
        state_dir=state_dir,
        secrets_dir=secrets_dir,
    )

    class DummyGate:
        def __init__(self, svc):
            self.service = svc

    setup = accounts.AccountStore(
        str(cfg_path), root_check=lambda p: None, reload_service=lambda d: True
    )
    api = appapi.AppApi(DummyGate(service), accounts=setup)
    rows = {r["name"]: r for r in api._account_list()["accounts"]}

    assert rows["g_ok"] == {
        "name": "g_ok",
        "type": "gmail",
        "address": "ok@gmail.com",
        "managed": True,
        "default": False,
        "status": "needs_reauth",
    }
    assert rows["g_lost"] == {
        "name": "g_lost",
        "type": "gmail",
        "address": "lost@gmail.com",
        "managed": True,
        "default": False,
        "status": "needs_reauth",
    }
    assert rows["p_ok"] == {
        "name": "p_ok",
        "type": "pec",
        "address": "ok@pec.it",
        "managed": True,
        "default": False,
        "status": "ready",
        "host": "mail.postecert.it",
        "drafts_folder": "Bozze",
    }


def test_account_store_rotates_healthy_pec_and_clears_health_on_remove(tmp_path):
    root, cfg_path, _ = _setup_dirs(tmp_path)
    state_dir = str(root / "state")
    secrets_dir = str(root / "secrets")
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    put(root, "microsoft-client-id", "MS-APP-ID")
    put(root, "g1-refresh", REFRESH)
    put(root, "o1-refresh", "MS-REFRESH")
    put(root, "p1-pec", "PEC-PWD")
    write_accounts(
        root,
        {
            "accounts": {
                "g1": {
                    "type": "gmail",
                    "address": "me@gmail.com",
                    "refresh_token_name": "g1-refresh",
                },
                "o1": {
                    "type": "outlook",
                    "address": "me@hotmail.it",
                    "refresh_token_name": "o1-refresh",
                    "tenant": "consumers",
                },
                "p1": {
                    "type": "pec",
                    "address": "me@pec.it",
                    "host": "mail.postecert.it",
                    "port": 993,
                    "drafts_folder": "Bozze",
                    "secret_name": "p1-pec",
                },
            }
        },
    )
    config.set_account_health(state_dir, secrets_dir, "g1", "needs_reauth")

    store = accounts.AccountStore(
        str(cfg_path),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        pec_check=lambda *a: True,
    )

    # Updating PEC password works even when already healthy and secret exists
    store.add_pec(
        {
            "name": "p1",
            "address": "me@pec.it",
            "host": "mail.postecert.it",
            "drafts_folder": "Bozze",
            "password": "ROTATED-PASSWORD",
        }
    )
    assert (root / "secrets" / "p1-pec").read_text() == "ROTATED-PASSWORD"

    # Removing a needs_reauth account clears its persisted health entry
    store.remove_account({"name": "g1", "confirm": "yes"})
    assert config.load_health(state_dir, secrets_dir) == {}
