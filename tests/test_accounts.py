"""Archivio headless delle caselle (`AccountStore`), configurazione per provider e migrazione.

Endpoint finti su 127.0.0.1, nessun segreto reale.
"""

import base64
import hashlib
import json
import os
import re
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from mailgw import accounts as accounts_mod
from mailgw import config, consent, migrate
from mailgw import gate as gatemod
from mailgw.errors import ConfigError, GatewayError
from mailgw.history import History
from mailgw.service import ALL_TOOLS, MailService
from mailgw.verify import KeyError_

CLIENT_ID, CLIENT_SECRET, REFRESH = (
    "FINTO-client-id",
    "FINTO-client-secret",
    "FINTO-refresh-token",
)
G_SCOPE = " ".join((*consent.GOOGLE_SCOPES, "openid", "email"))


def id_token(email, **extra):
    body = (
        base64.urlsafe_b64encode(json.dumps({"email": email, **extra}).encode())
        .decode()
        .rstrip("=")
    )
    return f"x.{body}.y"


class TokenServer(ThreadingHTTPServer):
    daemon_threads = True


class _Token(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.forms.append(
            (self.path, {k: v[0] for k, v in parse_qs(body.decode()).items()})
        )
        status, reply = self.server.reply
        data = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def token_server():
    server = TokenServer(("127.0.0.1", 0), _Token)
    server.forms = []
    server.reply = (
        200,
        {
            "refresh_token": REFRESH,
            "scope": G_SCOPE,
            "id_token": id_token("me@gmail.com"),
        },
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def env(tmp_path):
    for d in ("secrets", "state"):
        (tmp_path / d).mkdir(mode=0o700)
        os.chmod(tmp_path / d, 0o700)
    (tmp_path / "etc").mkdir()
    raw = {
        "socket_path": "/x/s",
        "allowed_uids": [501],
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
    cfg = tmp_path / "etc" / "config.json"
    cfg.write_text(json.dumps(raw))
    return tmp_path, cfg, raw


def put(root, name, value):
    path = root / "secrets" / name
    path.write_text(value)
    os.chmod(path, 0o400)


def listing(root):
    return sorted(p.name for p in (root / "secrets").iterdir())


@pytest.fixture
def store(env, token_server):
    root, cfg, raw = env
    reloads = []
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    app = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: reloads.append(d) or True,
        google_kwargs=dict(
            url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True
        ),
        microsoft_kwargs=dict(
            url=f"http://127.0.0.1:{port}/m", hosts=hosts, loopback=True
        ),
        revoke_kwargs=dict(
            url=f"http://127.0.0.1:{port}/revoke", hosts=hosts, loopback=True
        ),
    )
    app.port = 43210

    class Store:
        pass

    s = Store()
    s.app, s.root, s.cfg, s.raw, s.tokens, s.reloads = (
        app,
        root,
        cfg,
        raw,
        token_server,
        reloads,
    )
    return s


def flash_text(s) -> str:
    text = " ".join(msg for _, msg in s.app.flash)
    s.app.flash.clear()
    return text


def start(s, provider="google", name="gmail1", address="", **extra):
    url = s.app.start_oauth(
        {"provider": provider, "name": name, "address": address, **extra}
    )
    assert url, flash_text(s)
    return url


def finish(s, location, **override):
    q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    q.update({"code": "FINTO-code", **override})
    s.app.finish_oauth(q)
    return flash_text(s)


def saved_accounts(s):
    return json.loads((s.root / "state" / "accounts.json").read_text())["accounts"]


def hashed(verifier):
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )


# ------------------------------------------------------------------ config per provider
def build(raw, extra=None):
    return config.build(raw, extra)


def test_accounts_share_provider_app_and_only_need_refresh(env):
    root, _, raw = env
    cfg = build(
        raw,
        {
            "a": {
                "type": "gmail",
                "address": "a@gmail.com",
                "refresh_token_name": "a-refresh",
            },
            "b": {
                "type": "gmail",
                "address": "b@gmail.com",
                "refresh_token_name": "b-refresh",
            },
        },
    )
    assert set(cfg.accounts) == {"a", "b"}
    tokens = cfg.accounts["a"]._http._token.__self__
    assert tokens._client_id.__closure__ is not None
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    put(root, "a-refresh", REFRESH)
    assert tokens._client_id() == CLIENT_ID and tokens._client_secret() == CLIENT_SECRET
    assert tokens._stored_refresh() == REFRESH


def test_outlook_provider_tenant_default_and_override(env):
    _, _, raw = env
    cfg = build(
        raw,
        {
            "o": {
                "type": "outlook",
                "address": "o@hotmail.it",
                "refresh_token_name": "o-refresh",
            },
            "w": {
                "type": "outlook",
                "address": "w@corp.it",
                "refresh_token_name": "w-refresh",
                "tenant": "organizations",
            },
        },
    )
    assert (
        cfg.accounts["o"]._http._token.__self__._path == "/consumers/oauth2/v2.0/token"
    )
    assert (
        cfg.accounts["w"]._http._token.__self__._path
        == "/organizations/oauth2/v2.0/token"
    )
    assert cfg.accounts["o"]._http._token.__self__._client_secret is None


def test_missing_provider_is_a_config_error(env):
    _, _, raw = env
    raw = {**raw, "providers": {}}
    with pytest.raises(ConfigError):
        build(
            raw,
            {
                "a": {
                    "type": "gmail",
                    "address": "a@gmail.com",
                    "refresh_token_name": "a-refresh",
                }
            },
        )


def test_legacy_per_account_form_still_works(env):
    _, _, raw = env
    cfg = build(
        {
            **raw,
            "accounts": {
                "old": {
                    "type": "gmail",
                    "address": "o@gmail.com",
                    "client_id_name": "old-id",
                    "client_secret_name": "old-secret",
                    "refresh_token_name": "old-refresh",
                }
            },
        }
    )
    assert "old" in cfg.accounts


def write_accounts(root, data, mode=0o600):
    path = root / "state" / "accounts.json"
    path.write_text(json.dumps(data))
    os.chmod(path, mode)
    return str(path)


GOOD = {"type": "gmail", "address": "a@gmail.com", "refresh_token_name": "a-refresh"}


@pytest.mark.parametrize(
    "item",
    [
        {
            **GOOD,
            "client_id_name": "gmail1-refresh",
        },  # le app non si scelgono dal file di stato
        {**GOOD, "token_url": "https://evil.test/token"},
        {**GOOD, "extra": 1},
        {"type": "gmail", "address": "a@gmail.com"},
        {
            "type": "pec",
            "address": "a@pec.it",
            "host": "evil.test",
            "port": 993,
            "drafts_folder": "Bozze",
            "secret_name": "p-pec",
        },
        {
            "type": "pec",
            "address": "a@pec.it",
            "host": "mail.postecert.it",
            "port": 143,
            "drafts_folder": "Bozze",
            "secret_name": "p-pec",
        },
        {
            "type": "pec",
            "address": "a@pec.it",
            "host": "mail.postecert.it",
            "port": 993,
            "drafts_folder": "Altro",
            "secret_name": "p-pec",
        },
        {"type": "sms", "address": "a@b.it"},
    ],
)
def test_accounts_file_rejects_unknown_fields_and_hostile_values(env, item):
    root, _, _ = env
    path = write_accounts(root, {"accounts": {"a": item}})
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)


def test_accounts_file_shape_and_extra_top_level_keys(env):
    root, _, _ = env
    for data in ({"accounts": {}, "x": 1}, {"accounts": []}, [], {"a": 1}):
        with pytest.raises(ConfigError):
            config.load_accounts_file(write_accounts(root, data))


def test_accounts_file_permissions_and_links(env):
    root, _, _ = env
    path = write_accounts(root, {"accounts": {}}, mode=0o644)
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)
    os.chmod(path, 0o600)
    assert config.load_accounts_file(path) == {}
    os.chmod(root / "state", 0o755)
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)
    os.chmod(root / "state", 0o700)
    real = root / "state" / "real.json"
    real.write_text('{"accounts": {}}')
    os.chmod(real, 0o600)
    os.unlink(path)
    os.symlink(real, path)
    with pytest.raises(ConfigError):
        config.load_accounts_file(path)
    os.unlink(path)
    assert config.load_accounts_file(path) == {}  # assente = nessuna casella


def test_duplicate_name_between_root_and_state_is_refused(env):
    _, _, raw = env
    raw = {
        **raw,
        "accounts": {
            "a": {
                "type": "gmail",
                "address": "x@gmail.com",
                "client_id_name": "i",
                "client_secret_name": "s",
                "refresh_token_name": "r",
            }
        },
    }
    with pytest.raises(ConfigError):
        build(raw, {"a": GOOD})


def test_load_merges_state_and_checks_secrets_dir(env, monkeypatch):
    root, cfg, _raw = env
    write_accounts(root, {"accounts": {"a": GOOD}})
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    assert set(config.load(str(cfg)).accounts) == {"a"}
    os.chmod(root / "secrets", 0o755)
    with pytest.raises(ConfigError):
        config.load(str(cfg))


def test_tools_ceiling_comes_solely_from_root_config(env, monkeypatch):
    root, cfg_path, raw = env
    ceiling = frozenset({"list_accounts", "search_messages", "read_message"})
    cfg = build({**raw, "enabled_tools": sorted(ceiling)})
    assert cfg.enabled_tools == ceiling
    assert build(raw).enabled_tools == frozenset(ALL_TOOLS)
    # Anche se esiste un vecchio settings.json, config.load non lo legge più.
    stale = root / "state" / "settings.json"
    stale.write_text('{"enabled_tools": []}')
    os.chmod(stale, 0o600)
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    loaded = config.load(str(cfg_path))
    assert loaded.enabled_tools == frozenset(ALL_TOOLS)


def test_sighup_reload_all_swaps_accounts_and_keeps_old_on_failure(env):
    from mailgw.__main__ import reload_all

    _, _, raw = env
    service = MailService({}, enabled_tools=["read_message"])
    new = build({**raw, "enabled_tools": ["list_accounts"]}, {"a": GOOD})
    assert reload_all(service, lambda: new) is True
    assert service.has_account("a")
    assert service.dispatch("get_capabilities", {}) == {
        "enabled_tools": ["list_accounts"]
    }

    def broken():
        raise ConfigError("no")

    assert reload_all(service, broken) is False
    assert service.has_account("a")
    assert service.dispatch("get_capabilities", {}) == {
        "enabled_tools": ["list_accounts"]
    }
    assert reload_all(service, lambda: build(raw)) is True and not service.has_account(
        "a"
    )


# ------------------------------------------------------------------ migrazione settings.json -> modes.json
def test_migrate_settings_records_disabled_tools_as_off_and_removes_file(env):
    root, _, _ = env
    state = root / "state"
    assert migrate.migrate_settings(str(state)) is False
    settings = state / "settings.json"
    settings.write_text(
        json.dumps({"enabled_tools": ["list_accounts", "create_draft"]})
    )
    os.chmod(settings, 0o600)
    assert migrate.migrate_settings(str(state)) is True
    assert not settings.exists()
    modes_path = state / "modes.json"
    assert stat.S_IMODE(modes_path.stat().st_mode) == 0o600
    assert json.loads(modes_path.read_text()) == {
        "modes": {
            tool: "off"
            for tool in ALL_TOOLS
            if tool
            not in {
                "read_attachment_text",
                "list_accounts",
                "create_draft",
            }
        }
    }
    assert migrate.migrate_settings(str(state)) is False


def test_migrate_settings_preserves_existing_modes_for_enabled_tools(env):
    root, _, _ = env
    state = root / "state"
    modes_path = state / "modes.json"
    modes_path.write_text(
        json.dumps({"modes": {"list_accounts": "ask", "read_message": "free"}})
    )
    os.chmod(modes_path, 0o600)
    settings = state / "settings.json"
    settings.write_text(
        json.dumps({"enabled_tools": ["list_accounts", "create_draft"]})
    )
    os.chmod(settings, 0o600)
    assert migrate.migrate_settings(str(state)) is True
    assert not settings.exists()
    assert json.loads(modes_path.read_text())["modes"] == {
        **{
            tool: "off"
            for tool in ALL_TOOLS
            if tool
            not in {
                "read_attachment_text",
                "list_accounts",
                "create_draft",
            }
        },
        "list_accounts": "ask",
    }


def test_migrate_settings_fails_closed_without_deleting_on_invalid_file(env):
    root, _, _ = env
    state = root / "state"
    settings = state / "settings.json"
    settings.write_text('{"enabled_tools": ["unknown"]}')
    os.chmod(settings, 0o600)
    with pytest.raises(ConfigError):
        migrate.migrate_settings(str(state))
    assert settings.exists()


# ------------------------------------------------------------------ Gate (unit, senza socket)
def test_gate_modes_and_get_capabilities_without_keys(env):
    root, _, _ = env
    state = root / "state"
    ceiling = [frozenset(ALL_TOOLS)]
    has_keys = [False]

    def load_keys():
        if not has_keys[0]:
            raise KeyError_("non registrate")
        return b"pub-a", b"pub-c"

    service = MailService({}, enabled_tools=sorted(ceiling[0]))
    gate = gatemod.Gate(
        service,
        load_keys,
        History(None),
        state_dir=str(state),
        ceiling=lambda: ceiling[0],
    )
    # Senza keys.json: get_capabilities e tools/list omettono gli strumenti in modo ask
    expected_free = [
        "list_accounts",
        "list_folders",
        "search_messages",
        "read_message",
        "read_messages",
        "read_thread",
        "list_attachments",
    ]
    assert gate.dispatch("get_capabilities", {}) == {"enabled_tools": expected_free}
    from mailgw_proxy.mcp import McpProxy

    class DirectClient:
        def call(self, op, params):
            return gate.dispatch(op, params)

    proxy = McpProxy(DirectClient(), None)
    listed = [
        t["name"]
        for t in proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[
            "result"
        ]["tools"]
    ]
    assert listed == expected_free
    # Ma chiamate dirette a create_draft / fetch_attachment rispondono ancora APPROVAL_UNAVAILABLE
    with pytest.raises(GatewayError) as exc:
        gate.dispatch(
            "create_draft",
            {"account_id": "a", "to": ["x@y.it"], "subject": "s", "body_text": "b"},
        )
    assert exc.value.code == "APPROVAL_UNAVAILABLE"
    with pytest.raises(GatewayError) as exc:
        gate.dispatch(
            "fetch_attachment",
            {"account_id": "a", "message_id": "m", "attachment_id": "x"},
        )
    assert exc.value.code == "APPROVAL_UNAVAILABLE"
    # Con keys.json registrate, compaiono tutti tranne quelli spenti di default (read_attachment_text)
    has_keys[0] = True
    expected_default_enabled = [
        t for t in ALL_TOOLS if gatemod.DEFAULT_MODES[t] != "off"
    ]
    assert gate.dispatch("get_capabilities", {}) == {
        "enabled_tools": expected_default_enabled
    }
    # set_mode scrive solo state/modes.json e mai state/settings.json
    gate.set_mode("read_message", "off")
    assert not (state / "settings.json").exists()
    assert (
        json.loads((state / "modes.json").read_text())["modes"]["read_message"] == "off"
    )
    # Tetto di root blocca gli altri strumenti senza toccare modes.json
    before_modes = (state / "modes.json").read_text()
    ceiling[0] = frozenset({"read_message"})
    assert gate.modes() == dict.fromkeys(ALL_TOOLS, "off")
    assert set(gate.locked()) == set(ALL_TOOLS) - {"read_message"}
    assert (state / "modes.json").read_text() == before_modes


# ------------------------------------------------------------------ AccountStore: provider e OAuth
def configure_google(s):
    s.app.save_provider(
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    )


def test_provider_app_saved_0400_never_shown_and_replace_needs_confirmation(store):
    configure_google(store)
    assert listing(store.root) == ["google-client-id", "google-client-secret"]
    for name in listing(store.root):
        assert stat.S_IMODE(os.stat(store.root / "secrets" / name).st_mode) == 0o400
    text = flash_text(store)
    assert "salvata" in text and CLIENT_ID not in text and CLIENT_SECRET not in text
    configure_google(store)  # senza «sostituisci»
    assert "già configurata" in flash_text(store)
    store.app.save_provider(
        {
            "provider": "google",
            "client_id": "NUOVO",
            "client_secret": "S",
            "replace": "yes",
        }
    )
    assert (store.root / "secrets" / "google-client-id").read_text() == "NUOVO"
    assert not [n for n in listing(store.root) if n.startswith(".tmp")]


@pytest.mark.parametrize(
    "bad",
    [
        {"client_id": "", "client_secret": "x"},
        {"client_id": "a b", "client_secret": "x"},
        {"client_id": "a", "client_secret": ""},
        {"client_id": "a\n", "client_secret": "x"},
        {"client_id": "a" * 600, "client_secret": "x"},
    ],
)
def test_provider_values_validated(store, bad):
    store.app.save_provider({"provider": "google", **bad})
    assert listing(store.root) == []


def test_google_flow_end_to_end(store):
    configure_google(store)
    flash_text(store)
    location = start(store)
    parts = urlsplit(location)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert parts.netloc == "accounts.google.com"
    assert set(q["scope"].split()) == set(consent.GOOGLE_SCOPES) | {"openid", "email"}
    assert q["code_challenge_method"] == "S256" and q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == f"http://127.0.0.1:{store.app.port}/oauth/callback"
    text = finish(store, location)
    assert "collegata" in text
    assert saved_accounts(store) == {
        "gmail1": {
            "type": "gmail",
            "address": "me@gmail.com",
            "refresh_token_name": "gmail1-refresh",
        }
    }
    secret = store.root / "secrets" / "gmail1-refresh"
    assert (
        secret.read_text() == REFRESH and stat.S_IMODE(secret.stat().st_mode) == 0o400
    )
    assert (
        stat.S_IMODE((store.root / "state" / "accounts.json").stat().st_mode) == 0o600
    )
    _path, form = store.tokens.forms[0]
    assert form["client_id"] == CLIENT_ID and form["client_secret"] == CLIENT_SECRET
    assert form["code"] == "FINTO-code" and form["code_verifier"]
    assert hashed(form["code_verifier"]) == q["code_challenge"]
    assert (
        REFRESH not in text and CLIENT_SECRET not in text and "FINTO-code" not in text
    )
    assert store.reloads == [str(store.root / "state")]
    config.load_accounts_file(str(store.root / "state" / "accounts.json"))


def test_second_gmail_reuses_the_same_app_without_asking_again(store):
    configure_google(store)
    finish(store, start(store, name="gmail1"))
    store.tokens.reply = (
        200,
        {
            "refresh_token": "ALTRO",
            "scope": G_SCOPE,
            "id_token": id_token("two@gmail.com"),
        },
    )
    finish(store, start(store, name="gmail2"))
    assert set(saved_accounts(store)) == {"gmail1", "gmail2"}
    assert (store.root / "secrets" / "gmail2-refresh").read_text() == "ALTRO"
    assert [n for n in listing(store.root) if "client" in n] == [
        "google-client-id",
        "google-client-secret",
    ]
    assert all(form["client_id"] == CLIENT_ID for _, form in store.tokens.forms)


def test_login_with_other_address_is_refused_and_nothing_saved(store):
    configure_google(store)
    text = finish(store, start(store, address="someone@gmail.com"))
    assert not (
        store.root / "state" / "accounts.json"
    ).exists() and "gmail1-refresh" not in listing(store.root)
    assert (
        "me@gmail.com" in text
        and "someone@gmail.com" in text
        and "nulla salvato" in text
    )


@pytest.mark.parametrize(
    "scope",
    [
        G_SCOPE + " https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.readonly openid",
        G_SCOPE + " https://www.googleapis.com/auth/drive",
    ],
)
def test_google_wrong_or_wider_scopes_refused(store, scope):
    configure_google(store)
    store.tokens.reply = (
        200,
        {
            "refresh_token": REFRESH,
            "scope": scope,
            "id_token": id_token("me@gmail.com"),
        },
    )
    text = finish(store, start(store))
    assert listing(store.root) == ["google-client-id", "google-client-secret"]
    assert "permessi" in text


def test_state_must_match_is_single_use_and_expires(store):
    configure_google(store)
    location = start(store)
    finish(store, location, state="indovinato")
    assert (
        not (store.root / "state" / "accounts.json").exists()
        and store.tokens.forms == []
    )
    finish(store, location, error="access_denied")  # consumato dall'errore
    finish(store, location)
    assert store.tokens.forms == []
    location = start(store)
    finish(store, location)
    finish(store, location)  # secondo uso: nessun nuovo scambio
    assert len(store.tokens.forms) == 1
    state = parse_qs(urlsplit(start(store, name="late")).query)["state"][0]
    store.app.flows[state].created -= accounts_mod.FLOW_SECONDS + 1
    finish(store, f"x?state={state}")
    assert len(store.tokens.forms) == 1


def test_callback_without_provider_app_or_code(store):
    assert store.app.start_oauth({"provider": "google", "name": "g1"}) is None
    assert store.app.flows == {} and "Prima configura" in flash_text(store)


@pytest.mark.parametrize("name", ["Bad Name", "../x", "", "a" * 21, "g;1"])
def test_account_name_validated(store, name):
    configure_google(store)
    assert store.app.start_oauth({"provider": "google", "name": name}) is None
    assert store.app.flows == {}


def test_name_clash_with_root_managed_account_refused(store):
    store.raw["accounts"] = {
        "old": {
            "type": "gmail",
            "address": "o@gmail.com",
            "client_id_name": "i",
            "client_secret_name": "s",
            "refresh_token_name": "r",
        }
    }
    store.cfg.write_text(json.dumps(store.raw))
    configure_google(store)
    flash_text(store)
    assert store.app.start_oauth({"provider": "google", "name": "old"}) is None
    assert store.app.flows == {} and "già usato" in flash_text(store)


MS_REPLY = {
    "refresh_token": "MS-REFRESH",
    "id_token": id_token("me@hotmail.it"),
    "scope": "https://graph.microsoft.com/Mail.ReadWrite openid profile email",
}


def test_microsoft_flow_and_scope_rules(store):
    store.app.save_provider({"provider": "microsoft", "client_id": "MS-APP-ID"})
    assert listing(store.root) == ["microsoft-client-id"]
    store.tokens.reply = (200, MS_REPLY)
    location = start(store, provider="microsoft", name="outlook1", tenant="consumers")
    parts = urlsplit(location)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert (
        parts.netloc == "login.microsoftonline.com"
        and parts.path == "/consumers/oauth2/v2.0/authorize"
    )
    assert "Mail.Send" not in q["scope"] and "Mail.ReadWrite" in q["scope"]
    assert q["redirect_uri"] == f"http://localhost:{store.app.port}/oauth/callback"
    finish(store, location)
    assert saved_accounts(store)["outlook1"] == {
        "type": "outlook",
        "address": "me@hotmail.it",
        "refresh_token_name": "outlook1-refresh",
        "tenant": "consumers",
    }
    assert "client_secret" not in store.tokens.forms[0][1]
    for bad_scope in (
        "Mail.ReadWrite Mail.Send openid",
        "https://graph.microsoft.com/Mail.Send.Shared Mail.ReadWrite",
        "openid email",
        "Mail.ReadWrite Files.Read.All",
    ):
        store.tokens.reply = (200, {**MS_REPLY, "scope": bad_scope})
        finish(store, start(store, provider="microsoft", name="outlook2"))
        assert "outlook2" not in saved_accounts(
            store
        ) and "outlook2-refresh" not in listing(store.root)
    for tenant in ("x/y", "../evil", "bad?tenant", "-leading", "a" * 65, " "):
        assert (
            store.app.start_oauth(
                {"provider": "microsoft", "name": "o3", "tenant": tenant}
            )
            is None
        )
        assert "Tenant Microsoft non valido" in flash_text(store)
        assert len(store.app.flows) == 0, tenant


def test_microsoft_entra_tenants_mixed_accounts_and_identity_verification(store):
    store.app.save_provider({"provider": "microsoft", "client_id": "MS-APP-ID"})
    flash_text(store)

    # 1. Personal account (default consumers)
    store.tokens.reply = (200, MS_REPLY)
    loc_personal = start(store, provider="microsoft", name="personal1")
    parts = urlsplit(loc_personal)
    assert parts.netloc == "login.microsoftonline.com"
    assert parts.path == "/consumers/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_personal)

    # 2. Work account (organizations) using Entra preferred_username claim
    org_token = (
        base64.urlsafe_b64encode(
            json.dumps({"preferred_username": "work@company.com"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    org_reply = {
        "refresh_token": "MS-WORK-REFRESH",
        "id_token": f"x.{org_token}.y",
        "scope": "https://graph.microsoft.com/Mail.ReadWrite offline_access openid profile email",
    }
    store.tokens.reply = (200, org_reply)
    loc_org = start(
        store,
        provider="microsoft",
        name="work1",
        address="work@company.com",
        tenant="organizations",
    )
    assert urlsplit(loc_org).path == "/organizations/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_org)

    # 3. Any Microsoft account (common)
    common_reply = {
        "refresh_token": "MS-COMMON-REFRESH",
        "id_token": id_token("user@contoso.org"),
        "scope": "https://graph.microsoft.com/Mail.ReadWrite openid email",
    }
    store.tokens.reply = (200, common_reply)
    loc_common = start(store, provider="microsoft", name="any1", tenant="common")
    assert urlsplit(loc_common).path == "/common/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_common)

    # 4. Custom Entra ID tenant UUID
    tenant_uuid = "9188040d-6c67-4c5b-b112-36a304b66dad"
    store.tokens.reply = (200, {**org_reply, "refresh_token": "MS-UUID-REFRESH"})
    loc_uuid = start(
        store,
        provider="microsoft",
        name="uuid1",
        address="work@company.com",
        tenant=tenant_uuid,
    )
    assert urlsplit(loc_uuid).path == f"/{tenant_uuid}/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_uuid)

    # 5. Custom Entra ID tenant domain
    store.tokens.reply = (200, {**org_reply, "refresh_token": "MS-DOMAIN-REFRESH"})
    loc_dom = start(
        store,
        provider="microsoft",
        name="dom1",
        address="work@company.com",
        tenant="contoso.onmicrosoft.com",
    )
    assert urlsplit(loc_dom).path == "/contoso.onmicrosoft.com/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_dom)

    # Verify all accounts persisted with their respective tenants in accounts.json
    saved = saved_accounts(store)
    assert saved["personal1"]["tenant"] == "consumers"
    assert saved["work1"]["tenant"] == "organizations"
    assert saved["any1"]["tenant"] == "common"
    assert saved["uuid1"]["tenant"] == tenant_uuid
    assert saved["dom1"]["tenant"] == "contoso.onmicrosoft.com"

    # 6. Identity mismatch on Entra ID work account is rejected and nothing saved
    store.tokens.reply = (200, org_reply)
    loc_mismatch = start(
        store,
        provider="microsoft",
        name="mismatch1",
        address="other@company.com",
        tenant="organizations",
    )
    assert "nulla salvato" in finish(store, loc_mismatch)
    assert "mismatch1" not in saved_accounts(store)
    assert "mismatch1-refresh" not in listing(store.root)

    # 7. Default fallback when providers.microsoft omits tenant -> consumers
    del store.raw["providers"]["microsoft"]["tenant"]
    store.cfg.write_text(json.dumps(store.raw))
    loc_default = start(store, provider="microsoft", name="default1")
    assert urlsplit(loc_default).path == "/consumers/oauth2/v2.0/authorize"
    store.app.flows.clear()

    # 8. Default fallback uses providers.microsoft.tenant when configured
    store.raw["providers"]["microsoft"]["tenant"] = "organizations"
    store.cfg.write_text(json.dumps(store.raw))
    loc_cfg_default = start(store, provider="microsoft", name="cfgdef1")
    assert urlsplit(loc_cfg_default).path == "/organizations/oauth2/v2.0/authorize"
    store.app.flows.clear()

    # 9. Reconnect for a work account with missing token reuses saved tenant
    os.unlink(store.root / "secrets" / "work1-refresh")
    store.tokens.reply = (200, {**org_reply, "refresh_token": "MS-WORK-RECONNECTED"})
    loc_reconn = start(
        store,
        provider="microsoft",
        name="work1",
        address="work@company.com",
        tenant="organizations",
    )
    assert urlsplit(loc_reconn).path == "/organizations/oauth2/v2.0/authorize"
    assert "collegata" in finish(store, loc_reconn)
    assert (
        store.root / "secrets" / "work1-refresh"
    ).read_text() == "MS-WORK-RECONNECTED"
    assert saved_accounts(store)["work1"]["tenant"] == "organizations"

    # 10. Removal note covers both personal and organizational Entra ID revocation URLs
    store.app.remove_account({"name": "work1"})
    remove_text = flash_text(store)
    assert "account.microsoft.com/privacy/app-access" in remove_text
    assert "myapplications.microsoft.com" in remove_text


def test_provider_error_leaves_no_files_and_no_provider_text(store):
    configure_google(store)
    store.tokens.reply = (
        400,
        {"error": "invalid_grant", "error_description": "SEGRETO-DEL-PROVIDER"},
    )
    text = finish(store, start(store))
    assert "SEGRETO-DEL-PROVIDER" not in text and "gmail1-refresh" not in listing(
        store.root
    )
    store.tokens.reply = (200, {"scope": G_SCOPE})  # nessun refresh_token
    finish(store, start(store))
    assert "gmail1-refresh" not in listing(store.root)


def test_failure_while_saving_rolls_back_to_previous_state(store, monkeypatch):
    configure_google(store)
    finish(store, start(store))
    before = (store.root / "state" / "accounts.json").read_text()
    store.tokens.reply = (
        200,
        {
            "refresh_token": "NUOVO",
            "scope": G_SCOPE,
            "id_token": id_token("me@gmail.com"),
        },
    )
    real = accounts_mod.write_json_atomic

    def boom(path, data):
        if (
            path.endswith("accounts.json")
            and "gmail1" in data["accounts"]
            and not boom.fired
        ):
            boom.fired = True
            raise OSError("disco pieno")
        return real(path, data)

    boom.fired = False
    monkeypatch.setattr(accounts_mod, "write_json_atomic", boom)
    finish(store, start(store))
    assert (store.root / "state" / "accounts.json").read_text() == before
    assert (
        store.root / "secrets" / "gmail1-refresh"
    ).read_text() == REFRESH  # token vecchio ripristinato


@pytest.mark.parametrize(
    "broken,address,secret,message",
    [
        # accounts.json mai scritto: basta rimettere la credenziale, qualunque cosa faccia quel file
        ({"accounts"}, "me@gmail.com", REFRESH, "nulla è stato cambiato"),
        ({"accounts", "restore"}, "me@gmail.com", None, "è stata tolta"),
        # accounts.json già nuovo e non più ripristinabile
        ({"health", "rollback"}, "altro@gmail.com", None, "è stata tolta"),
        ({"health", "restore"}, "me@gmail.com", None, "è stata tolta"),
        (
            {"accounts", "restore", "remove"},
            "me@gmail.com",
            "NUOVO",
            "può essere di un altro indirizzo",
        ),
    ],
)
def test_second_failure_never_leaves_a_credential_under_another_address(
    store, monkeypatch, broken, address, secret, message
):
    configure_google(store)
    finish(store, start(store))
    store.tokens.reply = (
        200,
        {
            "refresh_token": "NUOVO",
            "scope": G_SCOPE,
            "id_token": id_token("altro@gmail.com"),
        },
    )
    location = start(store)
    write_json, write_secret = accounts_mod.write_json_atomic, accounts_mod.write_secret
    full = OSError("disco pieno")

    def json_writer(path, data):
        new = data["accounts"].get("gmail1", {}).get("address") == "altro@gmail.com"
        if "accounts" in broken or ("rollback" in broken and not new):
            raise full
        return write_json(path, data)

    def secret_writer(folder, name, value):
        if "restore" in broken and value == REFRESH:
            raise full
        return write_secret(folder, name, value)

    def fail(*args, **kwargs):
        raise full

    monkeypatch.setattr(accounts_mod, "write_json_atomic", json_writer)
    monkeypatch.setattr(accounts_mod, "write_secret", secret_writer)
    if "health" in broken:
        monkeypatch.setattr(config, "clear_account_health", fail)
    if "remove" in broken:
        monkeypatch.setattr(accounts_mod, "remove_secret", fail)
    text = finish(store, location)
    assert saved_accounts(store)["gmail1"]["address"] == address
    path = store.root / "secrets" / "gmail1-refresh"
    assert (path.read_text() if path.exists() else None) == secret
    assert message in text
    assert ("Ricollega la casella gmail1" in text) is (secret != REFRESH)


# ------------------------------------------------------------------ PEC
PEC = {
    "name": "pec1",
    "address": "me@pec.it",
    "host": "mail.postecert.it",
    "drafts_folder": "Bozze",
    "password": "FINTA-PASSWORD",
}


def test_pec_added_after_check_and_password_stored_0400(store):
    seen = {}

    def check(item, secrets_dir, probe):
        seen["pw"] = open(os.path.join(secrets_dir, probe)).read()
        return True

    store.app.pec_check = check
    store.app.add_pec(PEC)
    assert seen["pw"] == "FINTA-PASSWORD"
    assert saved_accounts(store)["pec1"] == {
        "type": "pec",
        "address": "me@pec.it",
        "host": "mail.postecert.it",
        "port": 993,
        "drafts_folder": "Bozze",
        "secret_name": "pec1-pec",
    }
    assert listing(store.root) == ["pec1-pec"]
    assert stat.S_IMODE(os.stat(store.root / "secrets" / "pec1-pec").st_mode) == 0o400
    assert "FINTA-PASSWORD" not in flash_text(store)


def mark_as_default(s, name):
    path = s.root / "state" / "accounts.json"
    accounts = saved_accounts(s)
    accounts[name].update(description="Casella di lavoro", default=True)
    path.write_text(json.dumps({"accounts": accounts}))


def test_reconnecting_oauth_account_keeps_description_and_default(store):
    configure_google(store)
    finish(store, start(store, address="me@gmail.com"))
    mark_as_default(store, "gmail1")
    finish(store, start(store, address="me@gmail.com"))
    item = saved_accounts(store)["gmail1"]
    assert (item.get("description"), item.get("default")) == (
        "Casella di lavoro",
        True,
    ), item


def test_adding_pec_account_again_keeps_description_and_default(store):
    store.app.pec_check = lambda item, secrets_dir, probe: True
    store.app.add_pec(PEC)
    mark_as_default(store, "pec1")
    store.app.add_pec({**PEC, "password": "NUOVA-PASSWORD"})
    item = saved_accounts(store)["pec1"]
    assert (item.get("description"), item.get("default")) == (
        "Casella di lavoro",
        True,
    ), item
    assert (store.root / "secrets" / "pec1-pec").read_text() == "NUOVA-PASSWORD"


def test_pec_wrong_login_saves_nothing_and_removes_probe(store):
    store.app.pec_check = lambda *a: False
    store.app.add_pec(PEC)
    assert (
        listing(store.root) == []
        and not (store.root / "state" / "accounts.json").exists()
    )
    assert "non riuscito" in flash_text(store)


@pytest.mark.parametrize(
    "bad",
    [
        {"host": "evil.test"},
        {"drafts_folder": "../x"},
        {"address": "no"},
        {"password": ""},
        {"name": "Bad Name"},
    ],
)
def test_pec_input_validated(store, bad):
    store.app.pec_check = lambda *a: pytest.fail("non deve provare il login")
    store.app.add_pec({**PEC, **bad})
    assert listing(store.root) == []


# ------------------------------------------------------------------ scollega
def test_disconnect_revokes_google_and_deletes_token(store):
    configure_google(store)
    finish(store, start(store))
    store.app.remove_account({"name": "gmail1"})
    assert saved_accounts(store) == {} and "gmail1-refresh" not in listing(store.root)
    path, form = store.tokens.forms[-1]
    assert path == "/revoke" and form == {"token": REFRESH}
    assert "revocato" in flash_text(store) and len(store.reloads) == 2


def test_disconnect_never_touches_root_managed_or_unknown_accounts(store):
    store.raw["accounts"] = {
        "old": {
            "type": "gmail",
            "address": "o@gmail.com",
            "client_id_name": "i",
            "client_secret_name": "s",
            "refresh_token_name": "r",
        }
    }
    store.cfg.write_text(json.dumps(store.raw))
    put(store.root, "r", "x")
    store.app.remove_account({"name": "old"})
    store.app.remove_account({"name": "../r"})
    assert listing(store.root) == ["r"]


def test_nothing_secret_reaches_log_stderr_or_env(store, capsys, caplog):
    before_env = dict(os.environ)
    configure_google(store)
    store.app.pec_check = lambda *a: True
    store.app.add_pec(PEC)
    finish(store, start(store))
    out = capsys.readouterr()
    blob = out.out + out.err + caplog.text
    for secret in (CLIENT_ID, CLIENT_SECRET, REFRESH, "FINTA-PASSWORD", "FINTO-code"):
        assert secret not in blob
    assert dict(os.environ) == before_env


def test_pec_probe_distinguishes_auth_required_and_provider_unavailable(
    store, monkeypatch
):
    class FakeProvider:
        def __init__(self, code):
            self.code = code

        def probe(self):
            raise GatewayError(self.code, "PROVIDER-SECRET-DETAIL")

    monkeypatch.setattr(
        config, "build_account", lambda *a, **k: FakeProvider("AUTH_REQUIRED")
    )
    store.app.add_pec(PEC)
    msg_auth = flash_text(store)
    assert (
        "credenziali non valide" in msg_auth
        and "PROVIDER-SECRET-DETAIL" not in msg_auth
    )
    assert listing(store.root) == []

    monkeypatch.setattr(
        config, "build_account", lambda *a, **k: FakeProvider("PROVIDER_UNAVAILABLE")
    )
    store.app.add_pec(PEC)
    msg_net = flash_text(store)
    assert (
        "server IMAP non raggiungibile" in msg_net
        and "PROVIDER-SECRET-DETAIL" not in msg_net
    )
    assert listing(store.root) == []


def test_appapi_callback_truthful_status_codes_and_stylesheet(env, token_server):
    import http.client

    from mailgw import appapi

    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    account_store = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        google_kwargs=dict(
            url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True
        ),
    )

    class DummyHistory:
        def __init__(self):
            self.entries = []

        def add(self, *a):
            self.entries.append(a)

    class DummyGate:
        def __init__(self):
            self.history = DummyHistory()
            self.dropped = []

        def drop_account(self, name):
            self.dropped.append(name)

        def bump(self):
            pass

    api = appapi.AppApi(DummyGate(), accounts=account_store)

    def start_flow(name):
        res = api._oauth_start(
            {"provider": "google", "name": name, "address": "me@gmail.com"}
        )
        assert res["ok"] and "auth_url" in res
        return res["auth_url"]

    def get(cb_port, path, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", cb_port, timeout=5)
        conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{cb_port}"})
        resp = conn.getresponse()
        out = (resp.status, dict(resp.getheaders()), resp.read().decode())
        conn.close()
        return out

    def assert_styled_status(text):
        assert (
            "<!doctype html>" in text and "/style.css" in text and "status-card" in text
        )

    # Failed OAuth (missing verified email in id_token) -> HTTP 400 with failure copy & /style.css
    token_server.reply = (
        200,
        {"refresh_token": REFRESH, "scope": G_SCOPE, "id_token": "x.e30.y"},
    )
    url_fail = start_flow("g_fail")
    redirect_fail = urlsplit(parse_qs(urlsplit(url_fail).query)["redirect_uri"][0])
    state_fail = parse_qs(urlsplit(url_fail).query)["state"][0]

    css_status, css_headers, css_body = get(redirect_fail.port, "/style.css")
    assert (
        css_status == 200
        and "text/css" in css_headers["Content-Type"]
        and ".status-card" in css_body
    )

    status, headers, body = get(
        redirect_fail.port, f"/oauth/callback?state={state_fail}&code=x"
    )
    assert status == 400
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'"
    assert_styled_status(body)
    assert "<div role='alert' aria-live='assertive'>" in body
    assert "Collegamento non riuscito: torna all&#x27;app per i dettagli." in body
    assert "Fatto" not in body
    assert not (root / "secrets" / "g_fail-refresh").exists()

    # Successful OAuth -> HTTP 200 with success copy & /style.css
    token_server.reply = (
        200,
        {
            "refresh_token": REFRESH,
            "scope": G_SCOPE,
            "id_token": id_token("me@gmail.com"),
        },
    )
    url_ok = start_flow("g_ok")
    redirect_ok = urlsplit(parse_qs(urlsplit(url_ok).query)["redirect_uri"][0])
    state_ok = parse_qs(urlsplit(url_ok).query)["state"][0]
    status, headers, body = get(
        redirect_ok.port, f"/oauth/callback?state={state_ok}&code=x"
    )
    assert status == 200
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'"
    assert_styled_status(body)
    assert "<div role='status' aria-live='polite'>" in body
    assert "Casella collegata: torna all&#x27;app." in body
    assert (root / "secrets" / "g_ok-refresh").read_text() == REFRESH


def test_appapi_oauth_start_tenant_signature_validation_and_account_list(
    env, token_server
):
    import subprocess

    from mailgw import appapi

    root, cfg, _raw = env
    put(root, "microsoft-client-id", "MS-APP-ID")
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    account_store = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        microsoft_kwargs=dict(
            url=f"http://127.0.0.1:{port}/m", hosts=hosts, loopback=True
        ),
    )

    # Generate ephemeral P-256 keys via openssl for real signature verification
    key_dir = root / "keys"
    key_dir.mkdir()

    def gen_key(name):
        priv = str(key_dir / f"{name}.key")
        subprocess.run(
            [
                "/usr/bin/openssl",
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                priv,
            ],
            check=True,
            capture_output=True,
        )
        pub = subprocess.run(
            ["/usr/bin/openssl", "ec", "-in", priv, "-pubout"],
            check=True,
            capture_output=True,
        ).stdout
        return priv, pub

    app_priv, app_pub = gen_key("approval")
    _ch_priv, ch_pub = gen_key("channel")

    def sign(priv, message: bytes) -> str:
        sig = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", priv],
            input=message,
            check=True,
            capture_output=True,
        ).stdout
        return base64.b64encode(sig).decode()

    service = MailService({})
    gate = gatemod.Gate(
        service,
        load_keys=lambda: (app_pub, ch_pub),
        history=History(str(root / "state" / "history.sqlite3")),
        state_dir=str(root / "state"),
    )
    api = appapi.AppApi(gate, accounts=account_store)

    def signed_admin(op, args_dict, *, override_args_text=None):
        challenge = gate.new_challenge()
        args_text = json.dumps(args_dict, sort_keys=True)
        digest = hashlib.sha256(args_text.encode("utf-8")).hexdigest()
        msg = f"mailgw-admin-v1\n{op}\n{digest}\n{challenge}\n".encode()
        return api.handle(
            op,
            {
                "args": override_args_text
                if override_args_text is not None
                else args_text,
                "challenge": challenge,
                "signature": sign(app_priv, msg),
            },
        )

    # 1. Signed app_oauth_start with explicit tenant ("organizations") succeeds
    res = signed_admin(
        "app_oauth_start",
        {
            "provider": "microsoft",
            "name": "work1",
            "address": "work@company.com",
            "tenant": "organizations",
        },
    )
    assert (
        res["ok"]
        and urlsplit(res["auth_url"]).path == "/organizations/oauth2/v2.0/authorize"
    )

    # Complete callback and verify account + tenant persisted
    org_token = (
        base64.urlsafe_b64encode(
            json.dumps({"preferred_username": "work@company.com"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    token_server.reply = (
        200,
        {
            "refresh_token": "MS-WORK-RT",
            "id_token": f"x.{org_token}.y",
            "scope": "https://graph.microsoft.com/Mail.ReadWrite offline_access openid profile email",
        },
    )
    q = parse_qs(urlsplit(res["auth_url"]).query)
    known, ok = api.finish_callback({"state": q["state"][0], "code": "FINTO-code"})
    assert known and ok

    # 2. Tampering with tenant after signing fails with BAD_SIGNATURE
    tampered_args = json.dumps(
        {
            "provider": "microsoft",
            "name": "work2",
            "address": "work@company.com",
            "tenant": "evil.tenant.example",
        },
        sort_keys=True,
    )
    with pytest.raises(GatewayError) as exc_info:
        signed_admin(
            "app_oauth_start",
            {
                "provider": "microsoft",
                "name": "work2",
                "address": "work@company.com",
                "tenant": "organizations",
            },
            override_args_text=tampered_args,
        )
    assert exc_info.value.code == "BAD_SIGNATURE"

    # 3. Unknown key in app_oauth_start is rejected with INVALID_ARGUMENT
    with pytest.raises(GatewayError) as exc_info:
        signed_admin(
            "app_oauth_start",
            {
                "provider": "microsoft",
                "name": "work2",
                "address": "work@company.com",
                "tenant": "organizations",
                "unknown": "x",
            },
        )
    assert exc_info.value.code == "INVALID_ARGUMENT"

    # 4. Omitting tenant defaults to provider config or consumers
    res_default = signed_admin(
        "app_oauth_start",
        {
            "provider": "microsoft",
            "name": "pers1",
            "address": "me@hotmail.it",
        },
    )
    assert (
        res_default["ok"]
        and urlsplit(res_default["auth_url"]).path == "/consumers/oauth2/v2.0/authorize"
    )
    account_store.flows.clear()

    # 5. Invalid tenant format returns ok=False and creates no flow
    res_bad = signed_admin(
        "app_oauth_start",
        {
            "provider": "microsoft",
            "name": "bad1",
            "address": "work@company.com",
            "tenant": "../bad",
        },
    )
    assert not res_bad["ok"] and "auth_url" not in res_bad and not account_store.flows

    # 6. _account_list returns saved tenant for Outlook accounts (and omits for Gmail)
    write_accounts(
        root,
        {
            "accounts": {
                "g1": {
                    "type": "gmail",
                    "address": "a@gmail.com",
                    "refresh_token_name": "g1-refresh",
                },
                "work1": {
                    "type": "outlook",
                    "address": "work@company.com",
                    "refresh_token_name": "work1-refresh",
                    "tenant": "organizations",
                },
                "legacy_o": {
                    "type": "outlook",
                    "address": "old@outlook.com",
                    "refresh_token_name": "legacy_o-refresh",
                },
            }
        },
    )
    listed = {a["name"]: a for a in api._account_list()["accounts"]}
    assert "tenant" not in listed["g1"]
    assert listed["work1"]["tenant"] == "organizations"
    assert listed["legacy_o"]["tenant"] == "consumers"


def _get_css_timed(port: int, timeout: float = 5.0) -> tuple[int, float]:
    import http.client
    import time

    t0 = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", "/style.css", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        resp.read()
        return resp.status, time.monotonic() - t0
    finally:
        conn.close()


def test_appapi_server_not_blocked_by_idle_socket_or_slow_callback(env):
    import http.client
    import socket
    import time

    from mailgw import appapi

    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)

    exchange_started = threading.Event()

    class SlowTokenHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            exchange_started.set()
            time.sleep(1.5)
            data = json.dumps(
                {
                    "refresh_token": REFRESH,
                    "scope": G_SCOPE,
                    "id_token": id_token("me@gmail.com"),
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    tok = TokenServer(("127.0.0.1", 0), SlowTokenHandler)
    threading.Thread(target=tok.serve_forever, daemon=True).start()
    tok_port = tok.server_address[1]
    hosts = frozenset({("127.0.0.1", tok_port)})

    class DummyHistory:
        def add(self, *a):
            pass

    class DummyGate:
        def __init__(self):
            self.history = DummyHistory()

        def drop_account(self, name):
            pass

        def bump(self):
            pass

    account_store = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        google_kwargs=dict(
            url=f"http://127.0.0.1:{tok_port}/g", hosts=hosts, loopback=True
        ),
    )
    api = appapi.AppApi(DummyGate(), accounts=account_store)

    try:
        res = api._oauth_start(
            {"provider": "google", "name": "g_slow", "address": "me@gmail.com"}
        )
        assert res["ok"] and "auth_url" in res
        q = parse_qs(urlsplit(res["auth_url"]).query)
        cb_port = urlsplit(q["redirect_uri"][0]).port
        state = q["state"][0]

        # 1. Idle socket does not block GET /style.css
        idle = socket.create_connection(("127.0.0.1", cb_port))
        try:
            time.sleep(0.05)
            status, elapsed = _get_css_timed(cb_port)
            assert status == 200
            assert elapsed < 0.25, (
                f"appapi._Server GET /style.css stalled {elapsed:.3f}s behind idle socket"
            )
        finally:
            idle.close()

        # 2. Slow GET /oauth/callback (1.5s) does not block GET /style.css and does not close prematurely
        cb_result = []

        def call_cb():
            conn = http.client.HTTPConnection("127.0.0.1", cb_port, timeout=5)
            try:
                conn.request(
                    "GET",
                    f"/oauth/callback?state={state}&code=x",
                    headers={"Host": f"127.0.0.1:{cb_port}"},
                )
                resp = conn.getresponse()
                cb_result.append((resp.status, resp.read().decode()))
            finally:
                conn.close()

        cb_thread = threading.Thread(target=call_cb)
        cb_thread.start()
        assert exchange_started.wait(timeout=5)
        # app.flows is already popped during token exchange, yet _Server stays open and serves /style.css fast
        with api._admin:
            assert state not in account_store.flows
        status, elapsed = _get_css_timed(cb_port)
        assert status == 200
        assert elapsed < 0.25, (
            f"appapi._Server GET /style.css stalled {elapsed:.3f}s behind slow callback"
        )

        cb_thread.join(timeout=5)
        assert cb_result and cb_result[0][0] == 200
        assert "Casella collegata" in cb_result[0][1]

        # 3. Stylesheet request immediately after callback finishes still succeeds
        status, elapsed = _get_css_timed(cb_port)
        assert status == 200 and elapsed < 0.25

        # 4. Listener closes cleanly after css_served
        deadline = time.monotonic() + 2.0
        while api._listener is not None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert api._listener is None
    finally:
        tok.shutdown()
        tok.server_close()


def test_appapi_server_bounded_workers_rejects_excess_without_stalling():
    import http.client
    import socket
    import time

    from mailgw import appapi

    server = appapi._Server(("127.0.0.1", 0), appapi._Callback, max_workers=2)
    server.timeout = 0.25
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            server.handle_request()
        server.server_close()

    srv_thread = threading.Thread(target=serve, daemon=True)
    srv_thread.start()
    port = server.server_address[1]

    idle_sockets = []
    try:
        for _ in range(2):
            idle_sockets.append(socket.create_connection(("127.0.0.1", port)))
        time.sleep(0.05)

        t0 = time.monotonic()
        with pytest.raises((http.client.HTTPException, OSError)):
            _get_css_timed(port, timeout=2.0)
        assert time.monotonic() - t0 < 0.5

        for s in idle_sockets:
            s.close()
        idle_sockets.clear()

        deadline = time.monotonic() + 2.0
        recovered = False
        while time.monotonic() < deadline:
            try:
                status, _ = _get_css_timed(port, timeout=1.0)
                if status == 200:
                    recovered = True
                    break
            except (http.client.HTTPException, OSError):
                time.sleep(0.02)
        assert recovered
    finally:
        for s in idle_sockets:
            s.close()
        stop.set()
        srv_thread.join(timeout=5)


def _contrast_ratio(hex_a: str, hex_b: str) -> float:
    def lum(h: str) -> float:
        h = h.lstrip("#")
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))
        lin = [
            c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
            for c in (r, g, b)
        ]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    la, lb = lum(hex_a), lum(hex_b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def test_oauth_status_stylesheet_wcag_contrast(env, token_server):
    import http.client

    from mailgw import appapi

    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    store = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        google_kwargs=dict(
            url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True
        ),
    )
    api = appapi.AppApi(
        gatemod.Gate(
            MailService({}), lambda: {}, History(None), state_dir=str(root / "state")
        ),
        store,
    )

    res = api._oauth_start(
        {"provider": "google", "name": "g_css", "address": "me@gmail.com"}
    )
    assert res["ok"] and "auth_url" in res
    redirect = urlsplit(parse_qs(urlsplit(res["auth_url"]).query)["redirect_uri"][0])

    try:
        conn = http.client.HTTPConnection("127.0.0.1", redirect.port, timeout=5)
        conn.request(
            "GET", "/style.css", headers={"Host": f"127.0.0.1:{redirect.port}"}
        )
        resp = conn.getresponse()
        css = resp.read().decode()
        headers = dict(resp.getheaders())
        conn.close()
    finally:
        store.flows.clear()
    assert resp.status == 200 and headers["Content-Type"].startswith("text/css")

    def rule_body(selector: str) -> str:
        match = re.search(r"(?:^|\n|\}\s*)" + re.escape(selector) + r"\{([^}]*)\}", css)
        assert match is not None, f"missing CSS rule for {selector}"
        return match.group(1)

    def prop_hex(body: str, prop: str) -> str:
        match = re.search(
            r"(?:^|;)\s*" + re.escape(prop) + r":[^;]*(#[0-9a-fA-F]{3,6})", body
        )
        assert match is not None, f"missing hex color for {prop} in {body!r}"
        return match.group(1)

    card_bg = prop_hex(rule_body(".status-card"), "background")
    body_bg = prop_hex(rule_body("body"), "background")
    body_fg = prop_hex(rule_body("body"), "color")
    assert _contrast_ratio(body_fg, body_bg) >= 4.5
    assert _contrast_ratio(body_fg, card_bg) >= 4.5

    # Status text (.ok, .err, .status-card .hint) on white card background: >= 4.5:1 (WCAG 2.2 SC 1.4.3)
    ok_fg = prop_hex(rule_body(".ok"), "color")
    err_fg = prop_hex(rule_body(".err"), "color")
    hint_fg = prop_hex(rule_body(".status-card .hint"), "color")
    assert _contrast_ratio(ok_fg, card_bg) >= 4.5
    assert _contrast_ratio(err_fg, card_bg) >= 4.5
    assert _contrast_ratio(hint_fg, card_bg) >= 4.5

    # Status card top borders: >= 3.0:1 (WCAG 2.2 SC 1.4.11) and matching ok accent
    ok_border = prop_hex(rule_body(".status-card.ok"), "border-top")
    err_border = prop_hex(rule_body(".status-card.err"), "border-top")
    assert ok_border == ok_fg
    assert _contrast_ratio(ok_border, card_bg) >= 3.0
    assert _contrast_ratio(err_border, card_bg) >= 3.0
    assert err_border == "#d70015"


def test_oauth_extend_adds_time_preserves_pkce_caps_at_ten_and_isolates_concurrent_flows(
    store,
):
    mono = [1000.0]
    wall = [1_700_000_000.0]
    store.app.clock = lambda: mono[0]
    store.app.wall_clock = lambda: wall[0]
    configure_google(store)
    flash_text(store)

    # Start two concurrent flows; extend only flow A
    loc_a = start(store, name="gmaila", address="me@gmail.com")
    loc_b = start(store, name="gmailb", address="me@gmail.com")
    q_a = {k: v[0] for k, v in parse_qs(urlsplit(loc_a).query).items()}
    state_a = q_a["state"]
    parse_qs(urlsplit(loc_b).query)["state"][0]
    orig_verifier_a = store.app.flows[state_a].verifier

    active = {f["name"]: f for f in store.app.active_flows()}
    assert set(active) == {"gmaila", "gmailb"}
    flow_a = active["gmaila"]
    flow_b = active["gmailb"]
    assert set(flow_a) == {
        "flow_id",
        "provider",
        "name",
        "address",
        "expires_epoch",
        "extensions_remaining",
    }
    assert flow_a["extensions_remaining"] == accounts_mod.MAX_FLOW_EXTENSIONS == 10
    assert flow_a["expires_epoch"] == 1_700_000_000 + accounts_mod.FLOW_SECONDS
    assert "state" not in flow_a and "verifier" not in flow_a
    assert flow_a["flow_id"] != state_a and flow_a["flow_id"] != orig_verifier_a

    # Extend flow A once
    ext = store.app.extend_oauth(flow_a["flow_id"])
    assert ext == {
        "flow_id": flow_a["flow_id"],
        "expires_epoch": 1_700_000_000 + 2 * accounts_mod.FLOW_SECONDS,
        "extensions_remaining": 9,
    }
    assert store.app.flows[state_a].verifier == orig_verifier_a

    # Advance past original 300s window: flow B expires, flow A survives and finishes with same PKCE verifier
    mono[0] += accounts_mod.FLOW_SECONDS + 10
    wall[0] += accounts_mod.FLOW_SECONDS + 10
    with pytest.raises(GatewayError) as exc_b:
        store.app.extend_oauth(flow_b["flow_id"])
    assert exc_b.value.code == "UNKNOWN_REQUEST"
    assert [f["name"] for f in store.app.active_flows()] == ["gmaila"]
    assert "collegata" in finish(store, loc_a)
    _, form = store.tokens.forms[-1]
    assert form["code_verifier"] == orig_verifier_a
    assert hashed(form["code_verifier"]) == q_a["code_challenge"]

    # Enforce MAX_FLOW_EXTENSIONS cap at 10
    loc_cap = start(store, name="gmailcap", address="me@gmail.com")
    flow_cap = store.app.active_flows()[0]
    for idx in range(1, accounts_mod.MAX_FLOW_EXTENSIONS + 1):
        res = store.app.extend_oauth(flow_cap["flow_id"])
        assert res["extensions_remaining"] == accounts_mod.MAX_FLOW_EXTENSIONS - idx
    with pytest.raises(GatewayError) as exc_cap:
        store.app.extend_oauth(flow_cap["flow_id"])
    assert exc_cap.value.code == "LIMIT_EXCEEDED"

    # Expired flow cannot be extended or finished
    mono[0] += (accounts_mod.MAX_FLOW_EXTENSIONS + 2) * accounts_mod.FLOW_SECONDS
    wall[0] += (accounts_mod.MAX_FLOW_EXTENSIONS + 2) * accounts_mod.FLOW_SECONDS
    with pytest.raises(GatewayError) as exc_exp:
        store.app.extend_oauth(flow_cap["flow_id"])
    assert exc_exp.value.code == "UNKNOWN_REQUEST"
    assert store.app.active_flows() == []
    assert "scaduto" in finish(store, loc_cap).lower()


def test_account_store_and_appapi_field_errors_and_backward_compat(env, token_server):
    from mailgw import appapi

    root, cfg, _ = env
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    probe_result = ["AUTH_REQUIRED"]
    store = accounts_mod.AccountStore(
        str(cfg),
        root_check=lambda p: None,
        reload_service=lambda d: True,
        google_kwargs=dict(
            url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True
        ),
        microsoft_kwargs=dict(
            url=f"http://127.0.0.1:{port}/m", hosts=hosts, loopback=True
        ),
        pec_check=lambda item, sdir, probe: probe_result[0],
    )
    api = appapi.AppApi(
        gatemod.Gate(
            MailService({}), lambda: {}, History(None), state_dir=str(root / "state")
        ),
        store,
    )

    # save_provider: invalid client_id, invalid client_secret, and unconfirmed replace
    res = api._provider_save(
        {"provider": "google", "client_id": "bad id", "client_secret": CLIENT_SECRET}
    )
    assert res["ok"] is False
    assert res["messages"] and "client_id" in res["field_errors"]
    assert CLIENT_SECRET not in json.dumps(res)

    res = api._provider_save(
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": "bad secret"}
    )
    assert res["ok"] is False
    assert "client_secret" in res["field_errors"]
    assert "bad secret" not in json.dumps(res)

    ok_save = api._provider_save(
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    )
    assert ok_save["ok"] is True
    assert ok_save["messages"]
    assert "field_errors" not in ok_save

    res = api._provider_save(
        {"provider": "google", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    )
    assert res["ok"] is False
    assert "replace" in res["field_errors"]
    assert CLIENT_SECRET not in json.dumps(res)

    # start_oauth: invalid name, invalid address, duplicate name, invalid tenant
    ok_ms = api._provider_save({"provider": "microsoft", "client_id": CLIENT_ID})
    assert ok_ms["ok"] is True and "field_errors" not in ok_ms

    res = api._oauth_start(
        {"provider": "google", "name": "Bad Name!", "address": "me@gmail.com"}
    )
    assert res["ok"] is False and "name" in res["field_errors"]

    res = api._oauth_start(
        {"provider": "google", "name": "gmail1", "address": "not-an-email"}
    )
    assert res["ok"] is False and "address" in res["field_errors"]

    res = api._oauth_start(
        {
            "provider": "microsoft",
            "name": "ms1",
            "address": "me@corp.test",
            "tenant": "bad/tenant",
        }
    )
    assert res["ok"] is False and "tenant" in res["field_errors"]

    # add_pec: invalid name, invalid address, invalid host, invalid drafts_folder, invalid password, probe failures
    base_pec = {
        "name": "pec1",
        "address": "me@pec.it",
        "host": "mail.postecert.it",
        "drafts_folder": "Bozze",
        "password": "segreto-pec-non-trapela",
    }
    res = api._pec_add({**base_pec, "name": "BAD"})
    assert res["ok"] is False and "name" in res["field_errors"]

    res = api._pec_add({**base_pec, "address": "non-valida"})
    assert res["ok"] is False and "address" in res["field_errors"]

    res = api._pec_add({**base_pec, "host": "evil.example"})
    assert res["ok"] is False and "host" in res["field_errors"]

    res = api._pec_add({**base_pec, "drafts_folder": "Altro"})
    assert res["ok"] is False and "drafts_folder" in res["field_errors"]

    res = api._pec_add({**base_pec, "password": "bad\npassword"})
    assert res["ok"] is False and "password" in res["field_errors"]
    assert "bad\npassword" not in json.dumps(res)

    probe_result[0] = "AUTH_REQUIRED"
    res = api._pec_add(base_pec)
    assert res["ok"] is False and "password" in res["field_errors"]
    assert base_pec["password"] not in json.dumps(res)

    probe_result[0] = "PROVIDER_UNAVAILABLE"
    res = api._pec_add(base_pec)
    assert res["ok"] is False and "host" in res["field_errors"]

    # Backward compatibility: direct AccountStore.say keeps 2-tuple flash entries and records field_errors
    store.flash.clear()
    store.field_errors.clear()
    store.say("Errore di prova", "err", field="name")
    assert store.flash == [("err", "Errore di prova")]
    assert store.field_errors == {"name": "Errore di prova"}
