"""Setup UI e configurazione per provider. Endpoint finti su 127.0.0.1, nessun segreto reale."""
import base64
import http.client
import json
import os
import re
import socket
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from mailgw import config, consent, setup_ui
from mailgw.errors import ConfigError
from mailgw.providers import gmail
from mailgw.service import ALL_TOOLS, MailService

CLIENT_ID, CLIENT_SECRET, REFRESH = "FINTO-client-id", "FINTO-client-secret", "FINTO-refresh-token"
G_SCOPE = " ".join(consent.GOOGLE_SCOPES + ("openid", "email"))


def id_token(email, **extra):
    body = base64.urlsafe_b64encode(json.dumps({"email": email, **extra}).encode()).decode().rstrip("=")
    return f"x.{body}.y"


class TokenServer(ThreadingHTTPServer):
    daemon_threads = True


class _Token(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.forms.append((self.path, {k: v[0] for k, v in parse_qs(body.decode()).items()}))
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
    server.reply = (200, {"refresh_token": REFRESH, "scope": G_SCOPE, "id_token": id_token("me@gmail.com")})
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
    raw = {"socket_path": "/x/s", "allowed_uids": [501], "secrets_dir": str(tmp_path / "secrets"),
           "accounts_file": str(tmp_path / "state" / "accounts.json"), "accounts": {},
           "providers": {"google": {"client_id_name": "google-client-id",
                                    "client_secret_name": "google-client-secret"},
                         "microsoft": {"client_id_name": "microsoft-client-id", "tenant": "consumers"}}}
    cfg = tmp_path / "etc" / "config.json"
    cfg.write_text(json.dumps(raw))
    return tmp_path, cfg, raw


def put(root, name, value):
    path = root / "secrets" / name
    path.write_text(value)
    os.chmod(path, 0o400)


def listing(root):
    return sorted(p.name for p in (root / "secrets").iterdir())


class Browser:
    def __init__(self, app, server):
        self.app, self.port, self.flashes = app, app.port, ""

    def req(self, method, path, body=None, headers=None, host=None, origin="auto", csrf=True):
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if method == "POST":
            h["Content-Type"] = "application/x-www-form-urlencoded"
            if origin == "auto":
                h["Origin"] = f"http://127.0.0.1:{self.port}"
            elif origin:
                h["Origin"] = origin
            data = dict(body or {})
            if csrf is True:
                data["csrf"] = self.app.csrf
            elif csrf:
                data["csrf"] = csrf
            body = urlencode(data, doseq=True)
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        text = r.read().decode()
        out = (r.status, dict(r.getheaders()), text)
        conn.close()
        return out

    def login(self):
        status, headers, text = self.req("GET", f"/?token={self.app.token}")
        assert status == 200 and "Set-Cookie" not in headers and self.app.csrf in text
        return self

    def post(self, path, body=None, **kw):
        out = self.req("POST", path, body, **kw)
        self.flashes += "".join(re.findall(r"<div class='flash[^']*'>.*?</div>", out[2]))
        return out

    def page(self):
        status, _, text = self.post("/refresh")
        assert status == 200
        text, self.flashes = self.flashes + text, ""
        return text


@pytest.fixture
def ui(env, token_server):
    root, cfg, raw = env
    reloads = []
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    app = setup_ui.SetupApp(
        str(cfg), root_check=lambda p: None, reload_service=lambda d: reloads.append(d) or True,
        google_kwargs=dict(url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True),
        microsoft_kwargs=dict(url=f"http://127.0.0.1:{port}/m", hosts=hosts, loopback=True),
        revoke_kwargs=dict(url=f"http://127.0.0.1:{port}/revoke", hosts=hosts, loopback=True))
    server = setup_ui.SetupServer(app)
    thread = threading.Thread(target=server.run)
    thread.start()

    class UI:
        pass

    u = UI()
    u.app, u.root, u.cfg, u.raw, u.tokens, u.reloads = app, root, cfg, raw, token_server, reloads
    u.b = Browser(app, server)
    yield u
    app.done = True
    thread.join(timeout=5)


def start(u, provider="google", name="gmail1", address="", **extra):
    status, headers, _ = u.b.post("/account/oauth-start", {"provider": provider, "name": name,
                                                           "address": address, **extra})
    assert status == 303
    return headers["Location"]


def finish(u, location, **override):
    q = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    q.update({"code": "FINTO-code", **override})
    return u.b.req("GET", "/oauth/callback?" + urlencode(q), host=f"localhost:{u.app.port}")


def accounts(u):
    return json.loads((u.root / "state" / "accounts.json").read_text())["accounts"]


# ------------------------------------------------------------------ config per provider
def build(raw, extra=None, settings=None):
    return config.build(raw, extra, settings)


def test_accounts_share_provider_app_and_only_need_refresh(env):
    root, _, raw = env
    cfg = build(raw, {"a": {"type": "gmail", "address": "a@gmail.com", "refresh_token_name": "a-refresh"},
                      "b": {"type": "gmail", "address": "b@gmail.com", "refresh_token_name": "b-refresh"}})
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
    cfg = build(raw, {"o": {"type": "outlook", "address": "o@hotmail.it", "refresh_token_name": "o-refresh"},
                      "w": {"type": "outlook", "address": "w@corp.it", "refresh_token_name": "w-refresh",
                            "tenant": "organizations"}})
    assert cfg.accounts["o"]._http._token.__self__._path == "/consumers/oauth2/v2.0/token"
    assert cfg.accounts["w"]._http._token.__self__._path == "/organizations/oauth2/v2.0/token"
    assert cfg.accounts["o"]._http._token.__self__._client_secret is None


def test_missing_provider_is_a_config_error(env):
    _, _, raw = env
    raw = {**raw, "providers": {}}
    with pytest.raises(ConfigError):
        build(raw, {"a": {"type": "gmail", "address": "a@gmail.com", "refresh_token_name": "a-refresh"}})


def test_legacy_per_account_form_still_works(env):
    _, _, raw = env
    cfg = build({**raw, "accounts": {"old": {
        "type": "gmail", "address": "o@gmail.com", "client_id_name": "old-id",
        "client_secret_name": "old-secret", "refresh_token_name": "old-refresh"}}})
    assert "old" in cfg.accounts


def write_accounts(root, data, mode=0o600):
    path = root / "state" / "accounts.json"
    path.write_text(json.dumps(data))
    os.chmod(path, mode)
    return str(path)


GOOD = {"type": "gmail", "address": "a@gmail.com", "refresh_token_name": "a-refresh"}


@pytest.mark.parametrize("item", [
    {**GOOD, "client_id_name": "gmail1-refresh"},          # le app non si scelgono dal file di stato
    {**GOOD, "token_url": "https://evil.test/token"},
    {**GOOD, "extra": 1}, {"type": "gmail", "address": "a@gmail.com"},
    {"type": "pec", "address": "a@pec.it", "host": "evil.test", "port": 993,
     "drafts_folder": "Bozze", "secret_name": "p-pec"},
    {"type": "pec", "address": "a@pec.it", "host": "mail.postecert.it", "port": 143,
     "drafts_folder": "Bozze", "secret_name": "p-pec"},
    {"type": "pec", "address": "a@pec.it", "host": "mail.postecert.it", "port": 993,
     "drafts_folder": "Altro", "secret_name": "p-pec"},
    {"type": "sms", "address": "a@b.it"}])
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
    assert config.load_accounts_file(path) == {}        # assente = nessuna casella


def test_duplicate_name_between_root_and_state_is_refused(env):
    _, _, raw = env
    raw = {**raw, "accounts": {"a": {"type": "gmail", "address": "x@gmail.com",
                                     "client_id_name": "i", "client_secret_name": "s",
                                     "refresh_token_name": "r"}}}
    with pytest.raises(ConfigError):
        build(raw, {"a": GOOD})


def test_load_merges_state_and_checks_secrets_dir(env, monkeypatch):
    root, cfg, raw = env
    write_accounts(root, {"accounts": {"a": GOOD}})
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    assert set(config.load(str(cfg)).accounts) == {"a"}
    os.chmod(root / "secrets", 0o755)
    with pytest.raises(ConfigError):
        config.load(str(cfg))


def test_tools_ceiling_from_root_and_choice_from_ui(env):
    root, _, raw = env
    ceiling = frozenset({"list_accounts", "search_messages", "read_message"})
    cfg = build({**raw, "enabled_tools": sorted(ceiling)}, settings={"enabled_tools": ["list_accounts", "create_draft"]})
    assert cfg.enabled_tools == {"list_accounts"}                 # create_draft: oltre il tetto di root
    assert cfg.tools_ceiling == ceiling
    assert build(raw).enabled_tools == frozenset(ALL_TOOLS)
    assert build(raw, settings={"enabled_tools": []}).enabled_tools == frozenset()
    with pytest.raises(ConfigError):
        build(raw, settings={"enabled_tools": ["nope"]})
    path = root / "state" / "settings.json"
    path.write_text('{"enabled_tools": [], "x": 1}')
    os.chmod(path, 0o600)
    with pytest.raises(ConfigError):
        config.load_settings(str(root / "state" / "accounts.json"))


def test_sighup_reload_all_swaps_accounts_and_keeps_old_on_failure(env):
    from mailgw.__main__ import reload_all
    _, _, raw = env
    service = MailService({}, enabled_tools=["read_message"])
    new = build(raw, {"a": GOOD}, settings={"enabled_tools": ["list_accounts"]})
    assert reload_all(service, lambda: new) is True
    assert service.has_account("a")
    assert service.dispatch("get_capabilities", {}) == {"enabled_tools": ["list_accounts"]}

    def broken():
        raise ConfigError("no")
    assert reload_all(service, broken) is False
    assert service.has_account("a")
    assert service.dispatch("get_capabilities", {}) == {"enabled_tools": ["list_accounts"]}
    assert reload_all(service, lambda: build(raw)) is True and not service.has_account("a")


# ------------------------------------------------------------------ Setup UI: accesso
def test_one_time_token_and_no_ambient_credential(ui):
    app, b = ui.app, ui.b
    assert b.req("GET", "/")[0] == 403
    assert b.req("GET", "/?token=sbagliato")[0] == 403
    assert b.req("GET", "/?token=%C3%A8")[0] == 403
    assert b.post("/refresh")[0] == 403                          # prima dell'apertura: niente
    b.login()
    assert b.req("GET", f"/?token={app.token}")[0] == 403        # monouso
    status, _, text = b.req("GET", "/")                          # un GET non restituisce mai la chiave
    assert status == 403 and app.csrf not in text
    assert b.req("GET", "/", headers={"Cookie": f"sid={app.csrf}"})[0] == 403


def test_unauthenticated_requests_neither_keep_alive_nor_shut_down_nor_warn(ui):
    ui.b.login()
    before = ui.app.last_activity
    for _ in range(30):
        ui.b.req("GET", "/?token=no")
        ui.b.req("GET", "/oauth/callback?state=inventato&code=x")
        ui.b.post("/tools/save", csrf="no")
    assert not ui.app.done and ui.app.last_activity == before and ui.app.flash == []


def test_host_header_is_checked_against_dns_rebinding(ui):
    ui.b.login()
    for host in ("evil.test", f"evil.test:{ui.app.port}", "127.0.0.1", f"127.0.0.1:{ui.app.port + 1}"):
        assert ui.b.req("GET", "/", host=host)[0] == 421
        assert ui.b.req("GET", f"/?token={ui.app.token}", host=host)[0] == 421
    assert ui.b.post("/refresh", host=f"localhost:{ui.app.port}")[0] == 200


def test_post_needs_session_origin_csrf_and_form_content_type(ui):
    ui.b.login()
    body = {"name": "x"}
    assert ui.b.post("/tools/save", {}, origin="http://evil.test")[0] == 403
    assert ui.b.post("/tools/save", {}, origin=None)[0] == 403
    assert ui.b.post("/tools/save", {}, origin="null")[0] == 403
    assert ui.b.post("/tools/save", {}, csrf=False)[0] == 403
    assert ui.b.post("/tools/save", {}, csrf="sbagliato")[0] == 403
    conn = http.client.HTTPConnection("127.0.0.1", ui.app.port, timeout=5)
    conn.request("POST", "/tools/save", body="{}", headers={
        "Host": f"127.0.0.1:{ui.app.port}", "Content-Type": "application/json",
        "Origin": f"http://127.0.0.1:{ui.app.port}"})
    assert conn.getresponse().status == 415
    conn.close()
    assert ui.b.post("/tools/save", {"pad": "x" * 9000})[0] == 413
    assert ui.b.post("/nulla", body)[0] == 404
    assert not (ui.root / "state" / "settings.json").exists()
    assert ui.b.post("/tools/save", {})[0] == 200


def test_security_headers_and_no_javascript(ui):
    ui.b.login()
    _, headers, text = ui.b.post("/refresh")
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script" not in csp and "unsafe-inline" not in csp
    assert headers["X-Frame-Options"] == "DENY" and headers["Cache-Control"] == "no-store"
    assert "<script" not in text.lower() and "https://" not in text
    assert "http://" not in text.replace("http://localhost/oauth/callback", "")


def test_oauth_guidance_rendered_for_google_and_microsoft(ui):
    ui.b.login()
    text = ui.b.page()
    assert "<script" not in text.lower() and "style=" not in text.lower()
    sections = dict(re.findall(r"<section><h2>([^<]+)</h2>(.*?)</section>", text, flags=re.S))
    google = sections["Gmail (Google)"]
    microsoft = sections["Outlook / Hotmail (Microsoft)"]
    assert "<p><small>" not in google
    assert google.count("<div class='provider-hint'>") == 1
    assert "App desktop" in google and "Gmail API" in google and "In production" in google
    assert "<p><small>" not in microsoft
    assert microsoft.count("<div class='provider-hint'>") == 1
    assert "conti Microsoft personali" in microsoft and "client pubblico" in microsoft
    assert "http&#58;//localhost/oauth/callback" in microsoft
    assert "Mail.ReadWrite" in microsoft and "offline_access" in microsoft and "senza <code>Mail.Send</code>" in microsoft
    # When configured, the checklist remains inside the collapsed <details> for app replacement
    configure_google(ui)
    configured_sections = dict(re.findall(r"<section><h2>([^<]+)</h2>(.*?)</section>", ui.b.page(), flags=re.S))
    google_configured = configured_sections["Gmail (Google)"]
    assert "<details ><summary>Sostituisci app</summary><div class='provider-hint'>" in google_configured
    assert google_configured.count("<div class='provider-hint'>") == 1


def test_stylesheet_supports_account_row_reflow(ui):
    status, headers, css = ui.b.req("GET", "/style.css")
    assert status == 200 and headers["Content-Type"].startswith("text/css")
    row_rule = re.search(r"\.row\{[^}]*\}", css)
    assert row_rule is not None and "flex-wrap:wrap" in row_rule.group(0)
    assert ".row>div{flex:1 1 200px;min-width:0;overflow-wrap:anywhere}" in css
    assert ".row>form{flex-shrink:0;max-width:100%}" in css


def test_idle_timeout_and_quit(env, token_server):
    root, cfg, _ = env
    now = [0.0]
    app = setup_ui.SetupApp(str(cfg), root_check=lambda p: None, clock=lambda: now[0])
    assert not app.expired()
    now[0] = 299
    assert not app.expired()
    now[0] = 301
    assert app.expired()
    app.last_activity, app.done = 301, False
    assert not app.expired()


def test_quit_button_stops_server(ui):
    ui.b.login()
    assert ui.b.post("/quit")[0] == 200 and ui.app.done


# ------------------------------------------------------------------ Setup UI: provider e OAuth
def configure_google(u):
    return u.b.post("/provider/save", {"provider": "google", "client_id": CLIENT_ID,
                                       "client_secret": CLIENT_SECRET})


def test_provider_app_saved_0400_never_shown_and_replace_needs_confirmation(ui):
    ui.b.login()
    configure_google(ui)
    assert listing(ui.root) == ["google-client-id", "google-client-secret"]
    for name in listing(ui.root):
        assert stat.S_IMODE(os.stat(ui.root / "secrets" / name).st_mode) == 0o400
    text = ui.b.page()
    assert "App configurata" in text and CLIENT_ID not in text and CLIENT_SECRET not in text
    configure_google(ui)       # senza «sostituisci»
    assert "già configurata" in ui.b.page()
    ui.b.post("/provider/save", {"provider": "google", "client_id": "NUOVO", "client_secret": "S",
                                 "replace": "yes"})
    assert (ui.root / "secrets" / "google-client-id").read_text() == "NUOVO"
    assert not [n for n in listing(ui.root) if n.startswith(".tmp")]


@pytest.mark.parametrize("bad", [{"client_id": "", "client_secret": "x"}, {"client_id": "a b", "client_secret": "x"},
                                 {"client_id": "a", "client_secret": ""}, {"client_id": "a\n", "client_secret": "x"},
                                 {"client_id": "a" * 600, "client_secret": "x"}])
def test_provider_values_validated(ui, bad):
    ui.b.login()
    ui.b.post("/provider/save", {"provider": "google", **bad})
    assert listing(ui.root) == []


def test_google_flow_end_to_end(ui):
    ui.b.login()
    assert "Da configurare una prima volta" in ui.b.page()
    configure_google(ui)
    location = start(ui)
    parts = urlsplit(location)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert parts.netloc == "accounts.google.com"
    assert set(q["scope"].split()) == set(consent.GOOGLE_SCOPES) | {"openid", "email"}
    assert q["code_challenge_method"] == "S256" and q["client_id"] == CLIENT_ID
    assert q["redirect_uri"] == f"http://127.0.0.1:{ui.app.port}/oauth/callback"
    status, headers, text = finish(ui, location)
    assert status == 200 and "Aggiorna" in text and "collegata" in text
    assert ui.app.csrf not in text and "Set-Cookie" not in headers   # la callback non autentica
    assert accounts(ui) == {"gmail1": {"type": "gmail", "address": "me@gmail.com",
                                       "refresh_token_name": "gmail1-refresh"}}
    secret = ui.root / "secrets" / "gmail1-refresh"
    assert secret.read_text() == REFRESH and stat.S_IMODE(secret.stat().st_mode) == 0o400
    assert stat.S_IMODE((ui.root / "state" / "accounts.json").stat().st_mode) == 0o600
    path, form = ui.tokens.forms[0]
    assert form["client_id"] == CLIENT_ID and form["client_secret"] == CLIENT_SECRET
    assert form["code"] == "FINTO-code" and form["code_verifier"]
    assert hashed(form["code_verifier"]) == q["code_challenge"]
    text = ui.b.page()
    assert "gmail1" in text and "collegata" in text
    assert REFRESH not in text and CLIENT_SECRET not in text and "FINTO-code" not in text
    assert ui.reloads == [str(ui.root / "state")]
    config.load_accounts_file(str(ui.root / "state" / "accounts.json"))


def hashed(verifier):
    import hashlib
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def test_second_gmail_reuses_the_same_app_without_asking_again(ui):
    ui.b.login()
    configure_google(ui)
    finish(ui, start(ui, name="gmail1"))
    ui.tokens.reply = (200, {"refresh_token": "ALTRO", "scope": G_SCOPE, "id_token": id_token("two@gmail.com")})
    finish(ui, start(ui, name="gmail2"))
    assert set(accounts(ui)) == {"gmail1", "gmail2"}
    assert (ui.root / "secrets" / "gmail2-refresh").read_text() == "ALTRO"
    assert [n for n in listing(ui.root) if "client" in n] == ["google-client-id", "google-client-secret"]
    assert all(form["client_id"] == CLIENT_ID for _, form in ui.tokens.forms)


def test_login_with_other_address_is_refused_and_nothing_saved(ui):
    ui.b.login()
    configure_google(ui)
    finish(ui, start(ui, address="someone@gmail.com"))
    assert not (ui.root / "state" / "accounts.json").exists() and "gmail1-refresh" not in listing(ui.root)
    text = ui.b.page()
    assert "me@gmail.com" in text and "someone@gmail.com" in text and "nulla salvato" in text


@pytest.mark.parametrize("scope", [G_SCOPE + " https://mail.google.com/",
                                   "https://www.googleapis.com/auth/gmail.readonly openid",
                                   G_SCOPE + " https://www.googleapis.com/auth/drive"])
def test_google_wrong_or_wider_scopes_refused(ui, scope):
    ui.b.login()
    configure_google(ui)
    ui.tokens.reply = (200, {"refresh_token": REFRESH, "scope": scope, "id_token": id_token("me@gmail.com")})
    finish(ui, start(ui))
    assert listing(ui.root) == ["google-client-id", "google-client-secret"]
    assert "permessi" in ui.b.page()


def test_state_must_match_is_single_use_and_expires(ui):
    ui.b.login()
    configure_google(ui)
    location = start(ui)
    finish(ui, location, state="indovinato")
    assert not (ui.root / "state" / "accounts.json").exists() and ui.tokens.forms == []
    finish(ui, location, error="access_denied")           # consumato dall'errore
    finish(ui, location)
    assert ui.tokens.forms == []
    location = start(ui)
    finish(ui, location)
    finish(ui, location)                                   # secondo uso: nessun nuovo scambio
    assert len(ui.tokens.forms) == 1
    state = parse_qs(urlsplit(start(ui, name="late")).query)["state"][0]
    ui.app.flows[state].created -= setup_ui.FLOW_SECONDS + 1
    finish(ui, f"x?state={state}")
    assert len(ui.tokens.forms) == 1


def test_callback_without_provider_app_or_code(ui):
    ui.b.login()
    ui.b.post("/account/oauth-start", {"provider": "google", "name": "g1"})
    assert ui.app.flows == {} and "Prima configura" in ui.b.page()


@pytest.mark.parametrize("name", ["Bad Name", "../x", "", "a" * 21, "g;1"])
def test_account_name_validated(ui, name):
    ui.b.login()
    configure_google(ui)
    ui.b.post("/account/oauth-start", {"provider": "google", "name": name})
    assert ui.app.flows == {}


def test_name_clash_with_root_managed_account_refused(ui):
    ui.raw["accounts"] = {"old": {"type": "gmail", "address": "o@gmail.com", "client_id_name": "i",
                                  "client_secret_name": "s", "refresh_token_name": "r"}}
    ui.cfg.write_text(json.dumps(ui.raw))
    ui.b.login()
    configure_google(ui)
    ui.b.post("/account/oauth-start", {"provider": "google", "name": "old"})
    assert ui.app.flows == {} and "già usato" in ui.b.page()
    assert "gestita da root" in ui.b.page()


MS_REPLY = {"refresh_token": "MS-REFRESH", "id_token": id_token("me@hotmail.it"),
            "scope": "https://graph.microsoft.com/Mail.ReadWrite openid profile email"}


def test_microsoft_flow_and_scope_rules(ui):
    ui.b.login()
    ui.b.post("/provider/save", {"provider": "microsoft", "client_id": "MS-APP-ID"})
    assert listing(ui.root) == ["microsoft-client-id"]
    ui.tokens.reply = (200, MS_REPLY)
    location = start(ui, provider="microsoft", name="outlook1", tenant="consumers")
    parts = urlsplit(location)
    q = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert parts.netloc == "login.microsoftonline.com" and parts.path == "/consumers/oauth2/v2.0/authorize"
    assert "Mail.Send" not in q["scope"] and "Mail.ReadWrite" in q["scope"]
    assert q["redirect_uri"] == f"http://localhost:{ui.app.port}/oauth/callback"
    finish(ui, location)
    assert accounts(ui)["outlook1"] == {"type": "outlook", "address": "me@hotmail.it",
                                        "refresh_token_name": "outlook1-refresh", "tenant": "consumers"}
    assert "client_secret" not in ui.tokens.forms[0][1]
    for bad_scope in ("Mail.ReadWrite Mail.Send openid", "https://graph.microsoft.com/Mail.Send.Shared Mail.ReadWrite",
                      "openid email", "Mail.ReadWrite Files.Read.All"):
        ui.tokens.reply = (200, {**MS_REPLY, "scope": bad_scope})
        finish(ui, start(ui, provider="microsoft", name="outlook2"))
        assert "outlook2" not in accounts(ui) and "outlook2-refresh" not in listing(ui.root)
    for tenant in ("x/y", "organizations", "common", "9188040d-6c67-4c5b-b112-36a304b66dad"):
        ui.b.post("/account/oauth-start", {"provider": "microsoft", "name": "o3", "tenant": tenant})
        assert len(ui.app.flows) == 0, tenant


def test_provider_error_leaves_no_files_and_no_provider_text(ui):
    ui.b.login()
    configure_google(ui)
    ui.tokens.reply = (400, {"error": "invalid_grant", "error_description": "SEGRETO-DEL-PROVIDER"})
    finish(ui, start(ui))
    text = ui.b.page()
    assert "SEGRETO-DEL-PROVIDER" not in text and "gmail1-refresh" not in listing(ui.root)
    ui.tokens.reply = (200, {"scope": G_SCOPE})            # nessun refresh_token
    finish(ui, start(ui))
    assert "gmail1-refresh" not in listing(ui.root)


def test_failure_while_saving_rolls_back_to_previous_state(ui, monkeypatch):
    ui.b.login()
    configure_google(ui)
    finish(ui, start(ui))
    before = (ui.root / "state" / "accounts.json").read_text()
    ui.tokens.reply = (200, {"refresh_token": "NUOVO", "scope": G_SCOPE, "id_token": id_token("me@gmail.com")})
    real = setup_ui.write_json_atomic

    def boom(path, data):
        if path.endswith("accounts.json") and "gmail1" in data["accounts"] and not boom.fired:
            boom.fired = True
            raise OSError("disco pieno")
        return real(path, data)
    boom.fired = False
    monkeypatch.setattr(setup_ui, "write_json_atomic", boom)
    finish(ui, start(ui))
    assert (ui.root / "state" / "accounts.json").read_text() == before
    assert (ui.root / "secrets" / "gmail1-refresh").read_text() == REFRESH      # token vecchio ripristinato


# ------------------------------------------------------------------ PEC
PEC = {"name": "pec1", "address": "me@pec.it", "host": "mail.postecert.it", "drafts_folder": "Bozze",
       "password": "FINTA-PASSWORD"}


def test_pec_added_after_check_and_password_stored_0400(ui):
    ui.b.login()
    seen = {}

    def check(item, secrets_dir, probe):
        seen["pw"] = open(os.path.join(secrets_dir, probe)).read()
        return True
    ui.app.pec_check = check
    ui.b.post("/account/pec", PEC)
    assert seen["pw"] == "FINTA-PASSWORD"
    assert accounts(ui)["pec1"] == {"type": "pec", "address": "me@pec.it", "host": "mail.postecert.it",
                                    "port": 993, "drafts_folder": "Bozze", "secret_name": "pec1-pec"}
    assert listing(ui.root) == ["pec1-pec"]
    assert stat.S_IMODE(os.stat(ui.root / "secrets" / "pec1-pec").st_mode) == 0o400
    assert "FINTA-PASSWORD" not in ui.b.page()


def test_pec_wrong_login_saves_nothing_and_removes_probe(ui):
    ui.b.login()
    ui.app.pec_check = lambda *a: False
    ui.b.post("/account/pec", PEC)
    assert listing(ui.root) == [] and not (ui.root / "state" / "accounts.json").exists()
    assert "non riuscito" in ui.b.page()


@pytest.mark.parametrize("bad", [{"host": "evil.test"}, {"drafts_folder": "../x"}, {"address": "no"},
                                 {"password": ""}, {"name": "Bad Name"}])
def test_pec_input_validated(ui, bad):
    ui.b.login()
    ui.app.pec_check = lambda *a: pytest.fail("non deve provare il login")
    ui.b.post("/account/pec", {**PEC, **bad})
    assert listing(ui.root) == []


# ------------------------------------------------------------------ scollega, strumenti
def test_disconnect_revokes_google_and_deletes_token(ui):
    ui.b.login()
    configure_google(ui)
    finish(ui, start(ui))
    ui.b.post("/account/remove", {"name": "gmail1"})                     # senza conferma
    assert "gmail1" in accounts(ui)
    ui.b.post("/account/remove", {"name": "gmail1", "confirm": "yes"})
    assert accounts(ui) == {} and "gmail1-refresh" not in listing(ui.root)
    path, form = ui.tokens.forms[-1]
    assert path == "/revoke" and form == {"token": REFRESH}
    assert "revocato" in ui.b.page() and len(ui.reloads) == 2


def test_disconnect_never_touches_root_managed_or_unknown_accounts(ui):
    ui.raw["accounts"] = {"old": {"type": "gmail", "address": "o@gmail.com", "client_id_name": "i",
                                  "client_secret_name": "s", "refresh_token_name": "r"}}
    ui.cfg.write_text(json.dumps(ui.raw))
    put(ui.root, "r", "x")
    ui.b.login()
    ui.b.post("/account/remove", {"name": "old", "confirm": "yes"})
    ui.b.post("/account/remove", {"name": "../r", "confirm": "yes"})
    assert listing(ui.root) == ["r"]


def test_tools_choice_saved_inside_root_ceiling_and_reloaded(ui):
    ui.raw["enabled_tools"] = ["list_accounts", "search_messages", "read_message", "create_draft"]
    ui.cfg.write_text(json.dumps(ui.raw))
    ui.b.login()
    text = ui.b.page()
    assert "bloccato da root" in text and text.count("disabled") == 2
    ui.b.post("/tools/save", {"tool": ["read_message", "create_draft", "fetch_attachment", "save_attachment", "zzz"]})
    saved = json.loads((ui.root / "state" / "settings.json").read_text())
    assert saved == {"enabled_tools": ["read_message", "create_draft"]}     # save_attachment: oltre il tetto
    assert stat.S_IMODE(os.stat(ui.root / "state" / "settings.json").st_mode) == 0o600
    cfg = config.build(ui.raw, {}, config.load_settings(str(ui.root / "state" / "accounts.json")))
    assert cfg.enabled_tools == {"read_message", "create_draft"}
    assert ui.reloads
    ui.b.post("/tools/save", {})
    assert json.loads((ui.root / "state" / "settings.json").read_text()) == {"enabled_tools": []}


def test_page_escapes_hostile_values(ui):
    write_accounts(ui.root, {"accounts": {"a": {"type": "gmail", "address": "a@gmail.com",
                                                "refresh_token_name": "a-refresh"}}})
    ui.b.login()
    ui.raw["accounts"] = {}
    text = ui.b.page()
    assert "<script" not in text


def test_forms_expose_autocomplete_tokens_and_keep_provider_secrets_off(ui):
    from html.parser import HTMLParser

    class FormParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms = []
            self._current = None

        def handle_starttag(self, tag, attrs):
            attr_map = dict(attrs)
            if tag == "form":
                self._current = {"attrs": attr_map, "inputs": []}
                self.forms.append(self._current)
            elif tag == "input" and self._current is not None:
                self._current["inputs"].append(attr_map)

        def handle_endtag(self, tag):
            if tag == "form":
                self._current = None

    ui.b.login()
    configure_google(ui)
    ui.b.post("/provider/save", {"provider": "microsoft", "client_id": "MS-APP-ID"})
    parser = FormParser()
    parser.feed(ui.b.page())

    oauth_forms = [f for f in parser.forms if f["attrs"].get("action") == "/account/oauth-start"]
    assert len(oauth_forms) == 2
    for form in oauth_forms:
        assert form["attrs"].get("autocomplete") != "off"
        address = next(i for i in form["inputs"] if i.get("name") == "address")
        assert address.get("type") == "email"
        assert address.get("autocomplete") == "email"
        assert "required" not in address

    pec_forms = [f for f in parser.forms if f["attrs"].get("action") == "/account/pec"]
    assert len(pec_forms) == 1
    pec = pec_forms[0]
    assert pec["attrs"].get("autocomplete") != "off"
    pec_address = next(i for i in pec["inputs"] if i.get("name") == "address")
    assert pec_address.get("type") == "email"
    assert pec_address.get("autocomplete") == "email"
    pec_password = next(i for i in pec["inputs"] if i.get("name") == "password")
    assert pec_password.get("type") == "password"
    assert pec_password.get("autocomplete") == "current-password"

    provider_forms = [f for f in parser.forms if f["attrs"].get("action") == "/provider/save"]
    assert len(provider_forms) == 2
    for form in provider_forms:
        assert form["attrs"].get("autocomplete") == "off"

    assert "input[type=email]" in setup_ui.CSS


def test_nothing_secret_reaches_log_stderr_or_env(ui, capsys, caplog):
    before_env = dict(os.environ)
    ui.b.login()
    configure_google(ui)
    ui.app.pec_check = lambda *a: True
    ui.b.post("/account/pec", PEC)
    finish(ui, start(ui))
    out = capsys.readouterr()
    blob = out.out + out.err + caplog.text
    for secret in (CLIENT_ID, CLIENT_SECRET, REFRESH, "FINTA-PASSWORD", "FINTO-code", ui.app.csrf):
        assert secret not in blob
    assert dict(os.environ) == before_env


# ------------------------------------------------------------------ avvio e SIGHUP
def test_signal_service_verifies_pid_before_signalling(env, monkeypatch, tmp_path):
    root, _, _ = env
    pidfile = root / "state" / config.PID_NAME
    killed = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)))

    class R:
        stdout = "/Library/Application Support/mailgw/python/bin/python3 -I -B /x/launch.py --config c"
    monkeypatch.setattr(setup_ui.subprocess, "run", lambda *a, **k: R)
    pidfile.write_text("4242")
    assert setup_ui.signal_service(str(root / "state")) is True and killed == [(4242, setup_ui.signal.SIGHUP)]
    R.stdout = "/bin/zsh -c evil"
    assert setup_ui.signal_service(str(root / "state")) is False and len(killed) == 1
    for bad in ("1", "0", str(os.getpid()), "abc", "-5", ""):
        pidfile.write_text(bad)
        assert setup_ui.signal_service(str(root / "state")) is False
    pidfile.unlink()
    assert setup_ui.signal_service(str(root / "state")) is False


def test_main_refuses_root_and_missing_state(env, monkeypatch, tmp_path, capsys):
    root, cfg, raw = env
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert setup_ui.main(["--config", str(cfg)]) == 2
    monkeypatch.undo()
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    # senza accounts_file (installazione non aggiornata) l'avvio fallisce con un messaggio fisso
    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps({k: v for k, v in raw.items() if k != "accounts_file"}))
    assert setup_ui.main(["--config", str(bare)]) == 2
    assert "token=" not in capsys.readouterr().out


def test_main_runs_serves_and_exits_on_quit(env, monkeypatch):
    root, cfg, raw = env
    monkeypatch.setattr(config, "require_root_owned", lambda p: None)
    urls = []
    monkeypatch.setattr(setup_ui, "announce", urls.append)
    thread = threading.Thread(target=setup_ui.main, args=(["--config", str(cfg)],))
    thread.start()
    for _ in range(50):
        if urls:
            break
        threading.Event().wait(0.1)
    line = urls[0]
    assert re.fullmatch(r"http://127\.0\.0\.1:\d{4,5}/\?token=[A-Za-z0-9_-]{40,}", line)
    port = int(urlsplit(line).port)
    token = parse_qs(urlsplit(line).query)["token"][0]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", f"/?token={token}", headers={"Host": f"127.0.0.1:{port}"})
    body = conn.getresponse().read().decode()
    conn.close()
    assert "Configura Mail Gateway" in body and token not in body
    m = re.search(r"name='csrf' value='([^']+)'", body)
    q = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    q.request("POST", "/quit", body=urlencode({"csrf": m.group(1)}), headers={
        "Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/x-www-form-urlencoded"})
    q.getresponse().read()
    q.close()
    thread.join(timeout=5)
    assert not thread.is_alive()


# ------------------------------------------------------------------ accessibilità moduli HTML
class _FormAuditParser:
    """Analizza l'HTML reso da SetupApp.page() usando solo html.parser della stdlib."""

    def __init__(self, markup: str):
        from html.parser import HTMLParser

        self.ids: list[str] = []
        self.controls: list[dict] = []
        self.labels: list[dict] = []
        self.buttons: list[dict] = []
        self.fieldsets: list[dict] = []

        outer = self
        form_stack: list[str] = []
        label_stack: list[dict] = []
        button_stack: list[dict] = []
        fieldset_stack: list[dict] = []
        legend_active = [False]

        class _Parser(HTMLParser):
            def handle_starttag(self, tag, attrs):
                attr = dict(attrs)
                if "id" in attr:
                    outer.ids.append(attr["id"])
                if tag == "form":
                    form_stack.append(attr.get("action", ""))
                elif tag == "fieldset":
                    fs = {"action": form_stack[-1] if form_stack else "", "legend": [], "checkboxes": []}
                    fieldset_stack.append(fs)
                    outer.fieldsets.append(fs)
                elif tag == "legend" and fieldset_stack:
                    legend_active[0] = True
                elif tag == "label":
                    lbl = {"for": attr.get("for"), "text": [], "action": form_stack[-1] if form_stack else ""}
                    label_stack.append(lbl)
                    outer.labels.append(lbl)
                elif tag == "button":
                    btn = {"action": form_stack[-1] if form_stack else "", "text": []}
                    button_stack.append(btn)
                    outer.buttons.append(btn)
                elif tag in ("input", "select"):
                    kind = attr.get("type", "text") if tag == "input" else "select"
                    if tag == "input" and kind == "hidden":
                        return
                    ctrl = {
                        "tag": tag,
                        "type": kind,
                        "id": attr.get("id"),
                        "name": attr.get("name"),
                        "value": attr.get("value"),
                        "action": form_stack[-1] if form_stack else "",
                        "wrapped_label": bool(label_stack),
                        "in_fieldset": bool(fieldset_stack),
                    }
                    outer.controls.append(ctrl)
                    if fieldset_stack and kind == "checkbox":
                        fieldset_stack[-1]["checkboxes"].append(ctrl)

            def handle_endtag(self, tag):
                if tag == "form" and form_stack:
                    form_stack.pop()
                elif tag == "fieldset" and fieldset_stack:
                    fieldset_stack.pop()
                elif tag == "legend":
                    legend_active[0] = False
                elif tag == "label" and label_stack:
                    label_stack.pop()
                elif tag == "button" and button_stack:
                    button_stack.pop()

            def handle_data(self, data):
                if label_stack:
                    label_stack[-1]["text"].append(data)
                if button_stack:
                    button_stack[-1]["text"].append(data)
                if legend_active[0] and fieldset_stack:
                    fieldset_stack[-1]["legend"].append(data)

        _Parser().feed(markup)
        for lbl in self.labels:
            lbl["text"] = " ".join("".join(lbl["text"]).split())
        for btn in self.buttons:
            btn["text"] = " ".join("".join(btn["text"]).split())
        for fs in self.fieldsets:
            fs["legend"] = " ".join("".join(fs["legend"]).split())


def test_form_controls_have_unique_ids_and_valid_labels(ui):
    ui.b.login()
    # Stato iniziale: provider non configurati (<details open>)
    unconfigured_audit = _FormAuditParser(ui.b.page())
    assert len(unconfigured_audit.ids) == len(set(unconfigured_audit.ids))
    unconf_labels = {lbl["for"]: lbl["text"] for lbl in unconfigured_audit.labels}
    for ctrl in unconfigured_audit.controls:
        assert ctrl["id"], f"controllo senza id: {ctrl}"
        assert ctrl["id"] in unconf_labels and unconf_labels[ctrl["id"]], f"label mancante per {ctrl}"

    # Stato configurato: entrambi i provider configurati (<details> chiuso + /account/oauth-start)
    # e due caselle gestite + una gestita da root
    configure_google(ui)
    ui.b.post("/provider/save", {"provider": "microsoft", "client_id": "MS-APP-ID"})
    write_accounts(ui.root, {"accounts": {
        "gmail1": {"type": "gmail", "address": "u@gmail.com", "refresh_token_name": "gmail1-refresh"},
        "outlook1": {"type": "outlook", "address": "u@outlook.com", "refresh_token_name": "outlook1-refresh"},
    }})
    ui.raw["accounts"] = {"pec_root": {"type": "pec", "address": "u@pec.it", "host": "mail.postecert.it",
                                       "port": 993, "drafts_folder": "Bozze", "secret_name": "pec-root"}}
    ui.cfg.write_text(json.dumps(ui.raw))

    audit = _FormAuditParser(ui.b.page())
    assert len(audit.ids) == len(set(audit.ids))
    control_ids = {ctrl["id"] for ctrl in audit.controls}
    labels_by_for = {}
    for lbl in audit.labels:
        assert lbl["for"] and lbl["for"] in control_ids, f"for non valido: {lbl}"
        assert lbl["text"], f"label vuota: {lbl}"
        labels_by_for[lbl["for"]] = lbl["text"]

    for ctrl in audit.controls:
        assert ctrl["id"] in labels_by_for, f"controllo senza label for: {ctrl}"

    expected_ids = {
        "remove-gmail1-confirm", "remove-outlook1-confirm",
        "oauth-google-name", "oauth-google-address",
        "provider-google-client-id", "provider-google-client-secret", "provider-google-replace",
        "oauth-microsoft-name", "oauth-microsoft-address",
        "provider-microsoft-client-id", "provider-microsoft-replace",
        "pec-name", "pec-address", "pec-host", "pec-drafts-folder", "pec-password",
        *{f"tool-{t}" for t in ALL_TOOLS},
    }
    assert expected_ids <= control_ids
    assert "Gmail (Google)" in labels_by_for["provider-google-replace"]
    assert "Outlook / Hotmail (Microsoft)" in labels_by_for["provider-microsoft-replace"]
    assert labels_by_for["provider-google-replace"] != labels_by_for["provider-microsoft-replace"]


def test_account_remove_controls_show_escaped_account_names(ui, monkeypatch):
    write_accounts(ui.root, {"accounts": {
        "gmail1": {"type": "gmail", "address": "u@gmail.com", "refresh_token_name": "gmail1-refresh"},
        "outlook1": {"type": "outlook", "address": "u@outlook.com", "refresh_token_name": "outlook1-refresh"},
    }})
    ui.raw["accounts"] = {"pec_root": {"type": "pec", "address": "u@pec.it", "host": "mail.postecert.it",
                                       "port": 993, "drafts_folder": "Bozze", "secret_name": "pec-root"}}
    ui.cfg.write_text(json.dumps(ui.raw))
    ui.b.login()
    audit = _FormAuditParser(ui.b.page())

    remove_labels = {lbl["for"]: lbl["text"] for lbl in audit.labels if lbl["action"] == "/account/remove"}
    assert remove_labels == {
        "remove-gmail1-confirm": "Conferma per gmail1",
        "remove-outlook1-confirm": "Conferma per outlook1",
    }
    remove_buttons = [btn["text"] for btn in audit.buttons if btn["action"] == "/account/remove"]
    assert remove_buttons == ["Scollega gmail1", "Scollega outlook1"]

    # Verifica escaping HTML su nomi con caratteri speciali
    hostile = "a'\"<script>"
    monkeypatch.setattr(config, "load_accounts_file", lambda _: {
        hostile: {"type": "gmail", "address": "a@gmail.com", "refresh_token_name": "a-refresh"}
    })
    page = ui.b.page()
    assert "<script>" not in page
    assert "Conferma per a&#x27;&quot;&lt;script&gt;" in page
    assert "Scollega a&#x27;&quot;&lt;script&gt;" in page


def test_tools_form_groups_checkboxes_in_fieldset_with_legend(ui):
    ui.b.login()
    audit = _FormAuditParser(ui.b.page())
    tools_fieldsets = [fs for fs in audit.fieldsets if fs["action"] == "/tools/save"]
    assert len(tools_fieldsets) == 1
    fs = tools_fieldsets[0]
    assert fs["legend"] == "Strumenti attivi per i bot"
    assert [c["value"] for c in fs["checkboxes"]] == list(ALL_TOOLS)

def test_first_run_onboarding_banner_provider_hints_and_visible_client_id(ui):
    ui.b.login()
    text = ui.b.page()
    # First-run progress banner shown when no accounts exist, without doubled numeric prefixes
    assert "Primo avvio: collega la tua prima casella" in text
    assert "<span class='badge active'>1</span><span>Configura l'app del provider (una sola volta)</span>" in text
    assert "<span class='badge'>2</span><span>Accedi per collegare la casella</span>" in text
    assert "1. Configura l'app del provider" not in text
    assert "2. Accedi per collegare la casella" not in text
    # Inline provider setup checklists shown once per provider using scoped .provider-hint class
    assert "App desktop" in text and "In production" in text
    assert "client pubblico" in text and "http&#58;//localhost/oauth/callback" in text
    assert "Mail.ReadWrite" in text and "Mail.Send" in text
    assert text.count("<div class='provider-hint'>") == 2
    assert "<div class='hint'>" not in text
    # Stylesheet scopes callout styling to .provider-hint so .status-card .hint stays muted text
    status, _, css = ui.b.req("GET", "/style.css")
    assert status == 200
    assert ".provider-hint{" in css and ".provider-hint ul{" in css and ".provider-hint li{" in css
    assert ".status-card .hint{" in css
    assert not re.search(r"(?:^|\n)\.hint\{", css)
    # client_id is visible plain text with spellcheck disabled; secrets remain masked
    assert re.search(r"<input id='[^']*' type='text' name='client_id'[^>]*spellcheck='false'", text)
    assert not re.search(r"<input id='[^']*' type='password' name='client_id'", text)
    assert re.search(r"<input id='[^']*' type='password' name='client_secret'", text)
    assert re.search(r"<input id='[^']*' type='password' name='password'", text)
    # After configuring a provider, step 2 becomes active while still on first run
    configure_google(ui)
    step2 = ui.b.page()
    assert "Primo avvio: collega la tua prima casella" in step2
    assert "<div class='step'><span class='badge active'>2</span><span>Accedi per collegare la casella</span></div>" in step2
    # After connecting an account, first-run banner is replaced by Caselle collegate
    finish(ui, start(ui))
    connected = ui.b.page()
    assert "Caselle collegate" in connected
    assert "Primo avvio: collega la tua prima casella" not in connected


# ------------------------------------------------------------------ recovery, top-bar, reconnect, callbacks
def _assert_styled_status(text: str, csrf: str | None = None) -> None:
    assert "<!doctype html>" in text.lower()
    assert "<title>" in text and "</title>" in text
    assert "name='viewport'" in text
    assert "href='/style.css'" in text
    assert "<script" not in text.lower()
    if csrf:
        assert csrf not in text


def test_reload_403_quit_and_500_render_styled_status_pages(ui):
    ui.b.login()
    status, headers, text = ui.b.req("GET", "/")
    assert status == 403 and "Set-Cookie" not in headers
    _assert_styled_status(text, ui.app.csrf)
    assert "Aggiorna" in text and "Configura Mail Gateway" in text

    # /quit returns styled status card without CSRF
    status, _, quit_text = ui.b.post("/quit")
    assert status == 200 and ui.app.done
    _assert_styled_status(quit_text, ui.app.csrf)
    assert "Chiuso" in quit_text


def test_500_config_error_renders_styled_status_page(ui):
    ui.b.login()
    ui.cfg.write_text("{broken json")
    status, _, text = ui.b.post("/refresh")
    assert status == 500
    _assert_styled_status(text, ui.app.csrf)
    assert "Configurazione non leggibile" in text


def test_top_bar_has_refresh_and_quit_above_accounts(ui):
    ui.b.login()
    text = ui.b.page()
    header_pos = text.index("header-actions")
    refresh_pos = text.index("action='/refresh'")
    quit_pos = text.index("action='/quit'")
    accounts_pos = text.index("Primo avvio: collega la tua prima casella")
    assert header_pos < refresh_pos < accounts_pos
    assert header_pos < quit_pos < accounts_pos
    assert text.count("action='/refresh'") == 1
    assert text.count("action='/quit'") == 1


def test_oauth_start_validation_error_returns_400_styled_card_without_csrf(ui):
    ui.b.login()
    configure_google(ui)
    status, headers, text = ui.b.post("/account/oauth-start", {"provider": "google", "name": "Bad Name"})
    assert status == 400 and "Set-Cookie" not in headers
    _assert_styled_status(text, ui.app.csrf)
    assert "Nome non valido" in text
    assert "<form" not in text and "Caselle collegate" not in text


def test_oauth_callback_returns_400_on_failure_and_200_on_success(ui):
    ui.b.login()
    configure_google(ui)
    # Failure case: provider error_description must not leak, HTTP 400, styled card, no CSRF
    ui.tokens.reply = (400, {"error": "invalid_grant", "error_description": "LEAK-TEST"})
    status, headers, text = finish(ui, start(ui))
    assert status == 400 and "Set-Cookie" not in headers
    _assert_styled_status(text, ui.app.csrf)
    assert "status-card err" in text and "Aggiorna" in text and "LEAK-TEST" not in text

    # Success case: HTTP 200, styled ok card, no CSRF
    ui.tokens.reply = (200, {"refresh_token": REFRESH, "scope": G_SCOPE, "id_token": id_token("me@gmail.com")})
    status, headers, text = finish(ui, start(ui))
    assert status == 200 and "Set-Cookie" not in headers
    _assert_styled_status(text, ui.app.csrf)
    assert "status-card ok" in text and "Aggiorna" in text and "collegata" in text


def test_inline_reconnect_for_missing_token_gmail_outlook_and_pec(ui):
    ui.b.login()
    configure_google(ui)
    ui.b.post("/provider/save", {"provider": "microsoft", "client_id": "MS-APP-ID"})
    write_accounts(ui.root, {"accounts": {
        "g_lost": {"type": "gmail", "address": "me@gmail.com", "refresh_token_name": "g_lost-refresh"},
        "o_lost": {"type": "outlook", "address": "me@hotmail.it", "refresh_token_name": "o_lost-refresh",
                   "tenant": "consumers"},
        "p_lost": {"type": "pec", "address": "me@pec.it", "host": "mail.postecert.it",
                   "port": 993, "drafts_folder": "Bozze", "secret_name": "p_lost-pec"},
    }})
    text = ui.b.page()
    assert text.count("token mancante") == 3
    assert text.count("Ricollega") == 3
    assert "Ricollega g_lost" in text
    assert "Ricollega o_lost" in text
    assert "name='name' value='g_lost'" in text and "name='address' value='me@gmail.com'" in text
    assert "name='name' value='o_lost'" in text and "name='address' value='me@hotmail.it'" in text
    assert "<details class='reconnect-pec'><summary>Ricollega p_lost</summary>" in text
    assert "name='host' value='mail.postecert.it'" in text and "name='drafts_folder' value='Bozze'" in text

    # Reconnect Gmail end-to-end
    loc_g = start(ui, provider="google", name="g_lost", address="me@gmail.com")
    assert finish(ui, loc_g)[0] == 200
    assert (ui.root / "secrets" / "g_lost-refresh").read_text() == REFRESH

    # Reconnect Outlook end-to-end
    ui.tokens.reply = (200, MS_REPLY)
    loc_o = start(ui, provider="microsoft", name="o_lost", address="me@hotmail.it", tenant="consumers")
    assert finish(ui, loc_o)[0] == 200
    assert (ui.root / "secrets" / "o_lost-refresh").read_text() == "MS-REFRESH"

    # Reconnect PEC end-to-end
    ui.app.pec_check = lambda *a: True
    status, _, _ = ui.b.post("/account/pec", {
        "name": "p_lost", "address": "me@pec.it", "host": "mail.postecert.it",
        "drafts_folder": "Bozze", "password": "NUOVA-PASSWORD",
    })
    assert status == 200
    assert (ui.root / "secrets" / "p_lost-pec").read_text() == "NUOVA-PASSWORD"

    # Once reconnected, no token mancante or Ricollega controls remain
    final_page = ui.b.page()
    assert "token mancante" not in final_page and "Ricollega" not in final_page


def test_inline_reconnect_accessibility_autocomplete_and_escaping(ui, monkeypatch):
    from html.parser import HTMLParser

    class FormParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.forms = []
            self._current = None

        def handle_starttag(self, tag, attrs):
            attr_map = dict(attrs)
            if tag == "form":
                self._current = {"attrs": attr_map, "inputs": []}
                self.forms.append(self._current)
            elif tag == "input" and self._current is not None:
                self._current["inputs"].append(attr_map)

        def handle_endtag(self, tag):
            if tag == "form":
                self._current = None

    ui.b.login()
    configure_google(ui)
    ui.b.post("/provider/save", {"provider": "microsoft", "client_id": "MS-APP-ID"})
    write_accounts(ui.root, {"accounts": {
        "g_lost": {"type": "gmail", "address": "me@gmail.com", "refresh_token_name": "g_lost-refresh"},
        "o_lost": {"type": "outlook", "address": "me@hotmail.it", "refresh_token_name": "o_lost-refresh",
                   "tenant": "consumers"},
        "p_lost": {"type": "pec", "address": "me@pec.it", "host": "mail.postecert.it",
                   "port": 993, "drafts_folder": "Bozze", "secret_name": "p_lost-pec"},
    }})
    page = ui.b.page()

    # Every form control has a unique id and a matching non-empty <label for>
    audit = _FormAuditParser(page)
    assert len(audit.ids) == len(set(audit.ids))
    control_ids = {ctrl["id"] for ctrl in audit.controls}
    labels_by_for = {lbl["for"]: lbl["text"] for lbl in audit.labels}
    for ctrl in audit.controls:
        assert ctrl["id"], f"controllo senza id: {ctrl}"
        assert ctrl["id"] in labels_by_for and labels_by_for[ctrl["id"]], f"label mancante per {ctrl}"

    assert "reconnect-pec-p_lost-password" in control_ids
    assert labels_by_for["reconnect-pec-p_lost-password"] == "Password PEC"
    oauth_buttons = [btn["text"] for btn in audit.buttons if btn["action"] == "/account/oauth-start"]
    assert "Ricollega g_lost" in oauth_buttons
    assert "Ricollega o_lost" in oauth_buttons

    # Inline PEC reconnect form has autocomplete='on' and password has autocomplete='current-password'
    parser = FormParser()
    parser.feed(page)
    pec_forms = [f for f in parser.forms if f["attrs"].get("action") == "/account/pec"]
    assert len(pec_forms) == 2
    reconnect_pec_form = next(
        f for f in pec_forms
        if any(i.get("id") == "reconnect-pec-p_lost-password" for i in f["inputs"])
    )
    assert reconnect_pec_form["attrs"].get("autocomplete") == "on"
    pw_input = next(i for i in reconnect_pec_form["inputs"] if i.get("id") == "reconnect-pec-p_lost-password")
    assert pw_input.get("type") == "password"
    assert pw_input.get("name") == "password"
    assert pw_input.get("autocomplete") == "current-password"
    assert "required" in pw_input

    # Provider secret forms keep autocomplete='off'
    provider_forms = [f for f in parser.forms if f["attrs"].get("action") == "/provider/save"]
    assert len(provider_forms) == 2
    for form in provider_forms:
        assert form["attrs"].get("autocomplete") == "off"

    assert ".reconnect-pec label{margin:0}" in setup_ui.CSS

    # Hostile account names are HTML-escaped across OAuth buttons, PEC <summary>, and PEC field id/for
    hostile_g = "g'\"<script>"
    hostile_p = "p'\"<script>"
    monkeypatch.setattr(config, "load_accounts_file", lambda _: {
        hostile_g: {"type": "gmail", "address": "g@gmail.com", "refresh_token_name": "missing-g"},
        hostile_p: {"type": "pec", "address": "p@pec.it", "host": "mail.postecert.it",
                    "port": 993, "drafts_folder": "Bozze", "secret_name": "missing-p"},
    })
    escaped_page = ui.b.page()
    assert "<script>" not in escaped_page
    assert "Ricollega g&#x27;&quot;&lt;script&gt;" in escaped_page
    assert "<details class='reconnect-pec'><summary>Ricollega p&#x27;&quot;&lt;script&gt;</summary>" in escaped_page
    assert "for='reconnect-pec-p&#x27;&quot;&lt;script&gt;-password'" in escaped_page
    assert "id='reconnect-pec-p&#x27;&quot;&lt;script&gt;-password'" in escaped_page


def test_pec_probe_distinguishes_auth_required_and_provider_unavailable(ui, monkeypatch):
    from mailgw.errors import GatewayError
    ui.b.login()

    class FakeProvider:
        def __init__(self, code):
            self.code = code

        def search(self, *a):
            raise GatewayError(self.code, "PROVIDER-SECRET-DETAIL")

    monkeypatch.setattr(config, "build_account", lambda *a, **k: FakeProvider("AUTH_REQUIRED"))
    ui.b.post("/account/pec", PEC)
    page_auth = ui.b.page()
    assert "credenziali non valide" in page_auth and "PROVIDER-SECRET-DETAIL" not in page_auth
    assert listing(ui.root) == []

    monkeypatch.setattr(config, "build_account", lambda *a, **k: FakeProvider("PROVIDER_UNAVAILABLE"))
    ui.b.post("/account/pec", PEC)
    page_net = ui.b.page()
    assert "server IMAP non raggiungibile" in page_net and "PROVIDER-SECRET-DETAIL" not in page_net
    assert listing(ui.root) == []


def test_appapi_callback_truthful_status_codes_and_stylesheet(env, token_server):
    from mailgw import appapi

    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)
    port = token_server.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    setup = setup_ui.SetupApp(
        str(cfg), root_check=lambda p: None, reload_service=lambda d: True,
        google_kwargs=dict(url=f"http://127.0.0.1:{port}/g", hosts=hosts, loopback=True),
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

    api = appapi.AppApi(DummyGate(), accounts=setup)

    def start_flow(name):
        res = api._oauth_start({"provider": "google", "name": name, "address": "me@gmail.com"})
        assert res["ok"] and "auth_url" in res
        return res["auth_url"]

    def get(cb_port, path, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", cb_port, timeout=5)
        conn.request("GET", path, headers={"Host": host or f"127.0.0.1:{cb_port}"})
        resp = conn.getresponse()
        out = (resp.status, dict(resp.getheaders()), resp.read().decode())
        conn.close()
        return out

    # Failed OAuth (missing verified email in id_token) -> HTTP 400 with failure copy & /style.css
    token_server.reply = (200, {"refresh_token": REFRESH, "scope": G_SCOPE, "id_token": "x.e30.y"})
    url_fail = start_flow("g_fail")
    redirect_fail = urlsplit(parse_qs(urlsplit(url_fail).query)["redirect_uri"][0])
    state_fail = parse_qs(urlsplit(url_fail).query)["state"][0]

    # Stylesheet served on callback server
    css_status, css_headers, css_body = get(redirect_fail.port, "/style.css")
    assert css_status == 200 and "text/css" in css_headers["Content-Type"] and ".status-card" in css_body

    status, headers, body = get(redirect_fail.port, f"/oauth/callback?state={state_fail}&code=x")
    assert status == 400
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'"
    _assert_styled_status(body)
    assert "Collegamento non riuscito: torna all&#x27;app per i dettagli." in body
    assert "Fatto" not in body
    assert not (root / "secrets" / "g_fail-refresh").exists()

    # Successful OAuth -> HTTP 200 with success copy & /style.css
    token_server.reply = (200, {"refresh_token": REFRESH, "scope": G_SCOPE, "id_token": id_token("me@gmail.com")})
    url_ok = start_flow("g_ok")
    redirect_ok = urlsplit(parse_qs(urlsplit(url_ok).query)["redirect_uri"][0])
    state_ok = parse_qs(urlsplit(url_ok).query)["state"][0]
    status, headers, body = get(redirect_ok.port, f"/oauth/callback?state={state_ok}&code=x")
    assert status == 200
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'"
    _assert_styled_status(body)
    assert "Casella collegata: torna all&#x27;app." in body
    assert (root / "secrets" / "g_ok-refresh").read_text() == REFRESH


# ------------------------------------------------------------------ Concorrenza server HTTP


def _get_css_timed(port: int, timeout: float = 5.0) -> tuple[int, float]:
    t0 = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", "/style.css", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        resp.read()
        return resp.status, time.monotonic() - t0
    finally:
        conn.close()


def test_setup_server_idle_socket_does_not_block_style_css(ui):
    idle = socket.create_connection(("127.0.0.1", ui.app.port))
    try:
        time.sleep(0.05)
        status, elapsed = _get_css_timed(ui.app.port)
        assert status == 200
        assert elapsed < 0.25, f"GET /style.css stalled for {elapsed:.3f}s behind idle socket"
    finally:
        idle.close()


def test_setup_server_slow_pec_and_oauth_callback_do_not_block_style_css(env, monkeypatch):
    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)

    pec_started = threading.Event()
    oauth_started = threading.Event()

    def slow_pec(item, secrets_dir, probe):
        pec_started.set()
        time.sleep(1.5)
        return False

    class SlowTokenHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            oauth_started.set()
            time.sleep(1.5)
            data = json.dumps({
                "refresh_token": REFRESH,
                "scope": G_SCOPE,
                "id_token": id_token("me@gmail.com"),
            }).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    tok = TokenServer(("127.0.0.1", 0), SlowTokenHandler)
    threading.Thread(target=tok.serve_forever, daemon=True).start()
    tok_port = tok.server_address[1]
    hosts = frozenset({("127.0.0.1", tok_port)})

    app = setup_ui.SetupApp(
        str(cfg), root_check=lambda p: None, reload_service=lambda d: True,
        pec_check=slow_pec,
        google_kwargs=dict(url=f"http://127.0.0.1:{tok_port}/g", hosts=hosts, loopback=True),
    )
    server = setup_ui.SetupServer(app)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    b = Browser(app, server).login()

    try:
        # 1. Slow POST /account/pec (1.5s) does not block GET /style.css
        pec_result = []
        pec_thread = threading.Thread(target=lambda: pec_result.append(b.post("/account/pec", PEC)))
        pec_thread.start()
        assert pec_started.wait(timeout=5)
        status, elapsed = _get_css_timed(app.port)
        assert status == 200
        assert elapsed < 0.25, f"GET /style.css stalled for {elapsed:.3f}s behind slow PEC"
        pec_thread.join(timeout=5)
        assert pec_result and pec_result[0][0] == 200

        # 2. Slow GET /oauth/callback (1.5s) does not block GET /style.css
        st, hdrs, _ = b.post("/account/oauth-start", {"provider": "google", "name": "g1", "address": ""})
        assert st == 303
        q = {k: v[0] for k, v in parse_qs(urlsplit(hdrs["Location"]).query).items()}
        q["code"] = "FINTO-code"
        cb_result = []
        cb_thread = threading.Thread(
            target=lambda: cb_result.append(
                b.req("GET", "/oauth/callback?" + urlencode(q), host=f"localhost:{app.port}")
            )
        )
        cb_thread.start()
        assert oauth_started.wait(timeout=5)
        status, elapsed = _get_css_timed(app.port)
        assert status == 200
        assert elapsed < 0.25, f"GET /style.css stalled for {elapsed:.3f}s behind slow OAuth callback"
        cb_thread.join(timeout=5)
        assert cb_result and cb_result[0][0] == 200
    finally:
        app.mark_done()
        srv_thread.join(timeout=5)
        tok.shutdown()
        tok.server_close()


def test_setup_server_concurrent_one_time_token_is_atomic(ui):
    n = 8
    barrier = threading.Barrier(n)
    statuses = []
    lock = threading.Lock()

    def attempt():
        barrier.wait(timeout=5)
        status, _, _ = ui.b.req("GET", f"/?token={ui.app.token}")
        with lock:
            statuses.append(status)

    threads = [threading.Thread(target=attempt) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert sorted(statuses) == [200] + [403] * (n - 1)


def test_setup_server_thread_local_capture_survives_concurrent_refresh(ui, monkeypatch):
    ui.b.login()
    configure_google(ui)
    loc = start(ui, "google", "g_cap")

    entered = threading.Event()
    release = threading.Event()
    orig_exchange = consent.exchange_google

    def gated_exchange(*args, **kwargs):
        entered.set()
        release.wait(timeout=5)
        return orig_exchange(*args, **kwargs)

    monkeypatch.setattr(consent, "exchange_google", gated_exchange)

    cb_out = []
    cb_thread = threading.Thread(target=lambda: cb_out.append(finish(ui, loc)))
    cb_thread.start()
    assert entered.wait(timeout=5)

    # Drain app.flash concurrently via /refresh while /oauth/callback is in flight
    stop_refresh = threading.Event()
    def refresher():
        while not stop_refresh.is_set():
            ui.b.post("/refresh")
            time.sleep(0.01)

    ref_thread = threading.Thread(target=refresher)
    ref_thread.start()
    time.sleep(0.05)
    release.set()
    cb_thread.join(timeout=5)
    stop_refresh.set()
    ref_thread.join(timeout=5)

    assert cb_out
    status, _, body = cb_out[0]
    assert status == 200
    assert "Casella g_cap" in body


def test_setup_server_bounded_workers_rejects_excess_without_stalling(env):
    _, cfg, _ = env
    app = setup_ui.SetupApp(str(cfg), root_check=lambda p: None, reload_service=lambda d: True)
    server = setup_ui.SetupServer(app, max_workers=2)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()

    idle_sockets = []
    try:
        for _ in range(2):
            idle_sockets.append(socket.create_connection(("127.0.0.1", app.port)))
        time.sleep(0.05)

        t0 = time.monotonic()
        with pytest.raises((http.client.HTTPException, OSError)):
            _get_css_timed(app.port, timeout=2.0)
        assert time.monotonic() - t0 < 0.5

        for s in idle_sockets:
            s.close()
        idle_sockets.clear()

        # Worker slots recover promptly once idle sockets close
        deadline = time.monotonic() + 2.0
        recovered = False
        while time.monotonic() < deadline:
            try:
                status, _ = _get_css_timed(app.port, timeout=1.0)
                if status == 200:
                    recovered = True
                    break
            except (http.client.HTTPException, OSError):
                time.sleep(0.02)
        assert recovered
    finally:
        for s in idle_sockets:
            s.close()
        app.mark_done()
        srv_thread.join(timeout=5)


def test_appapi_server_concurrency_and_non_premature_shutdown(env):
    from mailgw import appapi

    root, cfg, _ = env
    put(root, "google-client-id", CLIENT_ID)
    put(root, "google-client-secret", CLIENT_SECRET)

    exchange_started = threading.Event()

    class SlowTokenHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            exchange_started.set()
            time.sleep(1.5)
            data = json.dumps({
                "refresh_token": REFRESH,
                "scope": G_SCOPE,
                "id_token": id_token("me@gmail.com"),
            }).encode()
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

    setup = setup_ui.SetupApp(
        str(cfg), root_check=lambda p: None, reload_service=lambda d: True,
        google_kwargs=dict(url=f"http://127.0.0.1:{tok_port}/g", hosts=hosts, loopback=True),
    )
    api = appapi.AppApi(DummyGate(), accounts=setup)

    try:
        res = api._oauth_start({"provider": "google", "name": "g_slow", "address": "me@gmail.com"})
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
            assert elapsed < 0.25, f"appapi._Server GET /style.css stalled {elapsed:.3f}s behind idle socket"
        finally:
            idle.close()

        # 2. Slow GET /oauth/callback (1.5s) does not block GET /style.css and does not close prematurely
        cb_result = []

        def call_cb():
            conn = http.client.HTTPConnection("127.0.0.1", cb_port, timeout=5)
            try:
                conn.request("GET", f"/oauth/callback?state={state}&code=x",
                             headers={"Host": f"127.0.0.1:{cb_port}"})
                resp = conn.getresponse()
                cb_result.append((resp.status, resp.read().decode()))
            finally:
                conn.close()

        cb_thread = threading.Thread(target=call_cb)
        cb_thread.start()
        assert exchange_started.wait(timeout=5)
        # app.flows is already popped during token exchange, yet _Server stays open and serves /style.css fast
        assert not setup.has_flow(state)
        status, elapsed = _get_css_timed(cb_port)
        assert status == 200
        assert elapsed < 0.25, f"appapi._Server GET /style.css stalled {elapsed:.3f}s behind slow callback"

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


