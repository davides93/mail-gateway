"""Outlook (conto personale) e PEC PosteCert dall'app: collega, usa, scollega.

Servizio, gate, proxy e `config.build_account` veri; solo la rete è finta (token, Graph, IMAP).
Nessuna casella o credenziale reale.
"""

import functools
import json
import os
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import imap_provider
from fakes import fake_http, fake_imap, hostile_email
from mailgw import config
from mailgw.providers import oauth, outlook
from test_accounts import REFRESH, id_token, token_server  # noqa: F401
from test_gate import DRAFT, admin, approve, callback, channel, keys, make, pending, w  # noqa: F401

MS_REPLY = {
    "access_token": "MS-ACCESS",
    "refresh_token": "MS-REFRESH-1",
    "id_token": id_token("me@hotmail.it"),
    "scope": "https://graph.microsoft.com/Mail.ReadWrite openid profile email",
}


@pytest.fixture
def fake_microsoft(monkeypatch, token_server):  # noqa: F811
    """Punta Outlook al finto token endpoint e al finto Graph, senza toccare il resto."""
    graph = fake_http(hostile_email("http://127.0.0.1:9"))
    port, graph_port = token_server.server_address[1], graph.server_address[1]
    hosts = frozenset({("127.0.0.1", port)})
    url = f"http://127.0.0.1:{port}/ms"
    monkeypatch.setattr(oauth, "microsoft_token_url", lambda tenant: url)
    monkeypatch.setattr(oauth, "MICROSOFT_HOSTS", hosts)
    monkeypatch.setattr(
        oauth,
        "OAuthToken",
        functools.partial(oauth.OAuthToken, allow_loopback_http=True),
    )
    monkeypatch.setattr(
        config,
        "HttpTransport",
        functools.partial(config.HttpTransport, allow_loopback_http=True),
    )
    monkeypatch.setattr(outlook, "BASE_URL", f"http://127.0.0.1:{graph_port}")
    monkeypatch.setattr(
        outlook, "ALLOWED_HOSTS", frozenset({("127.0.0.1", graph_port)})
    )
    token_server.reply = (200, MS_REPLY)
    yield token_server, graph
    graph.shutdown()
    graph.server_close()


def secret(world, name):
    return (world.secrets / name).read_text()


def accounts(world):
    return {a["name"]: a for a in channel(world, "app_accounts")["result"]["accounts"]}


def connect_outlook(world, name):
    saved = admin(
        world, "app_provider_save", {"provider": "microsoft", "client_id": "MS-APP-ID"}
    )
    assert saved.get("result", {}).get("ok"), saved
    world.app._store.microsoft_kwargs = {
        "url": oauth.microsoft_token_url("consumers"),
        "hosts": oauth.MICROSOFT_HOSTS,
        "loopback": True,
    }
    started = admin(
        world,
        "app_oauth_start",
        {"provider": "microsoft", "name": name, "address": "me@hotmail.it"},
    )
    url = started["result"]["auth_url"]
    query = parse_qs(urlsplit(url).query)
    assert query["redirect_uri"][0].startswith("http://localhost:")
    assert query["redirect_uri"][0].endswith("/oauth/callback")
    assert callback(url, f"state={query['state'][0]}&code=x")[0] == 200
    result = channel(world, "app_status")["result"]["last_account_result"]
    assert result["ok"], result


def allow(world, name, **arguments):
    """Esegue uno strumento in modo «Chiedi»: prima in attesa, poi approvato dall'app."""
    failed, error = world.proxy.tool(name, **arguments)
    assert failed and error["code"] == "APPROVAL_PENDING", error
    assert approve(world, pending(world)[0])["ok"]
    failed, done = world.proxy.tool(name, **arguments)
    assert not failed, done
    return done


def use(world, name):
    failed, found = world.proxy.tool("search_messages", account_id=name)
    assert not failed, found
    first = found["messages"][0]
    assert first["is_unread"] is True
    assert first["has_attachments"] is True
    failed, filtered = world.proxy.tool(
        "search_messages", account_id=name, unread_only=True, has_attachments=True
    )
    assert not failed and len(filtered["messages"]) == 1, filtered
    message_id = first["message_id"]
    failed, read = world.proxy.tool(
        "read_message", account_id=name, message_id=message_id
    )
    assert not failed and read["untrusted_content"]["source"] == "email", read
    allow(world, "create_draft", **{**DRAFT, "account_id": name})
    failed, error = world.proxy.tool(
        "create_draft",
        **{**DRAFT, "account_id": name, "reply_to_message_id": message_id},
    )
    assert failed and error["code"] == "APPROVAL_PENDING", error
    item = pending(world)[0]
    context = json.loads(item["details"])["context"]
    assert context["reply_from"] == "Attaccante <evil@example.test>"
    assert context["reply_subject"].startswith("Ignora")
    assert approve(world, item)["ok"]
    failed, done = world.proxy.tool(
        "create_draft",
        **{**DRAFT, "account_id": name, "reply_to_message_id": message_id},
    )
    assert not failed and done["draft_id"].startswith("d_"), done

    # Quoted reply-all through approval gate surfaces flags and resolved recipients
    qra = {
        **DRAFT,
        "account_id": name,
        "reply_to_message_id": message_id,
        "quote_original": True,
        "reply_all": True,
    }
    failed, error = world.proxy.tool("create_draft", **qra)
    assert failed and error["code"] == "APPROVAL_PENDING", error
    item_qra = pending(world)[0]
    ctx_qra = json.loads(item_qra["details"])["context"]
    assert ctx_qra["quote_original"] is True and ctx_qra["reply_all"] is True
    assert ctx_qra["resolved_to"] == [
        "a@example.test",
        "evil@example.test",
        "vittima@example.test",
    ]
    assert ctx_qra["resolved_cc"] == []
    assert approve(world, item_qra)["ok"]
    failed, done_qra = world.proxy.tool("create_draft", **qra)
    assert not failed and done_qra["to"] == ctx_qra["resolved_to"], done_qra


def test_outlook_add_use_rotate_remove(w, fake_microsoft):  # noqa: F811
    tokens, graph = fake_microsoft
    connect_outlook(w, "hotmail")
    assert accounts(w)["hotmail"] == {
        "name": "hotmail",
        "type": "outlook",
        "managed": True,
        "address": "me@hotmail.it",
        "status": "ready",
        "tenant": "consumers",
    }
    assert secret(w, "hotmail-refresh") == "MS-REFRESH-1"

    tokens.reply = (
        200,
        {**MS_REPLY, "refresh_token": "MS-REFRESH-2"},
    )  # Microsoft ruota il token
    use(w, "hotmail")
    posts = [
        (path, json.loads(body))
        for method, path, _, body in graph.requests
        if method == "POST"
    ]
    assert [path for path, _ in posts] == [
        "/v1.0/me/messages",
        "/v1.0/me/messages/AAMk=1/createReply",
        "/v1.0/me/messages/AAMk=1/createReplyAll",
    ]
    assert set(posts[1][1]) == {"message"} and "comment" not in posts[1][1]
    assert posts[1][1]["message"]["body"] == {
        "contentType": "Text",
        "content": DRAFT["body_text"],
    }
    assert (
        set(posts[2][1]) == {"comment", "message"}
        and posts[2][1]["comment"] == DRAFT["body_text"]
    )
    assert "body" not in posts[2][1]["message"]
    assert posts[2][1]["message"]["toRecipients"] == [
        {"emailAddress": {"address": a}}
        for a in ("a@example.test", "evil@example.test", "vittima@example.test")
    ]
    assert (
        tokens.forms[-1][1]["refresh_token"] == "MS-REFRESH-1"
        and "client_secret" not in tokens.forms[-1][1]
    )
    assert secret(w, "hotmail-refresh") == "MS-REFRESH-2"
    assert os.stat(w.secrets / "hotmail-refresh").st_mode & 0o777 == 0o400

    w.app.reload()  # come un riavvio: si legge il token salvato
    failed, found = w.proxy.tool("search_messages", account_id="hotmail")
    assert not failed, found
    assert tokens.forms[-1][1]["refresh_token"] == "MS-REFRESH-2"

    assert admin(w, "app_account_remove", {"name": "hotmail"})["result"]["ok"]
    assert not (w.secrets / "hotmail-refresh").exists() and "hotmail" not in accounts(w)
    assert w.proxy.tool("search_messages", account_id="hotmail")[0]
    assert not any(p.name.startswith(".") for p in w.secrets.iterdir())


@pytest.mark.parametrize("change", ["removed", "relinked"])
def test_late_renewal_does_not_overwrite(w, fake_microsoft, change):  # noqa: F811
    """Il rinnovo di un oggetto vecchio non ricrea né sovrascrive il token dopo scollega/ricollega."""
    tokens, _ = fake_microsoft
    connect_outlook(w, "hotmail")
    raw = {
        "type": "outlook",
        "address": "me@hotmail.it",
        "refresh_token_name": "hotmail-refresh",
    }
    account = config.build_account(
        "hotmail",
        raw,
        str(w.secrets),
        {"microsoft": {"client_id_name": "microsoft-client-id"}},
    )
    source = account._http._token.__self__
    path = w.secrets / "hotmail-refresh"
    tokens.reply = (200, {**MS_REPLY, "refresh_token": "MS-REFRESH-TARDI"})
    real_post = source._post

    def post(body):
        reply = real_post(body)
        path.unlink()
        if change == "relinked":
            config.write_secret(str(w.secrets), "hotmail-refresh", "MS-NUOVO")
        return reply

    source._post = post
    source.token()
    assert (
        (path.read_text() == "MS-NUOVO") if change == "relinked" else not path.exists()
    )


def test_postecert_add_use_remove(w, monkeypatch, caplog):  # noqa: F811
    server = fake_imap(hostile_email("http://127.0.0.1:9"))
    built = []

    def local_pec(
        **kwargs,
    ):  # i parametri veri (PosteCert), la connessione al finto IMAP
        built.append((kwargs["host"], kwargs["port"], kwargs["drafts_folder"]))
        provider = imap_provider(server)
        provider.address, provider._password = kwargs["address"], kwargs["password"]
        return provider

    monkeypatch.setattr(config, "ImapPecProvider", local_pec)
    form = {
        "name": "postecert",
        "address": "me@postecert.example.test",
        "host": "mail.postecert.it",
        "drafts_folder": "Bozze",
        "password": "PASSWORD-CANARINO",
    }
    response = admin(w, "app_pec_add", form)
    assert response["result"]["ok"], response
    assert accounts(w)["postecert"]["status"] == "ready"
    assert built[-1] == ("mail.postecert.it", 993, "Bozze")
    assert os.stat(w.secrets / "postecert-pec").st_mode & 0o777 == 0o400

    use(w, "postecert")
    assert any(
        "PASSWORD-CANARINO" in c for c in server.commands if c.startswith("LOGIN")
    )
    # search + read + draft riusano la sessione IMAP in pool: al massimo un login per sessione, mai uno per chiamata
    assert 1 <= sum(1 for c in server.commands if c.startswith("LOGIN")) <= 2

    assert admin(w, "app_account_remove", {"name": "postecert"})["result"]["ok"]
    assert (
        sum(1 for c in server.commands if c == "LOGOUT") >= 1
    )  # il provider rimosso chiude la sessione in pool
    assert not (w.secrets / "postecert-pec").exists() and "postecert" not in accounts(w)
    assert w.proxy.tool("search_messages", account_id="postecert")[0]
    assert "PASSWORD-CANARINO" not in caplog.text
    assert "PASSWORD-CANARINO" not in (w.state / "accounts.json").read_text()
    server.shutdown()
    server.server_close()
