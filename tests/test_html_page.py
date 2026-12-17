"""Test della shell HTML5 condivisa e di tutte le pagine secondarie di setup_ui e appapi."""
import http.client
import threading
from html.parser import HTMLParser

import pytest

from mailgw import appapi, html_page
from test_setup_ui import (  # noqa: F401
    configure_google,
    env,
    finish,
    start,
    token_server,
    ui,
)


class _DocParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.html_attrs = None
        self.metas = []
        self.links = []
        self.titles = []
        self.main_count = 0
        self.h1_in_main = []
        self.h1_outside_main = []
        self.section_in_main = 0
        self.flashes = []
        self._in_title = False
        self._in_main = False
        self._in_h1 = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag == "html":
            self.html_attrs = attr_map
        elif tag == "meta":
            self.metas.append(attr_map)
        elif tag == "link":
            self.links.append(attr_map)
        elif tag == "title":
            self._in_title = True
            self._buf = []
        elif tag == "main":
            self.main_count += 1
            self._in_main = True
        elif tag == "section" and self._in_main:
            self.section_in_main += 1
        elif tag == "h1":
            self._in_h1 = True
            self._buf = []
        elif tag == "div" and "flash" in attr_map.get("class", "").split():
            self.flashes.append(attr_map)

    def handle_endtag(self, tag):
        if tag == "title" and self._in_title:
            self.titles.append("".join(self._buf))
            self._in_title = False
        elif tag == "h1" and self._in_h1:
            text = "".join(self._buf)
            if self._in_main:
                self.h1_in_main.append(text)
            else:
                self.h1_outside_main.append(text)
            self._in_h1 = False
        elif tag == "main":
            self._in_main = False

    def handle_data(self, data):
        if self._in_title or self._in_h1:
            self._buf.append(data)


def _assert_semantic_document(body: str, *, expected_title: str, expected_h1: str, styled: bool):
    assert body.lower().startswith("<!doctype html>")
    parser = _DocParser()
    parser.feed(body)
    assert parser.html_attrs == {"lang": "it"}
    assert {"charset": "utf-8"} in parser.metas
    assert {"name": "viewport", "content": "width=device-width,initial-scale=1"} in parser.metas
    assert parser.titles == [expected_title]
    assert parser.main_count == 1
    assert parser.h1_outside_main == []
    assert parser.h1_in_main == [expected_h1]
    assert "<script" not in body.lower() and "style=" not in body.lower()
    if styled:
        assert {"rel": "stylesheet", "href": "/style.css"} in parser.links
        assert parser.section_in_main == 1
    else:
        assert parser.links == []
        assert parser.section_in_main == 0
    return parser


def _assert_setup_csp(headers: dict):
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "style-src 'self'" in csp
    assert "script" not in csp
    assert "unsafe-inline" not in csp
    assert headers["Cache-Control"] == "no-store"


def test_render_status_page_escapes_special_characters():
    hostile = '<script>alert("x")</script> & \'quote\''
    page = html_page.render_status_page(
        hostile,
        hostile,
        (hostile,),
        messages=[("err", hostile), ("ok", "A & B")],
        stylesheet="/style.css",
    )
    assert "<script>" not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#x27;quote&#x27;" in page
    parser = _assert_semantic_document(page, expected_title=hostile, expected_h1=hostile, styled=True)
    assert len(parser.flashes) == 2
    assert parser.flashes[0] == {"class": "flash err", "role": "alert"}
    assert parser.flashes[1] == {"class": "flash", "role": "status"}


def test_render_status_page_card_override_without_stylesheet():
    page = html_page.render_status_page("Titolo", "Intestazione", ("Testo.",), stylesheet=None, card=True)
    parser = _DocParser()
    parser.feed(page)
    assert parser.links == []
    assert parser.section_in_main == 1


def test_setup_ui_deny_responses_use_styled_html_shell(ui):  # noqa: F811
    status, headers, body = ui.b.req("GET", "/")
    assert status == 403
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Accesso negato - Mail Gateway",
        expected_h1="Accesso negato",
        styled=True,
    )
    assert ui.app.csrf not in body

    status, headers, body = ui.b.req("GET", "/oauth/callback?state=inventato&code=x")
    assert status == 400
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Accesso non riconosciuto - Mail Gateway",
        expected_h1="Accesso non riconosciuto",
        styled=True,
    )

    ui.b.login()
    status, headers, body = ui.b.post("/non-esiste", {})
    assert status == 404
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Pagina non trovata - Mail Gateway",
        expected_h1="Pagina non trovata",
        styled=True,
    )

    status, headers, body = ui.b.req("GET", "/", host="evil.test")
    assert status == 421
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Richiesta non valida - Mail Gateway",
        expected_h1="Richiesta non valida",
        styled=True,
    )


def test_setup_ui_show_app_config_error_uses_styled_html_shell(ui):  # noqa: F811
    ui.b.login()
    ui.cfg.write_text("{not-json")
    status, headers, body = ui.b.post("/refresh")
    assert status == 500
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Errore di configurazione - Mail Gateway",
        expected_h1="Errore di configurazione",
        styled=True,
    )
    assert "/var/log/mailgw.log" in body
    assert ui.app.csrf not in body


def test_setup_ui_oauth_callback_uses_styled_html_shell(ui):  # noqa: F811
    ui.b.login()
    configure_google(ui)

    # Caso riuscito
    location = start(ui)
    status, headers, body = finish(ui, location)
    assert status == 200
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Casella collegata - Mail Gateway",
        expected_h1="Casella collegata",
        styled=True,
    )
    assert "status-card ok" in body
    assert "collegata" in body and "Aggiorna" in body
    assert ui.app.csrf not in body

    # Caso errore (consenso negato)
    location = start(ui, name="gmail2")
    status, headers, body = finish(ui, location, error="access_denied")
    assert status == 400
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Collegamento non riuscito - Mail Gateway",
        expected_h1="Collegamento non riuscito",
        styled=True,
    )
    assert "status-card err" in body
    assert "Consenso negato o incompleto." in body


def test_setup_ui_quit_uses_styled_html_shell(ui):  # noqa: F811
    ui.b.login()
    status, headers, body = ui.b.post("/quit")
    assert status == 200 and ui.app.done
    _assert_setup_csp(headers)
    _assert_semantic_document(
        body,
        expected_title="Configurazione chiusa - Mail Gateway",
        expected_h1="Configurazione chiusa",
        styled=True,
    )
    assert "Chiuso. Puoi chiudere questa scheda." in body
    assert ui.app.csrf not in body


@pytest.mark.parametrize(
    "path,host_override,outcome,expected_status,expected_title,expected_h1,expected_text",
    [
        (
            "/oauth/callback?state=ok&code=123",
            None,
            (True, True),
            200,
            "Casella collegata - Mail Gateway",
            "Casella collegata",
            "Casella collegata: torna all&#x27;app.",
        ),
        (
            "/oauth/callback?state=fail&code=123",
            None,
            (True, False),
            400,
            "Collegamento non riuscito - Mail Gateway",
            "Collegamento non riuscito",
            "Collegamento non riuscito: torna all&#x27;app per i dettagli.",
        ),
        (
            "/oauth/callback?state=bad&code=123",
            None,
            (False, False),
            400,
            "Accesso non riconosciuto - Mail Gateway",
            "Accesso non riconosciuto",
            "Accesso scaduto o non riconosciuto: ricomincia dall&#x27;app.",
        ),
        (
            "/altro",
            None,
            (False, False),
            404,
            "Pagina non trovata - Mail Gateway",
            "Pagina non trovata",
            "Non trovato.",
        ),
        (
            "/oauth/callback?state=ok&code=123",
            "evil.test",
            (True, True),
            404,
            "Pagina non trovata - Mail Gateway",
            "Pagina non trovata",
            "Non trovato.",
        ),
    ],
)
def test_appapi_callback_responses_use_shared_html_shell_and_strict_csp(
    path, host_override, outcome, expected_status, expected_title, expected_h1, expected_text
):
    class _StubApi:
        def finish_callback(self, query):
            return outcome

    server = appapi._Server(("127.0.0.1", 0), appapi._Callback)
    server.api = _StubApi()
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        host = host_override or f"127.0.0.1:{port}"
        conn.request("GET", path, headers={"Host": host})
        resp = conn.getresponse()
        headers = dict(resp.getheaders())
        body = resp.read().decode("utf-8")
        status = resp.status
        conn.close()
    finally:
        thread.join(timeout=5)
        server.server_close()

    assert status == expected_status
    assert headers["Content-Security-Policy"] == "default-src 'none'; style-src 'self'"
    assert headers["Cache-Control"] == "no-store"
    _assert_semantic_document(
        body,
        expected_title=expected_title,
        expected_h1=expected_h1,
        styled=True,
    )
    assert expected_text in body
    assert "123" not in body
