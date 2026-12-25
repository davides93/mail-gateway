"""Test per read_attachment_text: allowlist MIME, charset, clean_text, paginazione, Gate e --read-only."""

import base64
import hashlib
import http.client
import json
import os
import threading
from email.message import EmailMessage

import pytest

from mailgw import gate as gatemod
from mailgw import mime
from mailgw.errors import GatewayError
from mailgw.gate import DEFAULT_MODES, Gate
from mailgw.history import History
from mailgw.limits import Window
from mailgw.providers.base import Fetched, Summary
from mailgw.sanitize import NOTICE
from mailgw.service import (
    ALL_TOOLS,
    DEFAULT_MAX_TEXT_ATTACHMENT_BYTES,
    SAFE_TEXT_EXTENSIONS,
    SAFE_TEXT_MIME_TYPES,
    MailService,
)
from mailgw_proxy.attachments import ACTIVE, AttachmentStore
from mailgw_proxy.http_transport import StreamableHttpServer
from mailgw_proxy.mcp import READ_ONLY_TOOLS, TOOLS, McpProxy


def _build_email_with_attachments(
    attachments: list[tuple[str, str, bytes, str | None]],
) -> bytes:
    """Costruisce un'email RFC 5322 con corpo testo e allegati (name, mime_type, data, charset)."""
    msg = EmailMessage()
    msg["From"] = "sender@example.test"
    msg["To"] = "owner@example.test"
    msg["Subject"] = "Allegati di prova"
    msg["Date"] = "Tue, 22 Dec 2026 09:00:00 +0000"
    msg.set_content("Corpo del messaggio.")
    for name, content_type, data, charset in attachments:
        maintype, subtype = content_type.split("/", 1)
        if maintype == "text" and charset is not None:
            # Costruisce una parte testuale grezza con il charset esatto senza ricodificare i byte.
            if not msg.is_multipart():
                msg.make_mixed()
            part = EmailMessage()
            part.add_header("Content-Type", f"{content_type}; charset={charset}")
            part.add_header("Content-Disposition", "attachment", filename=name)
            part.add_header("Content-Transfer-Encoding", "base64")
            part.set_payload(base64.b64encode(data).decode("ascii"))
            msg.attach(part)
        else:
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg.as_bytes()


class _StaticProvider:
    kind = "gmail"
    address = "owner@example.test"
    supports_reply = True

    def __init__(self, raw_getter):
        self._raw_getter = raw_getter

    def search(self, criteria, limit, cursor):
        return [
            Summary(
                "n1",
                "2026-12-22T09:00:00Z",
                100,
                True,
                "Allegati",
                "sender@example.test",
                [],
                "",
            )
        ], None

    def fetch(self, native_id):
        if native_id != "n1":
            raise GatewayError("NOT_FOUND")
        raw = self._raw_getter() if callable(self._raw_getter) else self._raw_getter
        return Fetched(raw, "2026-12-22T09:00:00Z")


def _setup_service(attachments, **service_kwargs):
    raw = _build_email_with_attachments(attachments)
    service = MailService({"gm": _StaticProvider(raw)}, **service_kwargs)
    msg_id = service.dispatch("search_messages", {"account_id": "gm"})["messages"][0][
        "message_id"
    ]
    listed = service.dispatch(
        "list_attachments", {"account_id": "gm", "message_id": msg_id}
    )["attachments"]
    return service, msg_id, listed


# ---------------------------------------------------------------------------
# 1. MIME allowlist, octet-stream extensions, ACTIVE blocklist, NUL bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mime_type", sorted(SAFE_TEXT_MIME_TYPES))
def test_allowlisted_mime_types_succeed_and_mark_text_readable(mime_type):
    payload = b"riga1,valore1\nriga2,valore2\n"
    service, msg_id, listed = _setup_service([("sample.dat", mime_type, payload, None)])
    assert len(listed) == 1
    assert listed[0]["text_readable"] is True

    res = service.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": listed[0]["attachment_id"],
        },
    )
    assert res["message_id"] == msg_id
    assert res["attachment_id"] == listed[0]["attachment_id"]
    assert res["size_bytes"] == len(payload)
    assert res["sha256"] == hashlib.sha256(payload).hexdigest()
    assert res["total_chars"] == len(payload.decode("utf-8"))
    assert res["truncated"] is False
    assert res["next_offset"] is None
    assert res["untrusted_content"] == {
        "source": "email",
        "notice": NOTICE,
        "filename": "sample.dat",
        "mime_type": mime_type,
        "text": "riga1,valore1\nriga2,valore2\n",
    }


@pytest.mark.parametrize("ext", sorted(SAFE_TEXT_EXTENSIONS))
def test_octet_stream_allows_safe_text_extensions_without_nul(ext):
    payload = b"contenuto di prova\n"
    filename = f"file{ext.upper()}"  # verifica case-insensitivity
    service, msg_id, listed = _setup_service(
        [(filename, "application/octet-stream", payload, None)]
    )
    assert listed[0]["text_readable"] is True

    res = service.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": listed[0]["attachment_id"],
        },
    )
    assert res["untrusted_content"]["text"] == "contenuto di prova\n"
    assert res["untrusted_content"]["mime_type"] == "application/octet-stream"


@pytest.mark.parametrize(
    "name,mime_type,payload",
    [
        ("page.html", "text/html", b"<html><body>secret</body></html>"),
        ("doc.pdf", "application/pdf", b"%PDF-1.7\nsecret"),
        ("archive.zip", "application/zip", b"PK\x03\x04secret"),
        ("image.png", "image/png", b"\x89PNG\r\n\x1a\nsecret"),
        ("app.js", "application/javascript", b"alert('x')"),
        ("binary.bin", "application/octet-stream", b"plain ascii without ext"),
        ("doc.pdf", "application/octet-stream", b"pdf bytes"),
        ("page.html", "application/octet-stream", b"<html>hi</html>"),
        ("noext", "application/octet-stream", b"no extension"),
        ("nul.txt", "text/plain", b"hello\x00world"),
        ("nul.log", "application/octet-stream", b"line1\x00line2"),
    ],
)
def test_disallowed_or_nul_attachments_rejected_cleanly(name, mime_type, payload):
    service, msg_id, listed = _setup_service([(name, mime_type, payload, None)])
    assert listed[0]["text_readable"] is False

    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": listed[0]["attachment_id"],
            },
        )
    err = exc.value.as_dict()
    assert err["code"] == "INVALID_ARGUMENT"
    assert err["retryable"] is False
    # Non espone byte grezzi né nome file
    assert "secret" not in err["message"]
    assert name not in err["message"]


@pytest.mark.parametrize("ext", sorted(ACTIVE))
def test_active_extensions_always_rejected_even_when_text_plain(ext):
    payload = b"#!/bin/sh\necho pwned\n"
    service, msg_id, listed = _setup_service(
        [(f"payload.{ext}", "text/plain", payload, None)]
    )
    assert listed[0]["text_readable"] is False

    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": listed[0]["attachment_id"],
            },
        )
    assert exc.value.code == "INVALID_ARGUMENT"


def test_read_message_also_exposes_text_readable_metadata():
    service, msg_id, _ = _setup_service(
        [
            ("notes.txt", "text/plain", b"ok", None),
            ("doc.pdf", "application/pdf", b"%PDF", None),
            ("run.sh", "text/plain", b"echo hi", None),
        ]
    )
    msg = service.dispatch("read_message", {"account_id": "gm", "message_id": msg_id})
    assert [a["text_readable"] for a in msg["attachments"]] == [True, False, False]


# ---------------------------------------------------------------------------
# 2. Size cap, charset decoding, clean_text sanitization, pagination
# ---------------------------------------------------------------------------


def test_raw_byte_cap_rejects_oversized_text_with_limit_exceeded():
    # Default 1 MiB cap
    over_1mib = b"a" * (DEFAULT_MAX_TEXT_ATTACHMENT_BYTES + 1)
    service, msg_id, listed = _setup_service(
        [("big.log", "text/plain", over_1mib, None)]
    )
    assert listed[0]["downloadable"] is True
    assert listed[0]["text_readable"] is False
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": listed[0]["attachment_id"],
            },
        )
    assert exc.value.code == "LIMIT_EXCEEDED"

    # Stricter max_attachment_bytes also caps read_attachment_text
    service2, msg_id2, listed2 = _setup_service(
        [("small.txt", "text/plain", b"x" * 101, None)],
        max_attachment_bytes=100,
    )
    assert listed2[0]["downloadable"] is False
    assert listed2[0]["text_readable"] is False
    with pytest.raises(GatewayError) as exc2:
        service2.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id2,
                "attachment_id": listed2[0]["attachment_id"],
            },
        )
    assert exc2.value.code == "LIMIT_EXCEEDED"


def test_charset_decoding_and_invalid_charset_fallback():
    latin1_bytes = "perché caffè".encode("iso-8859-1")
    raw = _build_email_with_attachments(
        [
            ("latin.txt", "text/plain", latin1_bytes, "iso-8859-1"),
            ("badcs.txt", "text/plain", b"ciao \xff mondo", "no-such-charset-xyz"),
        ]
    )
    parsed = mime.parse(raw)
    assert parsed.attachments[0].charset == "iso-8859-1"
    assert parsed.attachments[1].charset == "no-such-charset-xyz"

    service = MailService({"gm": _StaticProvider(raw)})
    msg_id = service.dispatch("search_messages", {"account_id": "gm"})["messages"][0][
        "message_id"
    ]
    listed = service.dispatch(
        "list_attachments", {"account_id": "gm", "message_id": msg_id}
    )["attachments"]

    r0 = service.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": listed[0]["attachment_id"],
        },
    )
    assert r0["untrusted_content"]["text"] == "perché caffè"

    r1 = service.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": listed[1]["attachment_id"],
        },
    )
    assert r1["untrusted_content"]["text"] == "ciao \ufffd mondo"


def test_clean_text_sanitization_and_pagination():
    raw_text = "A\x07\x1b[31m\u202e\u200bB\r\n\tC" + ("0123456789" * 5)
    payload = raw_text.encode("utf-8")
    service, msg_id, listed = _setup_service(
        [("report.csv", "text/csv", payload, "utf-8")]
    )
    att_id = listed[0]["attachment_id"]

    # Prima pagina (max_chars=10)
    p1 = service.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": att_id,
            "offset": 0,
            "max_chars": 10,
        },
    )
    assert "\x07" not in p1["untrusted_content"]["text"]
    assert "\x1b" not in p1["untrusted_content"]["text"]
    assert "\u202e" not in p1["untrusted_content"]["text"]
    assert "\u200b" not in p1["untrusted_content"]["text"]
    assert "\r" not in p1["untrusted_content"]["text"]
    assert p1["untrusted_content"]["text"] == "A[31mB\n\tC0"
    assert p1["truncated"] is True
    assert p1["next_offset"] == 10

    # Paginazione fino alla fine
    collected = p1["untrusted_content"]["text"]
    offset = p1["next_offset"]
    while offset is not None:
        page = service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": att_id,
                "offset": offset,
                "max_chars": 20,
            },
        )
        collected += page["untrusted_content"]["text"]
        offset = page["next_offset"]
    assert collected == "A[31mB\n\tC" + ("0123456789" * 5)
    assert len(collected) == p1["total_chars"]


def test_schema_validation_and_handle_scoping():
    service, msg_id, listed = _setup_service([("a.txt", "text/plain", b"hello", None)])
    att_id = listed[0]["attachment_id"]

    # Campo sconosciuto rifiutato
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": att_id,
                "path": "/etc/passwd",
            },
        )
    assert exc.value.code == "INVALID_ARGUMENT"

    # Limiti offset / max_chars
    for bad in (
        {"offset": -1},
        {"offset": 200_001},
        {"max_chars": 0},
        {"max_chars": 20_001},
    ):
        with pytest.raises(GatewayError) as exc:
            service.dispatch(
                "read_attachment_text",
                {
                    "account_id": "gm",
                    "message_id": msg_id,
                    "attachment_id": att_id,
                    **bad,
                },
            )
        assert exc.value.code == "INVALID_ARGUMENT"

    # Handle inesistente o di altro messaggio
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": "m_wrong",
                "attachment_id": att_id,
            },
        )
    assert exc.value.code == "NOT_FOUND"


# ---------------------------------------------------------------------------
# 3. Gate: default OFF, legacy modes.json, transitions, ask + CONTENT_CHANGED
# ---------------------------------------------------------------------------


def test_gate_defaults_off_and_transitions_and_ceiling(tmp_path):
    assert DEFAULT_MODES["read_attachment_text"] == "off"

    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    # Legacy modes.json senza read_attachment_text
    legacy = {t: "free" for t in ALL_TOOLS if t != "read_attachment_text"}
    modes_file = state / "modes.json"
    modes_file.write_text(json.dumps({"modes": legacy}), encoding="utf-8")
    os.chmod(modes_file, 0o600)

    raw = _build_email_with_attachments([("note.txt", "text/plain", b"ciao", None)])
    service = MailService({"gm": _StaticProvider(raw)})
    ceiling = [frozenset(ALL_TOOLS)]
    gate = Gate(
        service,
        lambda: (b"pub-a", b"pub-c"),
        History(str(state / "history.sqlite3")),
        state_dir=str(state),
        ceiling=lambda: ceiling[0],
    )

    # Default: off -> nascosto da get_capabilities e rifiutato con TOOL_DISABLED
    assert gate.modes()["read_attachment_text"] == "off"
    assert (
        "read_attachment_text"
        not in gate.dispatch("get_capabilities", {})["enabled_tools"]
    )

    msg_id = gate.dispatch("search_messages", {"account_id": "gm"})["messages"][0][
        "message_id"
    ]
    att_id = gate.dispatch(
        "list_attachments", {"account_id": "gm", "message_id": msg_id}
    )["attachments"][0]["attachment_id"]

    with pytest.raises(GatewayError) as exc:
        gate.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": att_id,
            },
        )
    assert exc.value.code == "TOOL_DISABLED"

    # Abilita in free tramite set_mode
    gate.set_mode("read_attachment_text", "free")
    assert (
        "read_attachment_text" in gate.dispatch("get_capabilities", {})["enabled_tools"]
    )
    res = gate.dispatch(
        "read_attachment_text",
        {
            "account_id": "gm",
            "message_id": msg_id,
            "attachment_id": att_id,
        },
    )
    assert res["untrusted_content"]["text"] == "ciao"

    # Escluso dal tetto enabled_tools -> locked e off
    ceiling[0] = frozenset(ALL_TOOLS) - {"read_attachment_text"}
    assert gate.modes()["read_attachment_text"] == "off"
    assert "read_attachment_text" in gate.locked()
    assert (
        "read_attachment_text"
        not in gate.dispatch("get_capabilities", {})["enabled_tools"]
    )
    with pytest.raises(GatewayError) as exc:
        gate.set_mode("read_attachment_text", "ask")
    assert exc.value.code == "TOOL_LOCKED"


@pytest.mark.parametrize("change", ["bytes", "filename"])
def test_gate_ask_mode_precheck_and_content_changed(tmp_path, monkeypatch, change):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)

    current_payload = [b"versione 1"]
    current_filename = ["invoice.xml"]
    service = MailService(
        {
            "gm": _StaticProvider(
                lambda: _build_email_with_attachments(
                    [
                        (
                            current_filename[0],
                            "application/xml",
                            current_payload[0],
                            "utf-8",
                        ),
                        ("bad.pdf", "application/pdf", b"%PDF", None),
                    ]
                )
            )
        },
        cache_max_bytes=0,  # disabilita cache per simulare modifica lato provider
    )
    gate = Gate(
        service,
        lambda: (b"pub-a", b"pub-c"),
        History(str(state / "history.sqlite3")),
        state_dir=str(state),
        wait=0.2,
    )
    gate.set_mode("read_attachment_text", "ask")
    assert (
        "read_attachment_text" in gate.dispatch("get_capabilities", {})["enabled_tools"]
    )

    msg_id = gate.dispatch("search_messages", {"account_id": "gm"})["messages"][0][
        "message_id"
    ]
    listed = gate.dispatch(
        "list_attachments", {"account_id": "gm", "message_id": msg_id}
    )["attachments"]
    xml_id, pdf_id = listed[0]["attachment_id"], listed[1]["attachment_id"]

    # Allegato binario fallisce in precheck prima di arrivare all'approvazione
    with pytest.raises(GatewayError) as exc_pdf:
        gate.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": pdf_id,
            },
            requester="bot-a",
        )
    assert exc_pdf.value.code == "INVALID_ARGUMENT"
    assert gate.pending() == []

    # Allegato valido crea richiesta pending con contesto completo
    params = {"account_id": "gm", "message_id": msg_id, "attachment_id": xml_id}
    with pytest.raises(GatewayError) as exc_pend:
        gate.dispatch("read_attachment_text", params, requester="bot-a")
    assert exc_pend.value.code == "APPROVAL_PENDING"

    [pending] = gate.pending()
    details = json.loads(pending["details"])
    assert details["context"] == {
        "account_address": "owner@example.test",
        "filename": "invoice.xml",
        "mime_type": "application/xml",
        "size_bytes": len(b"versione 1"),
        "sha256": hashlib.sha256(b"versione 1").hexdigest(),
        "representation_sha256": service.attachment_text_digest(
            service.dispatch("read_attachment_text", params)
        ),
    }

    # Approva e verifica che l'esecuzione riesca quando SHA-256 coincide
    monkeypatch.setattr(gatemod, "verify", lambda *_a, **_kw: True)
    gate.approve(pending["nonce"], b"sig")
    ok_res = gate.dispatch("read_attachment_text", params, requester="bot-a")
    assert ok_res["untrusted_content"]["text"] == "versione 1"

    # Se il contenuto cambia tra precheck ed esecuzione, Gate._run solleva CONTENT_CHANGED
    params2 = {
        "account_id": "gm",
        "message_id": msg_id,
        "attachment_id": xml_id,
        "max_chars": 100,
    }
    with pytest.raises(GatewayError) as exc_pend2:
        gate.dispatch("read_attachment_text", params2, requester="bot-a")
    assert exc_pend2.value.code == "APPROVAL_PENDING"
    [pending2] = gate.pending()
    if change == "bytes":
        current_payload[0] = b"versione 2 alterata"
    else:
        current_filename[0] = "riepilogo.xml"
    gate.approve(pending2["nonce"], b"sig")
    with pytest.raises(GatewayError) as exc_changed:
        gate.dispatch("read_attachment_text", params2, requester="bot-a")
    assert exc_changed.value.code == "CONTENT_CHANGED"


def test_rate_limits_apply_to_read_attachment_text(tmp_path):
    raw = _build_email_with_attachments([("a.txt", "text/plain", b"hello", None)])
    service = MailService(
        {"gm": _StaticProvider(raw)},
        requests=Window(100, 60),
        fetches=Window(1, 60),
    )
    msg_id = service.dispatch("search_messages", {"account_id": "gm"})["messages"][0][
        "message_id"
    ]
    att_id = service.dispatch(
        "list_attachments", {"account_id": "gm", "message_id": msg_id}
    )["attachments"][0]["attachment_id"]

    # Prima lettura ok, seconda bloccata dal fetch limit di MailService
    assert (
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": att_id,
            },
        )["untrusted_content"]["text"]
        == "hello"
    )
    with pytest.raises(GatewayError) as exc:
        service.dispatch(
            "read_attachment_text",
            {
                "account_id": "gm",
                "message_id": msg_id,
                "attachment_id": att_id,
            },
        )
    assert exc.value.code == "RATE_LIMITED"


# ---------------------------------------------------------------------------
# 4. Proxy --read-only & Streamable HTTP without --attachments-root
# ---------------------------------------------------------------------------


def test_proxy_read_only_and_streamable_http_without_attachments_root(tmp_path):
    assert "read_attachment_text" in READ_ONLY_TOOLS
    tool_def = next(t for t in TOOLS if t["name"] == "read_attachment_text")
    assert tool_def["annotations"] == {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    }
    assert tool_def["inputSchema"]["additionalProperties"] is False

    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    raw = _build_email_with_attachments(
        [("app.log", "application/octet-stream", b"INFO started\n", None)]
    )
    service = MailService({"gm": _StaticProvider(raw)})
    gate = Gate(
        service,
        lambda: (b"pub-a", b"pub-c"),
        History(str(state / "history.sqlite3")),
        state_dir=str(state),
    )

    class DirectClient:
        def call(self, op, params):
            return gate.dispatch(op, params, requester="http-bot")

    # Nessun --attachments-root (root=None) e read_only=True
    proxy = McpProxy(DirectClient(), AttachmentStore(None, 1024 * 1024), read_only=True)

    # Default off -> assente da tools/list
    listed_off = {
        t["name"]
        for t in proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[
            "result"
        ]["tools"]
    }
    assert "read_attachment_text" not in listed_off

    # Abilita in free -> presente in tools/list anche in --read-only
    gate.set_mode("read_attachment_text", "free")
    listed_on = {
        t["name"]
        for t in proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})[
            "result"
        ]["tools"]
    }
    assert "read_attachment_text" in listed_on
    assert "save_attachment" not in listed_on
    assert "create_draft" not in listed_on

    # Verifica end-to-end via StreamableHttpServer su /mcp
    token = "secret-http-token-123456"
    server = StreamableHttpServer(("127.0.0.1", 0), proxy, token)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:

        def post_rpc(payload):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = json.dumps(payload).encode("utf-8")
            conn.request(
                "POST",
                "/mcp",
                body=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            conn.close()
            assert resp.status == 200
            return data

        search_res = post_rpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "search_messages",
                    "arguments": {"account_id": "gm"},
                },
            }
        )
        msg_id = json.loads(search_res["result"]["content"][0]["text"])["messages"][0][
            "message_id"
        ]

        att_res = post_rpc(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "list_attachments",
                    "arguments": {"account_id": "gm", "message_id": msg_id},
                },
            }
        )
        att_id = json.loads(att_res["result"]["content"][0]["text"])["attachments"][0][
            "attachment_id"
        ]

        read_res = post_rpc(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "read_attachment_text",
                    "arguments": {
                        "account_id": "gm",
                        "message_id": msg_id,
                        "attachment_id": att_id,
                    },
                },
            }
        )
        assert read_res["result"]["isError"] is False
        body = json.loads(read_res["result"]["content"][0]["text"])
        assert body["untrusted_content"]["text"] == "INFO started\n"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
