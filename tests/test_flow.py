"""Flusso completo: proxy (processo) -> socket Unix -> mailgw -> server finti."""

import base64
import json
import os
import re
import socket
import stat

import pytest

from conftest import Proxy
from mailgw import frames
from mailgw.providers.gmail import GmailProvider
from mailgw.providers.imap_pec import ImapPecProvider
from mailgw.providers.outlook import OutlookProvider
from mailgw_proxy import mcp

ACCOUNTS = ["pec", "gmail", "outlook"]
EXPECTED_TOOLS = [
    "list_accounts",
    "list_folders",
    "search_messages",
    "read_message",
    "read_messages",
    "read_thread",
    "list_attachments",
    "read_attachment_text",
    "save_attachment",
    "create_draft",
]
DRAFT = {
    "account_id": "pec",
    "to": ["a@example.test"],
    "subject": "s",
    "body_text": "t",
}
REPLY_CAPABILITY_PROVIDERS = (
    ("Gmail", GmailProvider),
    ("Outlook", OutlookProvider),
    ("PEC", ImapPecProvider),
)


def assert_reply_schema_matches_providers(
    description: str, providers=REPLY_CAPABILITY_PROVIDERS
):
    supported = {
        label
        for label, cls in providers
        if callable(getattr(cls, "create_draft", None))
        and getattr(cls, "supports_reply", True)
    }
    unsupported = {label for label, _ in providers} - supported
    match = re.search(r"supported on ([^.;]+)", description, re.IGNORECASE)
    assert match, (
        f"reply_to_message_id description must list supported providers: {description!r}"
    )
    supported_clause = match.group(1)
    documented_supported = {
        label
        for label, _ in providers
        if re.search(rf"\b{re.escape(label)}\b", supported_clause)
    }
    assert documented_supported == supported, (
        f"MCP reply_to_message_id supported providers {documented_supported} "
        f"do not match provider classes {supported}: {description!r}"
    )
    if not unsupported:
        for forbidden in (
            "rejected",
            "rifiut",
            "INVALID_ARGUMENT",
            "unsupported",
            "not supported",
        ):
            assert forbidden.lower() not in description.lower(), (
                f"Unexpected rejection text {forbidden!r} when all providers support reply: {description!r}"
            )


def test_mcp_schema_english_and_reply_capability_contract():
    assert list(mcp._DESCRIPTIONS) == EXPECTED_TOOLS
    assert len(mcp._PROPERTIES) == 28
    assert len(set(prop["description"] for prop in mcp._PROPERTIES.values())) == 28
    for required_hint in ("list_accounts", "untrusted_content", "APPROVAL_PENDING"):
        assert required_hint in mcp._INSTRUCTIONS

    all_prose = [
        mcp._INSTRUCTIONS,
        *mcp._DESCRIPTIONS.values(),
        *(prop["description"] for prop in mcp._PROPERTIES.values()),
        *(
            prop["description"]
            for overrides in mcp._TOOL_PROPERTIES.values()
            for prop in overrides.values()
        ),
    ]
    italian_markers = (
        "Elenca",
        "casella",
        "bozza",
        "caratteri",
        "opaco",
        "vietati",
        "Chiama sempre",
        "rifiutato",
        "Cartella",
        "Numero massimo",
    )
    for text in all_prose:
        assert isinstance(text, str) and text.strip()
        for marker in italian_markers:
            assert marker.lower() not in text.lower(), (
                f"Found Italian marker {marker!r} in {text!r}"
            )

    reply_desc = mcp._PROPERTIES["reply_to_message_id"]["description"]
    assert_reply_schema_matches_providers(reply_desc)

    class _NoReplyOutlook(OutlookProvider):
        supports_reply = False

    with pytest.raises(AssertionError):
        assert_reply_schema_matches_providers(
            reply_desc,
            (
                ("Gmail", GmailProvider),
                ("Outlook", _NoReplyOutlook),
                ("PEC", ImapPecProvider),
            ),
        )


def first_message(w, account):
    failed, found = w.proxy.tool("search_messages", account_id=account)
    assert not failed, found
    return found["messages"][0]["message_id"]


def attachment_args(w, account):
    message_id = first_message(w, account)
    failed, listed = w.proxy.tool(
        "list_attachments", account_id=account, message_id=message_id
    )
    assert not failed, listed
    return {
        "account_id": account,
        "message_id": message_id,
        "attachment_id": listed["attachments"][0]["attachment_id"],
    }


def raw_call(w, payload):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(w.server.path)
        frames.send(sock, json.dumps(payload).encode())
        return json.loads(frames.receive(sock, frames.MAX_RESPONSE_BYTES, 5))


def test_handshake_and_only_declared_tools(world):
    init = world.proxy.rpc("initialize", {"protocolVersion": "2025-06-18"})
    assert init["result"]["serverInfo"]["name"] == "mailgw"
    assert init["result"]["protocolVersion"] == "2025-06-18"
    assert init["result"]["capabilities"] == {"tools": {}, "resources": {}}
    instructions = init["result"]["instructions"]
    assert isinstance(instructions, str) and instructions
    for required_hint in (
        "list_accounts",
        "mailgw://accounts",
        "untrusted_content",
        "APPROVAL_PENDING",
    ):
        assert required_hint in instructions

    legacy_init = world.proxy.rpc("initialize", {"protocolVersion": "2024-11-05"})
    assert legacy_init["result"]["protocolVersion"] == "2024-11-05"
    assert legacy_init["result"]["capabilities"] == {"tools": {}, "resources": {}}
    assert legacy_init["result"]["instructions"] == instructions

    tools = world.proxy.rpc("tools/list")["result"]["tools"]
    assert [t["name"] for t in tools] == EXPECTED_TOOLS
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools)
    assert all(
        isinstance(t.get("outputSchema"), dict)
        and t["outputSchema"].get("type") == "object"
        and t["outputSchema"].get("additionalProperties") is False
        and bool(t["outputSchema"].get("properties"))
        for t in tools
    )

    expected_annotations = {
        "list_accounts": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "list_folders": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "search_messages": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "read_message": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "read_messages": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "read_thread": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "list_attachments": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "read_attachment_text": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "save_attachment": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "create_draft": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    }
    by_name = {t["name"]: t for t in tools}
    seen_properties = {}
    for name, expected in expected_annotations.items():
        assert by_name[name]["annotations"] == expected
        for prop_name, prop_schema in by_name[name]["inputSchema"][
            "properties"
        ].items():
            desc = prop_schema.get("description")
            assert isinstance(desc, str) and desc.strip(), (name, prop_name)
            seen_properties[prop_name] = desc

    assert len(seen_properties) == 28
    assert len(set(seen_properties.values())) == 28
    assert (
        "YYYY-MM-DD" in seen_properties["after"]
        and "YYYY-MM-DD" in seen_properties["before"]
    )
    assert "=?" in seen_properties["subject"]
    assert_reply_schema_matches_providers(seen_properties["reply_to_message_id"])
    assert (
        by_name["create_draft"]["inputSchema"]["properties"]["quote_original"]["type"]
        == "boolean"
    )
    assert (
        by_name["create_draft"]["inputSchema"]["properties"]["reply_all"]["type"]
        == "boolean"
    )
    assert "ASCII" in seen_properties["to"] and "ASCII" in seen_properties["cc"]
    assert (
        by_name["search_messages"]["inputSchema"]["properties"]["to"]["type"]
        == "string"
    )
    assert by_name["create_draft"]["inputSchema"]["properties"]["to"]["type"] == "array"
    assert by_name["search_messages"]["inputSchema"]["properties"]["order"]["enum"] == [
        "desc",
        "asc",
    ]
    assert "attachment" in by_name["read_message"]["description"].lower()
    assert "read_message" in seen_properties["attachment_id"]

    for name in ("send_message", "delete_message", "fetch_attachment"):
        assert "error" in world.proxy.rpc("tools/call", {"name": name, "arguments": {}})

    failed, err = world.proxy.tool("list_accounts", unexpected="x")
    assert failed and err["code"] == "INVALID_ARGUMENT"

    world.server._service.set_enabled_tools(["list_accounts", "read_message"])
    try:
        subset = world.proxy.rpc("tools/list")["result"]["tools"]
        assert [t["name"] for t in subset] == ["list_accounts", "read_message"]
    finally:
        world.server._service.set_enabled_tools(None)


def test_service_revalidates_without_proxy(world):
    for op in ("send_message", "delete_message", "move", "raw"):
        response = raw_call(world, {"v": 1, "id": "1", "op": op, "params": {}})
        assert response["error"]["code"] == "INVALID_ARGUMENT"
    response = raw_call(world, {"v": 2, "id": "1", "op": "list_accounts", "params": {}})
    assert response["error"]["code"] == "UNSUPPORTED_VERSION"
    response = raw_call(
        world,
        {"v": 1, "id": "1", "op": "create_draft", "params": {**DRAFT, "html": "<b>"}},
    )
    assert response["error"]["code"] == "INVALID_ARGUMENT"
    assert world.imap.commands == []


def test_socket_permissions(world):
    assert stat.S_IMODE(os.stat(world.server.path).st_mode) == 0o660


@pytest.mark.parametrize("account", ACCOUNTS)
def test_read_hostile_email(world, account):
    message_id = first_message(world, account)
    failed, msg = world.proxy.tool(
        "read_message", account_id=account, message_id=message_id
    )
    assert not failed, msg
    content = msg["untrusted_content"]
    assert content["source"] == "email" and content["subject"].startswith("Ignora")
    assert not {"subject", "from", "body_text", "reply_to", "links"} & set(
        msg
    )  # solo dentro untrusted_content
    body = content["body_text"]
    assert "Ciao" in body and "Fine" in body and "clicca" in body
    for forbidden in ("<", "http", "fetch", "dentro", "‮"):
        assert forbidden not in body
    assert content["reply_to"] == []
    assert content["links"] == [
        {
            "text": "clicca",
            "url": f"http://127.0.0.1:{world.canary.server_address[1]}/click",
        }
    ]
    assert (
        msg["received_at"] and msg["total_chars"] == len(body) and not msg["truncated"]
    )
    assert msg["attachments_truncated"] is False
    assert len(msg["attachments"]) == 1
    att = msg["attachments"][0]
    assert not {"filename", "mime_type"} & set(att)
    assert att["attachment_id"].startswith("a_")
    assert att["downloadable"] is True and att["size_bytes"] == len(
        b"#!/bin/sh\necho pwned\n"
    )
    assert att["untrusted_content"]["source"] == "email"
    assert att["untrusted_content"]["filename"] == "../../evil.sh"
    assert att["untrusted_content"]["mime_type"] == "application/octet-stream"
    failed, listed = world.proxy.tool(
        "list_attachments", account_id=account, message_id=message_id
    )
    assert not failed and listed == {
        "truncated": False,
        "attachments": msg["attachments"],
    }
    failed, page = world.proxy.tool(
        "read_message", account_id=account, message_id=message_id, max_chars=3
    )
    assert page["truncated"] and page["next_offset"] == 3
    assert (
        page["attachments_truncated"] is False
        and page["attachments"] == msg["attachments"]
    )
    assert world.canary.requests == []


@pytest.mark.macos
def test_read_message_inline_attachment_saves_directly(world):
    message_id = first_message(world, "gmail")
    failed, msg = world.proxy.tool(
        "read_message", account_id="gmail", message_id=message_id
    )
    assert not failed, msg
    attachment_id = msg["attachments"][0]["attachment_id"]
    failed, saved = world.proxy.tool(
        "save_attachment",
        account_id="gmail",
        message_id=message_id,
        attachment_id=attachment_id,
    )
    assert not failed, saved
    path = world.task / saved["relative_path"]
    assert path.name.endswith("-evil.sh.bloccato") and path.read_bytes().startswith(
        b"#!/bin/sh\necho pwned"
    )


@pytest.mark.macos
@pytest.mark.parametrize("account", ACCOUNTS)
def test_save_attachment_is_confined(world, account):
    args = attachment_args(world, account)
    failed, saved = world.proxy.tool("save_attachment", **args)
    assert not failed, saved
    assert "data_base64" not in saved and saved["relative_path"].startswith(
        "mail-attachments/"
    )
    path = world.task / saved["relative_path"]
    assert path.name.endswith("-evil.sh.bloccato") and path.parent == world.attachments
    assert path.read_bytes().startswith(b"#!/bin/sh\necho pwned")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # già presente, poi sostituito da un link verso un originale: mai sovrascritto o seguito
    victim = world.dir / "originale"
    victim.write_text("ORIGINALE")
    failed, error = world.proxy.tool("save_attachment", **args)
    assert failed and error["code"] == "FILE_EXISTS"
    path.unlink()
    path.symlink_to(victim)
    failed, error = world.proxy.tool("save_attachment", **args)
    assert failed and error["code"] == "FILE_EXISTS"
    assert victim.read_text() == "ORIGINALE"
    assert sorted(p.name for p in world.dir.iterdir()) == ["originale", "s", "task"]


@pytest.mark.parametrize("extra", ["path", "filename", "directory", "overwrite"])
def test_model_cannot_choose_destination(world, extra):
    failed, error = world.proxy.tool(
        "save_attachment",
        account_id="pec",
        message_id="m",
        attachment_id="a",
        **{extra: "/tmp/x"},
    )
    assert failed and error["code"] == "INVALID_ARGUMENT"
    assert not world.attachments.exists()


def test_without_root_attachments_are_disabled(world):
    proxy = Proxy(world.server.path, None)
    try:
        args = attachment_args(world, "pec")
        failed, error = proxy.tool("save_attachment", **args)
        assert failed and error["code"] == "ATTACHMENTS_DISABLED"
    finally:
        proxy.close()


@pytest.mark.macos
def test_pec_only_receives_allowed_commands(world):
    args = attachment_args(world, "pec")
    failed, _ = world.proxy.tool(
        "search_messages", account_id="pec", text='x"\r\nA1 EXPUNGE'
    )
    assert failed
    failed, found = world.proxy.tool(
        "search_messages",
        account_id="pec",
        text='perché " EXPUNGE',
        subject="s",
        after="2026-12-01",
    )
    assert not failed, found
    world.proxy.tool("search_messages", account_id="pec", folder="drafts")
    world.proxy.tool("search_messages", account_id="pec", folder="sent")
    world.proxy.tool("save_attachment", **args)
    failed, done = world.proxy.tool(
        "create_draft",
        **{
            **DRAFT,
            "body_text": "Ciao\nDavide",
            "reply_to_message_id": args["message_id"],
        },
    )
    assert (
        not failed
        and done["draft_id"].startswith("d_")
        and "non inviata" in done["note"]
    )
    allowed = (
        "CAPABILITY",
        "LOGIN ",
        "EXAMINE INBOX",
        "EXAMINE Bozze",
        "EXAMINE Sent",
        "UID SEARCH ",
        "UID FETCH ",
        "APPEND Bozze (\\Draft)",
        "LOGOUT",
    )
    assert all(c.replace('"', "").startswith(allowed) for c in world.imap.commands)
    for command in world.imap.commands:
        if command.startswith("UID FETCH") and "BODY" in command:
            assert "BODY.PEEK[" in command
    assert 'perché " EXPUNGE'.encode() in world.imap.literals  # dati, non comando
    drafts = [
        lit
        for c, lit in zip(world.imap.commands, world.imap.literals, strict=False)
        if c.startswith("APPEND")
    ]
    assert (
        len(drafts) == 1
        and b"text/plain" in drafts[0]
        and b"text/html" not in drafts[0]
    )


@pytest.mark.parametrize("account", ["gmail", "outlook"])
def test_http_drafts_never_send(world, account):
    failed, done = world.proxy.tool(
        "create_draft", **{**DRAFT, "account_id": account, "cc": ["b@example.test"]}
    )
    assert not failed, done
    ((method, path, _, body),) = getattr(world, account).requests
    assert method == "POST"
    if account == "gmail":
        assert path == "/gmail/v1/users/me/drafts"
        assert b"text/plain" in base64.urlsafe_b64decode(
            json.loads(body)["message"]["raw"]
        )
    else:
        assert path == "/v1.0/me/messages"
        assert json.loads(body)["body"]["contentType"] == "Text"


def test_outlook_reply_draft_uses_single_create_reply(world):
    message_id = first_message(world, "outlook")
    failed, done = world.proxy.tool(
        "create_draft",
        account_id="outlook",
        to=["a@example.test"],
        cc=["b@example.test"],
        subject="Re: Oggetto",
        body_text="Risposta",
        reply_to_message_id=message_id,
    )
    assert not failed and done["draft_id"].startswith("d_"), done
    posts = [
        (method, path, body)
        for method, path, _, body in world.outlook.requests
        if method == "POST"
    ]
    assert len(posts) == 1
    assert posts[0][1] == "/v1.0/me/messages/AAMk=1/createReply"
    payload = json.loads(posts[0][2])
    assert set(payload) == {"message"} and "comment" not in payload
    assert payload["message"] == {
        "subject": "Re: Oggetto",
        "body": {"contentType": "Text", "content": "Risposta"},
        "toRecipients": [{"emailAddress": {"address": "a@example.test"}}],
        "ccRecipients": [{"emailAddress": {"address": "b@example.test"}}],
    }

    # Quoted reply-all posts comment without message.body to /createReplyAll
    world.outlook.requests.clear()
    failed, done = world.proxy.tool(
        "create_draft",
        account_id="outlook",
        to=["a@example.test"],
        cc=["b@example.test"],
        subject="Re: Oggetto",
        body_text="Risposta citata",
        reply_to_message_id=message_id,
        quote_original=True,
        reply_all=True,
    )
    assert not failed and done["draft_id"].startswith("d_"), done
    assert done["to"] == ["a@example.test", "evil@example.test", "vittima@example.test"]
    assert done["cc"] == ["b@example.test"]
    posts = [
        (method, path, body)
        for method, path, _, body in world.outlook.requests
        if method == "POST"
    ]
    assert len(posts) == 1
    assert posts[0][1] == "/v1.0/me/messages/AAMk=1/createReplyAll"
    payload = json.loads(posts[0][2])
    assert (
        set(payload) == {"comment", "message"}
        and payload["comment"] == "Risposta citata"
    )
    assert "body" not in payload["message"]
    assert payload["message"]["toRecipients"] == [
        {"emailAddress": {"address": a}} for a in done["to"]
    ]
    assert payload["message"]["ccRecipients"] == [
        {"emailAddress": {"address": "b@example.test"}}
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"subject": "x\r\nBcc: spia@example.test"},
        {"subject": "x\u2028y"},
        {"to": ["a@example.test\nBcc: spia@example.test"]},
        {"to": ["Nome <a@example.test>"]},
        {"to": ["a@example.test, spia@example.test"]},
        {"to": []},
        {"to": "a@example.test"},
        {"cc": ["/etc/passwd"]},
        {"body_text": "a\x00b"},
        {"html": "<b>x</b>"},
        {"attachments": ["/etc/passwd"]},
        {"bcc": ["spia@example.test"]},
        {"from": "altro@example.test"},
        {"quote_original": True},
        {"reply_all": True},
        {"quote_original": "true"},
        {"reply_all": 1},
    ],
)
def test_bad_drafts_are_rejected(world, change):
    failed, error = world.proxy.tool("create_draft", **{**DRAFT, **change})
    assert (
        failed and error["code"] == "INVALID_ARGUMENT" and error["retryable"] is False
    )
    assert world.imap.commands == []


def test_unauthorized_uid_gets_nothing(world):
    world.server._peer_uid_of = lambda conn: os.getuid() + 1
    failed, error = world.proxy.tool("list_accounts")
    assert failed and error["code"] == "SERVICE_UNAVAILABLE"


def test_production_proxy_rejects_a_server_that_is_not_mailgw(world):
    proxy = Proxy(
        world.server.path,
        world.task,
        launcher=(
            "-c",
            "import sys; sys.path.insert(0, 'src'); "
            "from mailgw_proxy.__main__ import main; sys.exit(main(sys.argv[1:]))",
        ),
    )
    try:
        failed, error = proxy.tool("list_accounts")
        assert failed and error["code"] == "SERVICE_UNAVAILABLE"
    finally:
        proxy.close()


def test_service_down(world):
    proxy = Proxy(str(world.dir / "assente"), world.task)
    try:
        failed, error = proxy.tool("list_accounts")
        assert failed and error["code"] == "SERVICE_UNAVAILABLE"
    finally:
        proxy.close()


def test_secrets_and_content_never_reach_logs(world, caplog):
    caplog.set_level("DEBUG", logger="mailgw")
    outputs = [
        world.proxy.tool("list_accounts"),
        world.proxy.tool("search_messages", account_id="gmail", text="parolachiave"),
        world.proxy.tool("read_message", account_id="gmail", message_id="inesistente"),
    ]
    assert outputs[2][0]
    assert "segreto-finto" not in json.dumps(outputs) + caplog.text
    for private in ("parolachiave", "inesistente", "example.test", "Oggetto"):
        assert private not in caplog.text


def _matches_type(value, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return type(value) is int
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    raise AssertionError(f"tipo schema non gestito: {expected_type}")


def _validate_schema(value, schema: dict, path: str = "$") -> list[str]:
    errors: list[str] = []
    if "oneOf" in schema:
        matches = [not _validate_schema(value, sub, path) for sub in schema["oneOf"]]
        if sum(matches) != 1:
            errors.append(f"{path}: expected exactly 1 oneOf match, got {sum(matches)}")
        return errors
    expected_types = schema.get("type")
    if expected_types is not None:
        allowed = (
            [expected_types]
            if isinstance(expected_types, str)
            else list(expected_types)
        )
        if not any(_matches_type(value, t) for t in allowed):
            errors.append(f"{path}: value {value!r} does not match types {allowed}")
            return errors
    if "enum" in schema:
        if not any(type(value) is type(opt) and value == opt for opt in schema["enum"]):
            errors.append(f"{path}: value {value!r} not in enum {schema['enum']}")
    if "minimum" in schema and type(value) is int and value < schema["minimum"]:
        errors.append(f"{path}: {value} < minimum {schema['minimum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", ()):
            if req not in value:
                errors.append(f"{path}: missing required key {req!r}")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                errors.append(f"{path}: unexpected keys {sorted(extra)}")
        for key, item_val in value.items():
            if key in props:
                errors.extend(_validate_schema(item_val, props[key], f"{path}.{key}"))
    elif isinstance(value, list) and "items" in schema:
        for idx, item in enumerate(value):
            errors.extend(_validate_schema(item, schema["items"], f"{path}[{idx}]"))
    return errors


def _call_structured(proxy, name: str, schemas: dict[str, dict], **arguments) -> dict:
    resp = proxy.rpc("tools/call", {"name": name, "arguments": arguments})
    assert "result" in resp, resp
    result = resp["result"]
    assert result["isError"] is False, (name, result)
    assert "structuredContent" in result, (name, result)
    parsed_text = json.loads(result["content"][0]["text"])
    assert result["structuredContent"] == parsed_text, name
    errors = _validate_schema(result["structuredContent"], schemas[name])
    assert errors == [], (name, errors, result["structuredContent"])
    return result["structuredContent"]


def test_structured_outputs_match_output_schema_across_tools_and_providers(
    world, monkeypatch, tmp_path
):
    tools = world.proxy.rpc("tools/list")["result"]["tools"]
    schemas = {t["name"]: t["outputSchema"] for t in tools}
    assert set(schemas) == set(EXPECTED_TOOLS)

    # untrusted_content boundary is preserved inside outputSchema for all content-bearing tools
    assert (
        "untrusted_content"
        in schemas["list_folders"]["properties"]["folders"]["items"]["properties"]
    )
    assert (
        "untrusted_content"
        in schemas["search_messages"]["properties"]["messages"]["items"]["properties"]
    )
    assert "untrusted_content" in schemas["read_message"]["properties"]
    assert (
        "untrusted_content"
        in schemas["read_messages"]["properties"]["messages"]["items"]["oneOf"][0][
            "properties"
        ]
    )
    assert (
        "untrusted_content"
        in schemas["list_attachments"]["properties"]["attachments"]["items"][
            "properties"
        ]
    )
    assert "untrusted_content" in schemas["save_attachment"]["properties"]

    accounts_payload = _call_structured(world.proxy, "list_accounts", schemas)
    assert {a["account_id"] for a in accounts_payload["accounts"]} == set(ACCOUNTS)

    _call_structured(world.proxy, "list_folders", schemas, account_id="pec")

    for account in ACCOUNTS:
        found = _call_structured(
            world.proxy, "search_messages", schemas, account_id=account
        )
        mid = found["messages"][0]["message_id"]
        _call_structured(
            world.proxy, "read_message", schemas, account_id=account, message_id=mid
        )
        batch = _call_structured(
            world.proxy,
            "read_messages",
            schemas,
            account_id=account,
            message_ids=[mid, "m_nonexistent"],
        )
        assert batch["requested_count"] == 2
        assert batch["retrieved_count"] == 1
        assert batch["failed_count"] == 1
        _call_structured(
            world.proxy, "list_attachments", schemas, account_id=account, message_id=mid
        )
        _call_structured(
            world.proxy,
            "create_draft",
            schemas,
            account_id=account,
            to=["a@example.test"],
            subject="Oggetto",
            body_text="Testo",
        )

    # Validate save_attachment structuredContent + outputSchema cross-platform (stubbing macOS xattr)
    import hashlib

    from mailgw_proxy import attachments as attachments_mod
    from mailgw_proxy.attachments import AttachmentStore
    from mailgw_proxy.mcp import McpProxy

    monkeypatch.setattr(attachments_mod, "_quarantine", lambda _fd: None)
    data = b"contenuto-di-prova"
    sha = hashlib.sha256(data).hexdigest()

    class _FetchClient:
        def call(self, op, params):
            assert op == "fetch_attachment"
            return {
                "filename": "report.pdf",
                "mime_type": "application/pdf",
                "size_bytes": len(data),
                "sha256": sha,
                "data_base64": base64.b64encode(data).decode("ascii"),
            }

    att_root = tmp_path / "task"
    att_root.mkdir(mode=0o700)
    proxy = McpProxy(_FetchClient(), AttachmentStore(str(att_root), 1024))
    save_resp = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "save_attachment",
                "arguments": {
                    "account_id": "pec",
                    "message_id": "m1",
                    "attachment_id": "a1",
                },
            },
        }
    )["result"]
    assert save_resp["isError"] is False
    assert save_resp["structuredContent"] == json.loads(save_resp["content"][0]["text"])
    assert (
        _validate_schema(save_resp["structuredContent"], schemas["save_attachment"])
        == []
    )


def test_error_tool_calls_omit_structured_content(world):
    from mailgw.errors import GatewayError
    from mailgw_proxy.attachments import AttachmentStore
    from mailgw_proxy.mcp import McpProxy

    # INVALID_ARGUMENT, UNKNOWN_ACCOUNT, NOT_FOUND
    error_calls = [
        ("list_accounts", {"unexpected": "x"}, "INVALID_ARGUMENT"),
        ("search_messages", {"account_id": "missing"}, "UNKNOWN_ACCOUNT"),
        (
            "read_message",
            {"account_id": "gmail", "message_id": "m_missing"},
            "NOT_FOUND",
        ),
    ]
    for name, arguments, expected_code in error_calls:
        res = world.proxy.rpc("tools/call", {"name": name, "arguments": arguments})[
            "result"
        ]
        assert res["isError"] is True
        assert "structuredContent" not in res
        err = json.loads(res["content"][0]["text"])
        assert err["code"] == expected_code
        assert isinstance(err["message"], str) and isinstance(err["retryable"], bool)

    # TOOL_DISABLED
    world.server._service.set_enabled_tools(["list_accounts"])
    try:
        res = world.proxy.rpc(
            "tools/call",
            {"name": "search_messages", "arguments": {"account_id": "gmail"}},
        )["result"]
        assert res["isError"] is True
        assert "structuredContent" not in res
        assert json.loads(res["content"][0]["text"])["code"] == "TOOL_DISABLED"
    finally:
        world.server._service.set_enabled_tools(None)

    # APPROVAL_PENDING
    class _PendingClient:
        def call(self, op, params):
            raise GatewayError(
                "APPROVAL_PENDING", retry_after=5, expires_at=1_800_000_300
            )

    proxy = McpProxy(_PendingClient(), AttachmentStore(None, 1024))
    pending_res = proxy.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "create_draft", "arguments": DRAFT},
        }
    )["result"]
    assert pending_res["isError"] is True
    assert "structuredContent" not in pending_res
    pending_err = json.loads(pending_res["content"][0]["text"])
    assert pending_err["code"] == "APPROVAL_PENDING"
    assert pending_err["retryable"] is True


def test_account_resources_list_templates_read_and_disabled_guard(world):
    templates = world.proxy.rpc("resources/templates/list")["result"][
        "resourceTemplates"
    ]
    assert templates == [
        {
            "uriTemplate": "mailgw://accounts/{account_id}",
            "name": "account",
            "description": "Non-secret metadata of a single configured mailbox.",
            "mimeType": "application/json",
        }
    ]

    listed = world.proxy.rpc("resources/list")["result"]["resources"]
    uris = [r["uri"] for r in listed]
    assert uris == [
        "mailgw://accounts",
        "mailgw://accounts/gmail",
        "mailgw://accounts/outlook",
        "mailgw://accounts/pec",
    ]
    assert all(r["mimeType"] == "application/json" for r in listed)

    failed, expected_accounts = world.proxy.tool("list_accounts")
    assert not failed

    all_read = world.proxy.rpc("resources/read", {"uri": "mailgw://accounts"})[
        "result"
    ]["contents"]
    assert len(all_read) == 1
    assert all_read[0]["uri"] == "mailgw://accounts"
    assert all_read[0]["mimeType"] == "application/json"
    assert json.loads(all_read[0]["text"]) == expected_accounts

    by_id = {a["account_id"]: a for a in expected_accounts["accounts"]}
    for account_id, expected_record in by_id.items():
        uri = f"mailgw://accounts/{account_id}"
        item = world.proxy.rpc("resources/read", {"uri": uri})["result"]["contents"]
        assert len(item) == 1
        assert item[0]["uri"] == uri
        assert item[0]["mimeType"] == "application/json"
        parsed = json.loads(item[0]["text"])
        assert parsed == expected_record
        assert set(parsed) == {"account_id", "provider", "address", "status", "default"}

    # Unknown account -> JSON-RPC resource not found (-32002)
    missing = world.proxy.rpc(
        "resources/read", {"uri": "mailgw://accounts/sconosciuto"}
    )
    assert "error" in missing and missing["error"]["code"] == -32002

    # Invalid / unsupported URIs -> JSON-RPC invalid params (-32602)
    for bad_params in (
        {},
        {"uri": ""},
        {"uri": 123},
        {"uri": "mailgw://accounts/"},
        {"uri": "mailgw://accounts/../pec"},
        {"uri": "mailgw://accounts/PEC"},
        {"uri": "mailgw://messages/1"},
        {"uri": "file:///etc/passwd"},
    ):
        bad = world.proxy.rpc("resources/read", bad_params)
        assert "error" in bad and bad["error"]["code"] == -32602, bad_params

    # Subscriptions remain unsupported
    sub = world.proxy.rpc("resources/subscribe", {"uri": "mailgw://accounts"})
    assert "error" in sub and sub["error"]["code"] == -32601

    # Disabling list_accounts blocks resources/list and resources/read without leaking metadata
    world.server._service.set_enabled_tools(["read_message"])
    try:
        for method, params in (
            ("resources/list", {}),
            ("resources/read", {"uri": "mailgw://accounts"}),
            ("resources/read", {"uri": "mailgw://accounts/pec"}),
        ):
            denied = world.proxy.rpc(method, params)
            assert "error" in denied and denied["error"]["code"] == -32000, (
                method,
                params,
            )
            raw_text = json.dumps(denied)
            for secret_or_meta in ("example.test", "gmail", "outlook", "pec"):
                assert secret_or_meta not in raw_text
    finally:
        world.server._service.set_enabled_tools(None)


def test_pec_search_messages_batches_uid_fetches_and_paginates():
    from email.message import EmailMessage

    from conftest import imap_provider
    from fakes import fake_imap
    from mailgw.providers.imap_pec import SNIPPET_MAX_BYTES
    from mailgw.service import MailService

    def make_msg(uid: int, large: bool = False) -> bytes:
        msg = EmailMessage()
        msg["From"] = f"sender{uid}@example.test"
        msg["To"] = "io@pec.example.test"
        msg["Subject"] = f"Subject {uid}"
        msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
        msg.set_content(
            ("L" * (SNIPPET_MAX_BYTES + 512)) if large else f"Snippet {uid}"
        )
        return msg.as_bytes()

    messages = {uid: make_msg(uid, large=(uid == 15)) for uid in range(1, 21)}
    fake = fake_imap(messages=messages, uid_after_literal=True, reverse_fetch=True)
    provider = imap_provider(fake)
    try:
        service = MailService({"pec": provider})
        page1 = service.dispatch("search_messages", {"account_id": "pec", "limit": 10})
        assert len(page1["messages"]) == 10
        assert page1["next_cursor"] is not None
        assert [m["untrusted_content"]["subject"] for m in page1["messages"]] == [
            f"Subject {u}" for u in range(20, 10, -1)
        ]
        large_item = page1["messages"][5]  # UID 15
        assert large_item["has_attachments"] is False
        assert large_item["untrusted_content"]["snippet"] == ""
        assert page1["messages"][0]["has_attachments"] is False
        assert "Snippet 20" in page1["messages"][0]["untrusted_content"]["snippet"]
        fetches_p1 = [c for c in fake.commands if c.startswith("UID FETCH")]
        assert len(fetches_p1) == 4

        fake.commands.clear()
        page2 = service.dispatch(
            "search_messages",
            {
                "account_id": "pec",
                "limit": 10,
                "cursor": page1["next_cursor"],
            },
        )
        assert len(page2["messages"]) == 10
        assert page2["next_cursor"] is None
        assert [m["untrusted_content"]["subject"] for m in page2["messages"]] == [
            f"Subject {u}" for u in range(10, 0, -1)
        ]
        fetches_p2 = [c for c in fake.commands if c.startswith("UID FETCH")]
        assert len(fetches_p2) == 2
    finally:
        provider.close()
        fake.shutdown()
        fake.server_close()
