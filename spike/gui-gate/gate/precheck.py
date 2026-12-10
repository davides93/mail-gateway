"""Valida una richiesta PRIMA di chiedere all'utente, con le stesse regole del servizio.

Usa i metodi interni di `MailService` (importato, non modificato). Restituisce il contesto che
l'app mostra e che la firma copre. Richiede Python >= 3.10.
"""
from __future__ import annotations

from mailgw import validate
from mailgw.errors import GatewayError
from mailgw.sanitize import one_line
from mailgw.service import SCHEMA, TOOL_OF_OP, check_keys

MAX_SHOWN = 300


def _no_line_breaks(text: str) -> None:
    if " " in text or " " in text:
        raise GatewayError("INVALID_ARGUMENT", "body_text contiene separatori di riga Unicode")


def make_precheck(service):
    def precheck(op: str, params: dict) -> dict:
        check_keys(SCHEMA[op], params)
        if TOOL_OF_OP[op] not in service._enabled:
            raise GatewayError("TOOL_DISABLED")
        account = validate.account_id(params["account_id"])
        provider = service._accounts.get(account)
        if provider is None:
            raise GatewayError("UNKNOWN_ACCOUNT")
        context = {"account_address": provider.address}
        if op == "fetch_attachment":
            found = service._fetch_attachment(
                account, provider, {k: params[k] for k in ("message_id", "attachment_id")})
            context.update(filename=found["filename"][:MAX_SHOWN], mime_type=found["mime_type"][:MAX_SHOWN],
                           size_bytes=found["size_bytes"], sha256=found["sha256"])
            return context
        validate.recipients(params["to"], "to", 1)
        validate.recipients(params.get("cc", []), "cc", 0)
        validate.draft_subject(params["subject"])
        _no_line_breaks(validate.draft_body(params["body_text"]))
        if "reply_to_message_id" in params:
            if not provider.supports_reply:
                raise GatewayError("INVALID_ARGUMENT", "reply non supportata per questo account")
            _, original = service._load(account, provider, params["reply_to_message_id"])
            context.update(reply_from=one_line(original.sender)[:MAX_SHOWN],
                           reply_subject=one_line(original.subject)[:MAX_SHOWN])
        return context

    return precheck
