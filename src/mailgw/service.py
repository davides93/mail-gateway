"""Le sole sette operazioni (CONTRACT.md §4). Chiavi sconosciute = rifiuto."""
import base64
import hashlib
import secrets
import time

from . import mime, validate
from .errors import GatewayError
from .handles import Handles
from .limits import Window
from .providers.base import FOLDERS, MAX_MESSAGE_BYTES, Criteria, Draft
from .sanitize import MAX_BODY_CHARS, one_line, untrusted_content

DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_LISTED_ATTACHMENTS = 50
MAX_SHOWN = 300     # campi del contesto mostrato dall'app
MAX_BATCH_MESSAGES = 10
DEFAULT_BATCH_MAX_CHARS = 2_000
DEFAULT_BATCH_MAX_TOTAL_CHARS = 8_000
BATCH_DEADLINE_SECONDS = 45.0

# operazione -> (obbligatori, facoltativi)
SCHEMA = {
    "list_accounts": ((), ()),
    "search_messages": (("account_id",),
                        ("folder", "text", "from", "subject", "after", "before", "limit", "cursor")),
    "read_message": (("account_id", "message_id"), ("offset", "max_chars")),
    "read_messages": (("account_id", "message_ids"), ("max_chars", "max_total_chars")),
    "list_attachments": (("account_id", "message_id"), ()),
    "fetch_attachment": (("account_id", "message_id", "attachment_id"), ()),
    "create_draft": (("account_id", "to", "subject", "body_text"), ("cc", "reply_to_message_id")),
    # Interna, di sola lettura: NON è uno strumento MCP (il proxy la usa per tools/list).
    "get_capabilities": ((), ()),
}

# I sette strumenti MCP di CONTRACT.md. `save_attachment` è servito dall'operazione `fetch_attachment`.
TOOL_OF_OP = {"list_accounts": "list_accounts", "search_messages": "search_messages",
              "read_message": "read_message", "read_messages": "read_messages",
              "list_attachments": "list_attachments",
              "fetch_attachment": "save_attachment", "create_draft": "create_draft"}
ALL_TOOLS = tuple(TOOL_OF_OP.values())


def parse_enabled_tools(value) -> frozenset:
    """None = tutti. Altrimenti una lista senza doppioni di soli nomi tra i sette: il resto è rifiuto."""
    if value is None:
        return frozenset(ALL_TOOLS)
    if (not isinstance(value, list) or len(set(map(str, value))) != len(value)
            or any(not isinstance(n, str) or n not in ALL_TOOLS for n in value)):
        raise ValueError("enabled_tools: solo nomi (senza doppioni) tra i sette strumenti di CONTRACT.md")
    return frozenset(value)


def check_keys(schema: tuple, params) -> None:
    required, optional = schema
    if not isinstance(params, dict):
        raise GatewayError("INVALID_ARGUMENT", "params deve essere un oggetto")
    if set(params) - set(required) - set(optional):
        raise GatewayError("INVALID_ARGUMENT", "campi non ammessi")
    if set(required) - set(params):
        raise GatewayError("INVALID_ARGUMENT", "campi obbligatori mancanti")


class MailService:
    def __init__(self, accounts: dict, max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
                 requests: Window | None = None, drafts: Window | None = None,
                 enabled_tools=None, fetches: Window | None = None,
                 monotonic=time.monotonic):
        self._accounts = accounts
        self._enabled = parse_enabled_tools(enabled_tools)
        self._max_attachment = max_attachment_bytes
        self._monotonic = monotonic
        self._requests = requests or Window(60, 60, clock=monotonic)
        self._fetches = fetches or Window(120, 60, clock=monotonic)
        self._drafts = drafts or Window(10, 3600, clock=monotonic)
        self._handles = Handles()
        self._status: dict[str, str] = {}

    def set_enabled_tools(self, value) -> None:
        """Sostituzione atomica (un riferimento): vale dalla richiesta successiva."""
        self._enabled = parse_enabled_tools(value)

    @property
    def enabled(self) -> frozenset:
        return self._enabled

    def address_of(self, account) -> str | None:
        provider = self._accounts.get(account)
        return provider.address if provider else None

    def list_accounts(self) -> dict:
        """Per l'app: non passa dal gate né dai limiti dei bot."""
        return self._list_accounts()

    def precheck(self, operation: str, params: dict) -> dict:
        """Valida come `dispatch`, senza eseguire, e restituisce il contesto da mostrare all'utente
        (coperto dalla firma). Può leggere dal provider. Chiavi sconosciute = rifiuto."""
        check_keys(SCHEMA[operation], params)
        if operation == "list_accounts":
            return {}
        params = dict(params)
        account = validate.account_id(params.pop("account_id"))
        provider = self._accounts.get(account)
        if provider is None:
            raise GatewayError("UNKNOWN_ACCOUNT")
        context = {"account_address": provider.address}
        if operation == "search_messages":
            self._criteria(account, params)
        elif operation in ("read_message", "list_attachments"):
            if operation == "read_message":
                self._page_of(params)
            _, original = self._load(account, provider, params["message_id"])
            context.update(message_from=one_line(original.sender)[:MAX_SHOWN],
                           message_subject=one_line(original.subject)[:MAX_SHOWN])
        elif operation == "read_messages":
            ids, _, _ = self._batch_of(params)
            deadline = self._monotonic() + BATCH_DEADLINE_SECONDS
            loaded = self._load_batch(account, provider, ids, deadline)
            summaries = []
            for mid in ids:
                item = loaded[mid]
                if isinstance(item, GatewayError):
                    summaries.append({"message_id": mid, "from": "", "subject": f"({item.code})"})
                else:
                    _, original = item
                    summaries.append({
                        "message_id": mid,
                        "from": one_line(original.sender)[:MAX_SHOWN],
                        "subject": one_line(original.subject)[:MAX_SHOWN],
                    })
            context.update(messages=summaries)
        elif operation == "fetch_attachment":
            found = self._fetch_attachment(account, provider, params)
            context.update(filename=found["filename"][:MAX_SHOWN],
                           mime_type=found["mime_type"][:MAX_SHOWN],
                           size_bytes=found["size_bytes"], sha256=found["sha256"])
        else:
            self._draft(provider, params)
            if "reply_to_message_id" in params:
                _, original = self._load(account, provider, params["reply_to_message_id"])
                context.update(reply_from=one_line(original.sender)[:MAX_SHOWN],
                               reply_subject=one_line(original.subject)[:MAX_SHOWN])
        return context

    def reload(self, accounts: dict, enabled_tools, max_attachment_bytes: int) -> None:
        """Sostituisce account e strumenti con riferimenti nuovi (nessun lock: una richiesta in volo
        finisce con quelli vecchi). Lo stato delle caselle sparite si scorda."""
        enabled = parse_enabled_tools(enabled_tools)
        old_accounts = self._accounts
        self._status = {n: v for n, v in self._status.items() if n in accounts}
        self._max_attachment = max_attachment_bytes
        self._accounts = accounts
        self._enabled = enabled
        kept = {id(p) for p in accounts.values()}
        seen: set[int] = set()
        for provider in old_accounts.values():
            pid = id(provider)
            if pid not in kept and pid not in seen and hasattr(provider, "close"):
                seen.add(pid)
                provider.close()

    def has_account(self, account) -> bool:
        return isinstance(account, str) and account in self._accounts

    def dispatch(self, operation, params, approved=False) -> dict:
        """`approved`: solo dal gate, per una richiesta firmata dall'utente. Salta il limite al minuto
        condiviso (resta quello orario sulle bozze)."""
        if not approved:
            self._requests.take()
        if not isinstance(operation, str) or operation not in SCHEMA:
            raise GatewayError("INVALID_ARGUMENT", "operazione non supportata")
        check_keys(SCHEMA[operation], params)
        if operation == "get_capabilities":
            return {"enabled_tools": [t for t in ALL_TOOLS if t in self._enabled]}
        if TOOL_OF_OP[operation] not in self._enabled:
            raise GatewayError("TOOL_DISABLED")
        if operation == "list_accounts":
            return self._list_accounts()
        params = dict(params)
        account = validate.account_id(params.pop("account_id"))
        provider = self._accounts.get(account)
        if provider is None:
            raise GatewayError("UNKNOWN_ACCOUNT")
        if not approved:
            if operation == "read_messages":
                ids, _, _ = self._batch_of(params)
                self._fetches.take(len(ids))
            elif operation == "read_message":
                self._fetches.take(1)
        try:
            result = getattr(self, "_" + operation)(account, provider, params)
        except GatewayError as exc:
            if exc.code == "AUTH_REQUIRED":
                self._status[account] = "needs_reauth"
            elif exc.code == "PROVIDER_UNAVAILABLE":
                self._status[account] = "unavailable"
            raise
        self._status[account] = "ready"
        return result

    def _list_accounts(self):
        return {"accounts": [
            {"account_id": name, "provider": p.kind, "address": p.address,
             "status": self._status.get(name, "ready")}
            for name, p in sorted(self._accounts.items())]}

    def _criteria(self, account, params):
        criteria = Criteria(folder=params.get("folder", "inbox"))
        if criteria.folder not in FOLDERS:
            raise GatewayError("INVALID_ARGUMENT", "folder non valida")
        criteria.text = validate.single_line(params.get("text", ""), "text", 200)
        criteria.sender = validate.single_line(params.get("from", ""), "from", 320)
        criteria.subject = validate.single_line(params.get("subject", ""), "subject", 200)
        for name in ("after", "before"):
            if name in params:
                setattr(criteria, name, validate.date(params[name], name))
        limit = validate.integer(params.get("limit", 20), "limit", 1, 50)
        signature = repr(criteria)
        cursor = None
        if params.get("cursor") is not None:
            stored = self._handles.resolve("c", validate.opaque(params["cursor"], "cursor"))
            if stored is None or stored[:2] != (account, signature):
                raise GatewayError("CURSOR_EXPIRED")
            cursor = stored[2]
        return criteria, limit, cursor, signature

    def _search_messages(self, account, provider, params):
        criteria, limit, cursor, signature = self._criteria(account, params)
        found, more = provider.search(criteria, limit, cursor)
        return {"messages": [
            {"message_id": self._handles.issue("m", account, s.native_id),
             "received_at": s.received_at, "size_bytes": s.size_bytes,
             "has_attachments": s.has_attachments,
             "untrusted_content": untrusted_content(
                 subject=s.subject, **{"from": s.sender}, to=s.to, snippet=s.snippet)}
            for s in found],
            "next_cursor": self._handles.issue("c", account, signature, more) if more else None}

    def _resolve_message(self, account, message_id) -> str:
        stored = self._handles.resolve("m", validate.opaque(message_id, "message_id"))
        if stored is None or stored[0] != account:
            raise GatewayError("NOT_FOUND")
        return stored[1]

    def _load(self, account, provider, message_id):
        native_id = self._resolve_message(account, message_id)
        fetched = provider.fetch(native_id)
        if len(fetched.raw) > MAX_MESSAGE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        return fetched, mime.parse(fetched.raw, pec=provider.kind == "pec")

    @staticmethod
    def _page_of(params):
        return (validate.integer(params.get("offset", 0), "offset", 0, MAX_BODY_CHARS),
                validate.integer(params.get("max_chars", 20_000), "max_chars", 1, 20_000))

    @staticmethod
    def _batch_of(params):
        return (validate.message_ids(params["message_ids"], MAX_BATCH_MESSAGES),
                validate.integer(params.get("max_chars", DEFAULT_BATCH_MAX_CHARS),
                                 "max_chars", 1, 20_000),
                validate.integer(params.get("max_total_chars", DEFAULT_BATCH_MAX_TOTAL_CHARS),
                                 "max_total_chars", 1, 20_000))

    def _load_batch(self, account, provider, ids: list[str], deadline: float):
        resolved: dict[str, str] = {}
        outcomes: dict[str, tuple | GatewayError] = {}
        for mid in ids:
            try:
                resolved[mid] = self._resolve_message(account, mid)
            except GatewayError as exc:
                outcomes[mid] = GatewayError(exc.code)
        if not resolved:
            return outcomes
        if hasattr(provider, "fetch_many"):
            raw_map = provider.fetch_many(list(resolved.values()), deadline=deadline, clock=self._monotonic)
            for mid, native_id in resolved.items():
                fetched = raw_map.get(native_id)
                if fetched is None:
                    outcomes[mid] = GatewayError("PROVIDER_UNAVAILABLE")
                elif isinstance(fetched, GatewayError):
                    outcomes[mid] = GatewayError(fetched.code)
                elif len(fetched.raw) > MAX_MESSAGE_BYTES:
                    outcomes[mid] = GatewayError("LIMIT_EXCEEDED")
                else:
                    outcomes[mid] = (fetched, mime.parse(fetched.raw, pec=provider.kind == "pec"))
            return outcomes
        for mid, native_id in resolved.items():
            if self._monotonic() >= deadline:
                outcomes[mid] = GatewayError("PROVIDER_UNAVAILABLE")
                continue
            try:
                fetched = provider.fetch(native_id)
            except GatewayError as exc:
                if exc.code == "AUTH_REQUIRED":
                    raise
                if exc.code in ("NOT_FOUND", "LIMIT_EXCEEDED", "PROVIDER_UNAVAILABLE"):
                    outcomes[mid] = GatewayError(exc.code)
                    continue
                raise
            if len(fetched.raw) > MAX_MESSAGE_BYTES:
                outcomes[mid] = GatewayError("LIMIT_EXCEEDED")
                continue
            outcomes[mid] = (fetched, mime.parse(fetched.raw, pec=provider.kind == "pec"))
        return outcomes

    def _read_message(self, account, provider, params):
        offset, size = self._page_of(params)
        fetched, msg = self._load(account, provider, params["message_id"])
        end = offset + size
        more = end < len(msg.body)
        envelope = {"envelope_from": msg.envelope_from} if msg.envelope_from else {}
        return {"message_id": params["message_id"], "received_at": fetched.received_at,
                "total_chars": len(msg.body), "truncated": more,
                "next_offset": end if more else None, "body_source": msg.body_source,
                "untrusted_content": untrusted_content(
                    subject=msg.subject, **{"from": msg.sender}, to=msg.to, cc=msg.cc,
                    date_header=msg.date, body_text=msg.body[offset:end], **envelope)}

    def _read_messages(self, account, provider, params):
        ids, max_chars, max_total_chars = self._batch_of(params)
        deadline = self._monotonic() + BATCH_DEADLINE_SECONDS
        loaded = self._load_batch(account, provider, ids, deadline)
        remaining = max_total_chars
        items = []
        retrieved_count = 0
        failed_count = 0
        for mid in ids:
            outcome = loaded[mid]
            if isinstance(outcome, GatewayError):
                items.append({"ok": False, "message_id": mid, "error": outcome.as_dict()})
                failed_count += 1
                continue
            fetched, msg = outcome
            allowed = min(max_chars, remaining)
            body_slice = msg.body[:allowed]
            remaining -= len(body_slice)
            more = len(body_slice) < len(msg.body)
            envelope = {"envelope_from": msg.envelope_from} if msg.envelope_from else {}
            items.append({
                "ok": True,
                "message_id": mid,
                "received_at": fetched.received_at,
                "total_chars": len(msg.body),
                "truncated": more,
                "next_offset": len(body_slice) if more else None,
                "body_source": msg.body_source,
                "untrusted_content": untrusted_content(
                    subject=msg.subject, **{"from": msg.sender}, to=msg.to, cc=msg.cc,
                    date_header=msg.date, body_text=body_slice, **envelope),
            })
            retrieved_count += 1
        return {
            "requested_count": len(ids),
            "retrieved_count": retrieved_count,
            "failed_count": failed_count,
            "messages": items,
        }

    def _list_attachments(self, account, provider, params):
        _, msg = self._load(account, provider, params["message_id"])
        return {"truncated": len(msg.attachments) > MAX_LISTED_ATTACHMENTS, "attachments": [
            {"attachment_id": self._handles.issue("a", account, params["message_id"], index),
             "size_bytes": len(a.data), "downloadable": len(a.data) <= self._max_attachment,
             "untrusted_content": untrusted_content(
                 filename=one_line(a.name), mime_type=a.content_type)}
            for index, a in enumerate(msg.attachments[:MAX_LISTED_ATTACHMENTS])]}

    def _fetch_attachment(self, account, provider, params):
        """Interna (usata da save_attachment): restituisce byte, non scrive file."""
        stored = self._handles.resolve("a", validate.opaque(params["attachment_id"], "attachment_id"))
        message_id = validate.opaque(params["message_id"], "message_id")
        if stored is None or stored[:2] != (account, message_id):
            raise GatewayError("NOT_FOUND")
        _, msg = self._load(account, provider, message_id)
        if stored[2] >= len(msg.attachments):
            raise GatewayError("NOT_FOUND")
        attachment = msg.attachments[stored[2]]
        if len(attachment.data) > self._max_attachment:
            raise GatewayError("LIMIT_EXCEEDED")
        return {"filename": one_line(attachment.name), "mime_type": attachment.content_type,
                "size_bytes": len(attachment.data),
                "sha256": hashlib.sha256(attachment.data).hexdigest(),
                "data_base64": base64.b64encode(attachment.data).decode("ascii")}

    @staticmethod
    def _draft(provider, params) -> Draft:
        draft = Draft(
            to=validate.recipients(params["to"], "to", 1),
            cc=validate.recipients(params.get("cc", []), "cc", 0),
            subject=validate.draft_subject(params["subject"]),
            body=validate.draft_body(params["body_text"]),
        )
        if "reply_to_message_id" in params and not provider.supports_reply:
            raise GatewayError("INVALID_ARGUMENT",
                               "reply_to_message_id non supportato per questo account")
        return draft

    def _create_draft(self, account, provider, params):
        draft = self._draft(provider, params)
        if "reply_to_message_id" in params:
            reply_id = params["reply_to_message_id"]
            draft.reply_to_native_id = self._resolve_message(account, reply_id)
            fetched, original = self._load(account, provider, reply_id)
            draft.in_reply_to, draft.thread_id = original.message_id, fetched.thread_id
        self._drafts.take()
        provider.create_draft(draft)
        return {"draft_id": "d_" + secrets.token_hex(12), "account_id": account,
                "to": draft.to, "cc": draft.cc,
                "note": "Bozza non inviata. Controlla destinatari e testo prima di inviarla a mano."}
