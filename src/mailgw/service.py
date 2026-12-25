"""Le sole dieci operazioni (CONTRACT.md §4). Chiavi sconosciute = rifiuto."""

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from email.utils import getaddresses

from . import mime, validate
from .cache import (
    DEFAULT_CACHE_MAX_BYTES,
    DEFAULT_CACHE_TTL_SECONDS,
    MessageCache,
    MessageMeta,
)
from .calendar_ics import cap_calendar_output
from .errors import ConfigError, GatewayError
from .handles import MAX_HANDLES, Handles
from .limits import Window
from .providers.base import (
    FOLDERS,
    MAX_FOLDERS,
    MAX_MESSAGE_BYTES,
    ORDERS,
    Criteria,
    Draft,
    SearchResult,
    build_quoted_body,
)
from .sanitize import MAX_BODY_CHARS, clean_text, one_line, untrusted_content

log = logging.getLogger("mailgw")

DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_TEXT_ATTACHMENT_BYTES = 1024 * 1024
MAX_LISTED_ATTACHMENTS = 50
MAX_SHOWN = 300  # campi del contesto mostrato dall'app
MAX_THREAD_PAGE = 20
_READING_TOOLS = frozenset(
    {"read_message", "read_messages"}
)  # read_thread consegna gli stessi testi
_FOLDER_HANDLE = re.compile(r"f_[0-9a-f]{32}")
MAX_BATCH_MESSAGES = 10
DEFAULT_BATCH_MAX_CHARS = 2_000
DEFAULT_BATCH_MAX_TOTAL_CHARS = 8_000
BATCH_DEADLINE_SECONDS = 45.0

SAFE_TEXT_MIME_TYPES = frozenset(
    {
        "text/plain",
        "text/csv",
        "text/tab-separated-values",
        "text/markdown",
        "text/xml",
        "application/json",
        "application/xml",
    }
)
SAFE_TEXT_EXTENSIONS = frozenset(
    {".txt", ".csv", ".tsv", ".json", ".md", ".xml", ".log"}
)
# Allineato ad ACTIVE in mailgw_proxy.attachments: mai decodificare o restituire script/file attivi.
_ACTIVE_EXTENSIONS = frozenset(
    """app appimage applescript command deb desktop dmg fileloc inetloc jar
    mobileconfig mpkg pkg prefpane rpm run scpt sh terminal tool url webloc workflow""".split()
)

# operazione -> (obbligatori, facoltativi)
SCHEMA = {
    "list_accounts": ((), ()),
    "list_folders": ((), ("account_id",)),
    "search_messages": (
        (),
        (
            "account_id",
            "folder",
            "text",
            "from",
            "to",
            "subject",
            "after",
            "before",
            "order",
            "unread_only",
            "flagged_only",
            "has_attachments",
            "limit",
            "cursor",
        ),
    ),
    "read_message": (("message_id",), ("account_id", "offset", "max_chars")),
    "read_messages": (("message_ids",), ("account_id", "max_chars", "max_total_chars")),
    "read_thread": (
        ("thread_id",),
        ("account_id", "max_messages", "max_chars", "cursor", "include_trash_and_spam"),
    ),
    "list_attachments": (("message_id",), ("account_id",)),
    "read_attachment_text": (
        ("message_id", "attachment_id"),
        ("account_id", "offset", "max_chars"),
    ),
    "fetch_attachment": (("message_id", "attachment_id"), ("account_id",)),
    "create_draft": (
        ("subject", "body_text"),
        (
            "account_id",
            "to",
            "cc",
            "reply_to_message_id",
            "quote_original",
            "reply_all",
        ),
    ),
    # Interna, di sola lettura: NON è uno strumento MCP (il proxy la usa per tools/list).
    "get_capabilities": ((), ()),
}

UNSET_ACCOUNT = object()

# I dieci strumenti MCP di CONTRACT.md. `save_attachment` è servito dall'operazione `fetch_attachment`.
TOOL_OF_OP = {
    "list_accounts": "list_accounts",
    "list_folders": "list_folders",
    "search_messages": "search_messages",
    "read_message": "read_message",
    "read_messages": "read_messages",
    "read_thread": "read_thread",
    "list_attachments": "list_attachments",
    "read_attachment_text": "read_attachment_text",
    "fetch_attachment": "save_attachment",
    "create_draft": "create_draft",
}
ALL_TOOLS = tuple(TOOL_OF_OP.values())


def parse_enabled_tools(value) -> frozenset:
    """None = tutti. Altrimenti una lista senza doppioni di soli nomi tra gli strumenti di CONTRACT.md."""
    if value is None:
        return frozenset(ALL_TOOLS)
    if (
        not isinstance(value, list)
        or len(set(map(str, value))) != len(value)
        or any(not isinstance(n, str) or n not in ALL_TOOLS for n in value)
    ):
        raise ValueError(
            "enabled_tools: solo nomi (senza doppioni) tra gli strumenti di CONTRACT.md"
        )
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
    def __init__(
        self,
        accounts: dict,
        max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        requests: Window | None = None,
        drafts: Window | None = None,
        enabled_tools=None,
        fetches: Window | None = None,
        cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock=None,
        monotonic=None,
        *,
        state_dir: str | None = None,
        secrets_dir: str | None = None,
        initial_status: dict[str, str] | None = None,
        account_meta: dict | None = None,
        max_text_attachment_bytes: int = DEFAULT_MAX_TEXT_ATTACHMENT_BYTES,
    ):
        if monotonic is None:
            monotonic = clock or time.monotonic
        if clock is None:
            clock = monotonic
        self._accounts = accounts
        self._account_meta: dict = dict(account_meta or {})
        self._enabled = parse_enabled_tools(enabled_tools)
        self._max_attachment = max_attachment_bytes
        self._configured_max_text_attachment = min(
            max_text_attachment_bytes, DEFAULT_MAX_TEXT_ATTACHMENT_BYTES
        )
        self._max_text_attachment = min(
            self._max_attachment, self._configured_max_text_attachment
        )
        self._monotonic = monotonic
        self._requests = requests or Window(60, 60, clock=monotonic)
        self._fetches = fetches or Window(120, 60, clock=monotonic)
        self._drafts = drafts or Window(10, 3600, clock=monotonic)
        self._handles = Handles()
        self._folder_names: OrderedDict[str, str] = OrderedDict()
        self._folder_names_lock = threading.Lock()
        self._state_dir = state_dir
        self._secrets_dir = secrets_dir
        self._cache = MessageCache(
            max_bytes=cache_max_bytes,
            ttl_seconds=cache_ttl_seconds,
            clock=clock,
        )
        self._status: dict[str, str] = {}
        self._load_persisted_status(accounts, initial_status)

    def _load_persisted_status(
        self, accounts: dict, initial_status: dict[str, str] | None = None
    ) -> None:
        status: dict[str, str] = {}
        if self._state_dir:
            from . import config

            persisted = config.load_health(self._state_dir, self._secrets_dir)
            for name, state in persisted.items():
                if name in accounts and state == "needs_reauth":
                    status[name] = state
        for name, state in (initial_status or {}).items():
            if name in accounts:
                status[name] = state
        self._status = status

    def _persist_needs_reauth(self, account: str) -> None:
        self._status[account] = "needs_reauth"
        if not self._state_dir:
            return
        from . import config

        try:
            config.set_account_health(
                self._state_dir, self._secrets_dir, account, "needs_reauth"
            )
        except (OSError, ConfigError, GatewayError) as exc:
            log.warning(
                "impossibile salvare stato salute casella (%s)", type(exc).__name__
            )

    def _clear_needs_reauth(self, account: str) -> None:
        was_reauth = self._status.get(account) == "needs_reauth"
        self._status[account] = "ready"
        if not was_reauth or not self._state_dir:
            return
        from . import config

        try:
            config.clear_account_health(self._state_dir, self._secrets_dir, account)
        except (OSError, ConfigError, GatewayError) as exc:
            log.warning(
                "impossibile aggiornare stato salute casella (%s)", type(exc).__name__
            )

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

    def resolve_account(self, account_id=UNSET_ACCOUNT):
        """Risolve l'account esplicito o, se omesso, l'unica casella o quella con default=true."""
        if account_id is not UNSET_ACCOUNT:
            account = validate.account_id(account_id)
            provider = self._accounts.get(account)
            if provider is None:
                raise GatewayError("UNKNOWN_ACCOUNT")
            return account, provider
        if len(self._accounts) == 1:
            account = next(iter(self._accounts))
            return account, self._accounts[account]
        defaults = [
            name
            for name in sorted(self._accounts)
            if (self._account_meta.get(name) or {}).get("default") is True
        ]
        if len(defaults) == 1:
            account = defaults[0]
            return account, self._accounts[account]
        if not self._accounts:
            raise GatewayError(
                "INVALID_ARGUMENT",
                "account_id obbligatorio: nessuna casella configurata",
            )
        available = ", ".join(sorted(self._accounts))
        raise GatewayError(
            "INVALID_ARGUMENT",
            f"account_id obbligatorio: caselle configurate: {available}",
        )

    def precheck(self, operation: str, params: dict) -> dict:
        """Valida come `dispatch`, senza eseguire, e restituisce il contesto da mostrare all'utente
        (coperto dalla firma). Può leggere dal provider. Chiavi sconosciute = rifiuto."""
        check_keys(SCHEMA[operation], params)
        if operation == "list_accounts":
            return {}
        params = dict(params)
        account, provider = self.resolve_account(
            params.pop("account_id", UNSET_ACCOUNT)
        )
        context = {"account_address": provider.address}
        if operation == "list_folders":
            return context
        if operation == "search_messages":
            self._criteria(account, params)
            folder = params.get("folder")
            if isinstance(folder, str) and _FOLDER_HANDLE.fullmatch(folder):
                with self._folder_names_lock:
                    display_name = self._folder_names.get(folder, "")
                context["folder_display_name"] = display_name
        elif operation in ("read_message", "list_attachments"):
            if operation == "read_message":
                self._page_of(params)
            _, original = self._load(account, provider, params["message_id"])
            context.update(
                message_from=one_line(original.sender)[:MAX_SHOWN],
                message_subject=one_line(original.subject)[:MAX_SHOWN],
            )
        elif operation == "read_messages":
            ids, _, _ = self._batch_of(params)
            deadline = self._monotonic() + BATCH_DEADLINE_SECONDS
            loaded = self._load_batch(account, provider, ids, deadline)
            summaries = []
            for mid in ids:
                item = loaded[mid]
                if isinstance(item, GatewayError):
                    summaries.append(
                        {"message_id": mid, "from": "", "subject": f"({item.code})"}
                    )
                else:
                    _, original = item
                    summaries.append(
                        {
                            "message_id": mid,
                            "from": one_line(original.sender)[:MAX_SHOWN],
                            "subject": one_line(original.subject)[:MAX_SHOWN],
                        }
                    )
            context.update(messages=summaries)
        elif operation == "read_attachment_text":
            found = self._read_attachment_text(account, provider, params)
            context.update(
                filename=found["untrusted_content"]["filename"][:MAX_SHOWN],
                mime_type=found["untrusted_content"]["mime_type"][:MAX_SHOWN],
                size_bytes=found["size_bytes"],
                sha256=found["sha256"],
                representation_sha256=self.attachment_text_digest(found),
            )
        elif operation == "read_thread":
            _, native_thread_id, _, _, _, include = self._thread_params(account, params)
            first = provider.fetch_thread(
                native_thread_id, 1, include_trash_and_spam=include
            )
            if not first.messages:
                raise GatewayError("NOT_FOUND")
            if len(first.messages[0].raw) > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
            original = mime.parse(first.messages[0].raw, pec=provider.kind == "pec")
            context.update(thread_subject=one_line(original.subject)[:MAX_SHOWN])
        elif operation == "fetch_attachment":
            found = self._fetch_attachment(account, provider, params)
            context.update(
                filename=found["filename"][:MAX_SHOWN],
                mime_type=found["mime_type"][:MAX_SHOWN],
                size_bytes=found["size_bytes"],
                sha256=found["sha256"],
            )
        else:
            draft = self._draft(params)
            resolved_to, resolved_cc = list(draft.to), list(draft.cc)
            if "reply_to_message_id" in params:
                _, original = self._load(
                    account, provider, params["reply_to_message_id"]
                )
                if draft.reply_all:
                    resolved_to, resolved_cc = _resolve_reply_all(
                        provider.address, original, draft.to, draft.cc
                    )
                context.update(
                    reply_from=one_line(original.sender)[:MAX_SHOWN],
                    reply_subject=one_line(original.subject)[:MAX_SHOWN],
                )
            context.update(
                quote_original=draft.quote_original,
                reply_all=draft.reply_all,
                resolved_to=resolved_to,
                resolved_cc=resolved_cc,
            )
        return context

    def reload(
        self,
        accounts: dict,
        enabled_tools,
        max_attachment_bytes: int,
        account_meta: dict | None = None,
        *,
        missing_secrets=(),
        max_text_attachment_bytes: int | None = None,
    ) -> None:
        """Sostituisce account e strumenti con riferimenti nuovi (nessun lock: una richiesta in volo
        finisce con quelli vecchi). Lo stato delle caselle sparite si scorda."""
        enabled = parse_enabled_tools(enabled_tools)
        old_accounts = self._accounts
        if self._state_dir:
            from . import config

            try:
                persisted = config.prune_account_health(
                    self._state_dir, self._secrets_dir, accounts.keys()
                )
            except (OSError, ConfigError, GatewayError) as exc:
                log.warning(
                    "impossibile aggiornare stato salute caselle (%s)",
                    type(exc).__name__,
                )
                persisted = {
                    n: v
                    for n, v in self._status.items()
                    if n in accounts and v == "needs_reauth"
                }
            new_status = {
                n: v
                for n, v in persisted.items()
                if n in accounts and v == "needs_reauth"
            }
        else:
            new_status = {n: v for n, v in self._status.items() if n in accounts}
        for name in missing_secrets:
            if name in accounts:
                new_status[name] = "needs_reauth"
        self._status = new_status
        self._max_attachment = max_attachment_bytes
        self._account_meta = dict(account_meta or {})
        if max_text_attachment_bytes is not None:
            self._configured_max_text_attachment = min(
                max_text_attachment_bytes, DEFAULT_MAX_TEXT_ATTACHMENT_BYTES
            )
        self._max_text_attachment = min(
            self._max_attachment, self._configured_max_text_attachment
        )
        self._accounts = accounts
        self._enabled = enabled
        changed = {
            name for name, old in old_accounts.items() if accounts.get(name) is not old
        }
        if changed:
            self._cache.invalidate_accounts(changed)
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
            enabled = self._usable_tools()
            return {"enabled_tools": [t for t in ALL_TOOLS if t in enabled]}
        if TOOL_OF_OP[operation] not in self._usable_tools():
            raise GatewayError("TOOL_DISABLED")
        if operation == "list_accounts":
            return self._list_accounts()
        params = dict(params)
        account, provider = self.resolve_account(
            params.pop("account_id", UNSET_ACCOUNT)
        )
        if not approved:
            if operation == "read_messages":
                ids, _, _ = self._batch_of(params)
                self._fetches.take(len(ids))
            elif operation in ("read_message", "read_attachment_text"):
                self._fetches.take(1)
            elif operation == "read_thread":
                self._fetches.take(self._thread_cost(params))
        try:
            result = getattr(self, "_" + operation)(account, provider, params)
        except GatewayError as exc:
            if exc.code == "AUTH_REQUIRED":
                self._persist_needs_reauth(account)
            elif exc.code == "PROVIDER_UNAVAILABLE":
                if self._status.get(account) != "needs_reauth":
                    self._status[account] = "unavailable"
            raise
        self._clear_needs_reauth(account)
        return result

    def _account_status(self, name: str) -> str:
        meta = self._account_meta.get(name) or {}
        check = meta.get("secrets_ready")
        if callable(check) and not check():
            return "needs_reauth"
        return self._status.get(name, "ready")

    def _usable_tools(self) -> frozenset:
        """Gli strumenti abilitati; read_thread solo se è abilitata tutta la lettura."""
        enabled = self._enabled
        return enabled if _READING_TOOLS <= enabled else enabled - {"read_thread"}

    def _list_accounts(self):
        items = []
        for name, p in sorted(self._accounts.items()):
            meta = self._account_meta.get(name) or {}
            entry = {
                "account_id": name,
                "provider": p.kind,
                "address": p.address,
                "default": bool(meta.get("default", False)),
                "status": self._account_status(name),
            }
            if "description" in meta and meta["description"] is not None:
                entry["description"] = meta["description"]
            items.append(entry)
        return {"accounts": items}

    def _list_folders(self, account, provider, params):
        found, truncated = provider.list_folders()
        if len(found) > MAX_FOLDERS:
            found = found[:MAX_FOLDERS]
            truncated = True
        handles = {}
        names = {}
        for folder in found:
            handle = self._handles.issue("f", account, folder.native_id)
            handles[folder.native_id] = handle
            names[handle] = one_line(folder.display_name)[:MAX_SHOWN]
        with self._folder_names_lock:
            for handle, display_name in names.items():
                self._folder_names[handle] = display_name
                self._folder_names.move_to_end(handle)
            while len(self._folder_names) > MAX_HANDLES:
                self._folder_names.popitem(last=False)
        items = []
        for folder in found:
            entry = {
                "folder_id": handles[folder.native_id],
                "role": folder.role,
                "unread_count": folder.unread_count,
                "total_count": folder.total_count,
                "untrusted_content": untrusted_content(
                    display_name=one_line(folder.display_name)
                ),
            }
            if folder.parent_native_id and folder.parent_native_id in handles:
                entry["parent_folder_id"] = handles[folder.parent_native_id]
            items.append(entry)
        return {"folders": items, "truncated": truncated}

    def _criteria(self, account, params):
        folder = params.get("folder", "inbox")
        if not isinstance(folder, str):
            raise GatewayError("INVALID_ARGUMENT", "folder non valida")
        if folder in FOLDERS:
            criteria = Criteria(folder=folder)
        elif _FOLDER_HANDLE.fullmatch(folder):
            stored = self._handles.resolve("f", folder)
            if stored is None or stored[0] != account:
                raise GatewayError("NOT_FOUND")
            criteria = Criteria(folder="custom", folder_native_id=stored[1])
        else:
            raise GatewayError("INVALID_ARGUMENT", "folder non valida")
        criteria.text = validate.single_line(params.get("text", ""), "text", 200)
        criteria.sender = validate.single_line(params.get("from", ""), "from", 320)
        criteria.recipient = validate.single_line(params.get("to", ""), "to", 320)
        criteria.subject = validate.single_line(
            params.get("subject", ""), "subject", 200
        )
        for name in ("after", "before"):
            if name in params:
                setattr(criteria, name, validate.date(params[name], name))
        criteria.order = params.get("order", "desc")
        if not isinstance(criteria.order, str) or criteria.order not in ORDERS:
            raise GatewayError("INVALID_ARGUMENT", "order non valido")
        for name in ("unread_only", "flagged_only", "has_attachments"):
            if name in params:
                setattr(criteria, name, validate.boolean(params[name], name))
        limit = validate.integer(params.get("limit", 20), "limit", 1, 50)
        signature = repr(criteria)
        cursor = None
        if params.get("cursor") is not None:
            stored = self._handles.resolve(
                "c", validate.opaque(params["cursor"], "cursor")
            )
            if stored is None or stored[:2] != (account, signature):
                raise GatewayError("CURSOR_EXPIRED")
            cursor = stored[2]
        return criteria, limit, cursor, signature

    def _search_messages(self, account, provider, params):
        criteria, limit, cursor, signature = self._criteria(account, params)
        res = provider.search(criteria, limit, cursor)
        if isinstance(res, SearchResult):
            found, more = res.messages, res.next_cursor
            total_count, total_estimate = res.total_count, res.total_estimate
        else:
            found, more = res
            total_count, total_estimate = None, None
        return {
            "messages": [
                {
                    "message_id": self._handles.issue("m", account, s.native_id),
                    "thread_id": self._handles.issue("t", account, s.thread_id)
                    if s.thread_id
                    else None,
                    "received_at": s.received_at,
                    "size_bytes": s.size_bytes,
                    "has_attachments": s.has_attachments,
                    "is_unread": s.is_unread,
                    "is_flagged": s.is_flagged,
                    "untrusted_content": untrusted_content(
                        subject=s.subject,
                        **{"from": s.sender},
                        to=s.to,
                        snippet=s.snippet,
                    ),
                }
                for s in found
            ],
            "next_cursor": self._handles.issue("c", account, signature, more)
            if more
            else None,
            "total_count": total_count,
            "total_estimate": total_estimate,
        }

    def _resolve_message(self, account, message_id) -> str:
        stored = self._handles.resolve("m", validate.opaque(message_id, "message_id"))
        if stored is None or stored[0] != account:
            raise GatewayError("NOT_FOUND")
        return stored[1]

    @staticmethod
    def _parse_fetched(provider, fetched) -> tuple[MessageMeta, mime.ParsedMessage]:
        if len(fetched.raw) > MAX_MESSAGE_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        meta = MessageMeta(received_at=fetched.received_at, thread_id=fetched.thread_id)
        parsed = mime.parse(fetched.raw, pec=provider.kind == "pec")
        return meta, parsed

    def _load(self, account, provider, message_id):
        native_id = self._resolve_message(account, message_id)

        def fetch_and_parse():
            return self._parse_fetched(provider, provider.fetch(native_id))

        return self._cache.get_or_load((account, native_id), fetch_and_parse)

    @staticmethod
    def _page_of(params):
        return (
            validate.integer(params.get("offset", 0), "offset", 0, MAX_BODY_CHARS),
            validate.integer(params.get("max_chars", 20_000), "max_chars", 1, 20_000),
        )

    @staticmethod
    def _batch_of(params):
        return (
            validate.message_ids(params["message_ids"], MAX_BATCH_MESSAGES),
            validate.integer(
                params.get("max_chars", DEFAULT_BATCH_MAX_CHARS), "max_chars", 1, 20_000
            ),
            validate.integer(
                params.get("max_total_chars", DEFAULT_BATCH_MAX_TOTAL_CHARS),
                "max_total_chars",
                1,
                20_000,
            ),
        )

    def _load_batch(self, account, provider, ids: list[str], deadline: float):
        resolved: dict[str, str] = {}
        outcomes: dict[str, tuple[MessageMeta, mime.ParsedMessage] | GatewayError] = {}
        for mid in ids:
            try:
                resolved[mid] = self._resolve_message(account, mid)
            except GatewayError as exc:
                outcomes[mid] = GatewayError(exc.code)
        if not resolved:
            return outcomes

        generation = self._cache.account_generation(account)
        cached = self._cache.get_many(
            (account, native_id) for native_id in resolved.values()
        )
        misses: list[tuple[str, str]] = []
        for mid, native_id in resolved.items():
            hit = cached.get((account, native_id))
            if hit is not None:
                outcomes[mid] = hit
            else:
                misses.append((mid, native_id))
        if not misses:
            return outcomes

        if hasattr(provider, "fetch_many"):
            missing_native_ids = list(
                dict.fromkeys(native_id for _, native_id in misses)
            )
            raw_map = provider.fetch_many(
                missing_native_ids, deadline=deadline, clock=self._monotonic
            )
            to_cache: list[
                tuple[tuple[str, str], tuple[MessageMeta, mime.ParsedMessage]]
            ] = []
            parsed_by_native: dict[
                str, tuple[MessageMeta, mime.ParsedMessage] | GatewayError
            ] = {}
            for mid, native_id in misses:
                if native_id in parsed_by_native:
                    outcomes[mid] = parsed_by_native[native_id]
                    continue
                fetched = raw_map.get(native_id)
                if fetched is None:
                    outcome: tuple[MessageMeta, mime.ParsedMessage] | GatewayError = (
                        GatewayError("PROVIDER_UNAVAILABLE")
                    )
                elif isinstance(fetched, GatewayError):
                    if fetched.code == "AUTH_REQUIRED":
                        raise fetched
                    outcome = GatewayError(fetched.code)
                elif len(fetched.raw) > MAX_MESSAGE_BYTES:
                    outcome = GatewayError("LIMIT_EXCEEDED")
                else:
                    outcome = self._parse_fetched(provider, fetched)
                    to_cache.append(((account, native_id), outcome))
                parsed_by_native[native_id] = outcome
                outcomes[mid] = outcome
            if to_cache:
                self._cache.put_many(to_cache, expected_generation=generation)
            return outcomes

        for mid, native_id in misses:
            if self._monotonic() >= deadline:
                outcomes[mid] = GatewayError("PROVIDER_UNAVAILABLE")
                continue

            def load(nid=native_id):
                return self._parse_fetched(provider, provider.fetch(nid))

            try:
                outcomes[mid] = self._cache.get_or_load((account, native_id), load)
            except GatewayError as exc:
                if exc.code == "AUTH_REQUIRED":
                    raise
                if exc.code in ("NOT_FOUND", "LIMIT_EXCEEDED", "PROVIDER_UNAVAILABLE"):
                    outcomes[mid] = GatewayError(exc.code)
                    continue
                raise
        return outcomes

    @staticmethod
    def _attachment_extension(name: str) -> str:
        clean = (
            one_line(name, len(name)).replace("\\", "/").rsplit("/", 1)[-1].rstrip(". ")
        )
        return os.path.splitext(clean)[1].lower()

    def _validate_text_attachment(self, attachment: mime.Attachment) -> None:
        ext = self._attachment_extension(attachment.name)
        if ext and ext[1:] in _ACTIVE_EXTENSIONS:
            raise GatewayError("INVALID_ARGUMENT", "allegato non leggibile come testo")
        mime_type = attachment.content_type.lower()
        allowed_mime = mime_type in SAFE_TEXT_MIME_TYPES
        allowed_octet = (
            mime_type == "application/octet-stream" and ext in SAFE_TEXT_EXTENSIONS
        )
        if not (allowed_mime or allowed_octet):
            raise GatewayError("INVALID_ARGUMENT", "allegato non leggibile come testo")
        if len(attachment.data) > self._max_text_attachment:
            raise GatewayError("LIMIT_EXCEEDED")
        if b"\x00" in attachment.data:
            raise GatewayError("INVALID_ARGUMENT", "allegato non leggibile come testo")

    def _is_text_readable(self, attachment: mime.Attachment) -> bool:
        try:
            self._validate_text_attachment(attachment)
            return True
        except GatewayError:
            return False

    def _format_attachments(self, account, message_id, attachments):
        items = [
            {
                "attachment_id": self._handles.issue("a", account, message_id, index),
                "size_bytes": len(a.data),
                "downloadable": len(a.data) <= self._max_attachment,
                "text_readable": self._is_text_readable(a),
                "untrusted_content": untrusted_content(
                    filename=one_line(a.name), mime_type=a.content_type
                ),
            }
            for index, a in enumerate(attachments[:MAX_LISTED_ATTACHMENTS])
        ]
        return items, len(attachments) > MAX_LISTED_ATTACHMENTS

    def _format_message(
        self,
        account,
        message_id,
        fetched,
        msg,
        offset: int,
        size: int,
        *,
        compact: bool = False,
    ) -> dict:
        end = offset + size
        more = end < len(msg.body)
        envelope = {"envelope_from": msg.envelope_from} if msg.envelope_from else {}
        thread_id = (
            self._handles.issue("t", account, fetched.thread_id)
            if fetched.thread_id
            else None
        )
        attachments, attachments_truncated = self._format_attachments(
            account, message_id, msg.attachments
        )
        return {
            "message_id": message_id,
            "thread_id": thread_id,
            "received_at": fetched.received_at,
            "total_chars": len(msg.body),
            "truncated": more,
            "next_offset": end if more else None,
            "body_source": msg.body_source,
            "attachments": attachments,
            "attachments_truncated": attachments_truncated,
            "calendar_events_truncated": msg.calendar_truncated,
            "untrusted_content": untrusted_content(
                subject=msg.subject,
                **{"from": msg.sender},
                to=msg.to,
                cc=msg.cc,
                reply_to=msg.reply_to,
                date_header=msg.date,
                body_text=msg.body[offset:end],
                links=msg.links,
                auth_headers=msg.auth_headers,
                triage_headers=msg.triage_headers,
                calendar_events=[
                    e.to_compact_dict() if compact else e.to_dict()
                    for e in msg.calendar_events
                ],
                attached_messages=[
                    m.to_compact_dict() if compact else m.to_dict()
                    for m in msg.attached_messages
                ],
                **envelope,
            ),
        }

    def _read_message(self, account, provider, params):
        offset, size = self._page_of(params)
        fetched, msg = self._load(account, provider, params["message_id"])
        payload = self._format_message(
            account, params["message_id"], fetched, msg, offset, size
        )
        [events_cut] = cap_calendar_output([payload["untrusted_content"]])
        payload["calendar_events_truncated"] = (
            payload["calendar_events_truncated"] or events_cut
        )
        return payload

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
                items.append(
                    {"ok": False, "message_id": mid, "error": outcome.as_dict()}
                )
                failed_count += 1
                continue
            fetched, msg = outcome
            allowed = min(max_chars, remaining)
            payload = self._format_message(
                account, mid, fetched, msg, 0, allowed, compact=True
            )
            remaining -= min(allowed, len(msg.body))
            items.append({"ok": True, **payload})
            retrieved_count += 1
        # Un solo tetto per gli eventi di tutto il batch.
        retrieved = [item for item in items if item["ok"]]
        cuts = cap_calendar_output([item["untrusted_content"] for item in retrieved])
        for item, cut in zip(retrieved, cuts, strict=False):
            item["calendar_events_truncated"] = item["calendar_events_truncated"] or cut
        return {
            "requested_count": len(ids),
            "retrieved_count": retrieved_count,
            "failed_count": failed_count,
            "messages": items,
        }

    @staticmethod
    def _thread_cost(params) -> int:
        """Messaggi che read_thread può consegnare: contano nel limite di lettura."""
        return validate.integer(
            params.get("max_messages", 10), "max_messages", 1, MAX_THREAD_PAGE
        )

    def _thread_params(self, account, params):
        thread_id = validate.opaque(params["thread_id"], "thread_id")
        max_messages = self._thread_cost(params)
        max_chars = validate.integer(
            params.get("max_chars", 20_000), "max_chars", 1, 20_000
        )
        include = False
        if "include_trash_and_spam" in params:
            include = validate.boolean(
                params["include_trash_and_spam"], "include_trash_and_spam"
            )
        stored = self._handles.resolve("t", thread_id)
        if stored is None or stored[0] != account:
            raise GatewayError("NOT_FOUND")
        start_id = None
        if params.get("cursor") is not None:
            cursor = self._handles.resolve(
                "tc", validate.opaque(params["cursor"], "cursor")
            )
            if cursor is None or (cursor[0], cursor[1], cursor[3]) != (
                account,
                thread_id,
                include,
            ):
                raise GatewayError("CURSOR_EXPIRED")
            start_id = cursor[2]
        return thread_id, stored[1], max_messages, max_chars, start_id, include

    def _read_thread(self, account, provider, params):
        thread_id, native_thread_id, max_messages, max_chars, start_id, include = (
            self._thread_params(account, params)
        )
        page = provider.fetch_thread(native_thread_id, max_messages, start_id, include)
        if not page.total:
            raise GatewayError("NOT_FOUND")
        for f in page.messages:
            if len(f.raw) > MAX_MESSAGE_BYTES:
                raise GatewayError("LIMIT_EXCEEDED")
        messages = []
        used_chars = 0
        cut = False
        for f in page.messages:
            msg = mime.parse(f.raw, pec=provider.kind == "pec")
            body = msg.body
            remaining = max_chars - used_chars
            if messages and len(body) > remaining:
                break
            body = body[:remaining]
            body_truncated = len(body) < len(msg.body)
            cut = cut or body_truncated
            used_chars += len(body)
            envelope = {"envelope_from": msg.envelope_from} if msg.envelope_from else {}
            msg_id = (
                self._handles.issue("m", account, f.native_id) if f.native_id else None
            )
            messages.append(
                {
                    "message_id": msg_id,
                    "received_at": f.received_at,
                    "body_source": msg.body_source,
                    "total_chars": len(msg.body),
                    "body_truncated": body_truncated,
                    "untrusted_content": untrusted_content(
                        subject=msg.subject,
                        **{"from": msg.sender},
                        to=msg.to,
                        cc=msg.cc,
                        date_header=msg.date,
                        body_text=body,
                        **envelope,
                    ),
                }
            )
        # Si riprende dal primo messaggio non consegnato: della pagina, o dopo la pagina.
        next_id = (
            page.messages[len(messages)].native_id
            if len(messages) < len(page.messages)
            else page.next_id
        )
        next_cursor = (
            self._handles.issue("tc", account, thread_id, next_id, include)
            if next_id
            else None
        )
        return {
            "thread_id": thread_id,
            "total_messages": page.total,
            "returned_messages": len(messages),
            "truncated": cut or next_cursor is not None,
            "next_cursor": next_cursor,
            "trash_and_spam_included": include,
            "duplicates_omitted": page.duplicates,
            "limits": list(page.limits),
            "messages": messages,
        }

    def _list_attachments(self, account, provider, params):
        _, msg = self._load(account, provider, params["message_id"])
        attachments, truncated = self._format_attachments(
            account, params["message_id"], msg.attachments
        )
        return {"truncated": truncated, "attachments": attachments}

    def _resolve_attachment(
        self, account, provider, params
    ) -> tuple[str, str, mime.Attachment]:
        attachment_id = validate.opaque(params["attachment_id"], "attachment_id")
        message_id = validate.opaque(params["message_id"], "message_id")
        stored = self._handles.resolve("a", attachment_id)
        if stored is None or stored[:2] != (account, message_id):
            raise GatewayError("NOT_FOUND")
        _, msg = self._load(account, provider, message_id)
        if stored[2] >= len(msg.attachments):
            raise GatewayError("NOT_FOUND")
        return message_id, attachment_id, msg.attachments[stored[2]]

    @staticmethod
    def attachment_text_digest(result: dict) -> str:
        """Bind approval to the returned text and metadata, including decoding differences."""
        serialized = json.dumps(result, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def _read_attachment_text(self, account, provider, params):
        offset, size = self._page_of(params)
        message_id, attachment_id, attachment = self._resolve_attachment(
            account, provider, params
        )
        self._validate_text_attachment(attachment)
        text = clean_text(mime.decode_bytes(attachment.data, attachment.charset))
        end = offset + size
        more = end < len(text)
        return {
            "message_id": message_id,
            "attachment_id": attachment_id,
            "size_bytes": len(attachment.data),
            "sha256": hashlib.sha256(attachment.data).hexdigest(),
            "total_chars": len(text),
            "truncated": more,
            "next_offset": end if more else None,
            "untrusted_content": untrusted_content(
                filename=one_line(attachment.name),
                mime_type=attachment.content_type,
                text=text[offset:end],
            ),
        }

    def _fetch_attachment(self, account, provider, params):
        """Interna (usata da save_attachment): restituisce byte, non scrive file."""
        _, _, attachment = self._resolve_attachment(account, provider, params)
        if len(attachment.data) > self._max_attachment:
            raise GatewayError("LIMIT_EXCEEDED")
        return {
            "filename": one_line(attachment.name),
            "mime_type": attachment.content_type,
            "size_bytes": len(attachment.data),
            "sha256": hashlib.sha256(attachment.data).hexdigest(),
            "data_base64": base64.b64encode(attachment.data).decode("ascii"),
        }

    @staticmethod
    def _draft(params) -> Draft:
        quote_original = validate.boolean(
            params.get("quote_original", False), "quote_original"
        )
        reply_all = validate.boolean(params.get("reply_all", False), "reply_all")
        has_reply = "reply_to_message_id" in params
        if not has_reply and (quote_original or reply_all):
            raise GatewayError(
                "INVALID_ARGUMENT",
                "quote_original e reply_all richiedono reply_to_message_id",
            )
        if has_reply:
            validate.opaque(params["reply_to_message_id"], "reply_to_message_id")
        return Draft(
            to=validate.recipients(params.get("to", []), "to", 0 if reply_all else 1),
            cc=validate.recipients(params.get("cc", []), "cc", 0),
            subject=validate.draft_subject(params["subject"]),
            body=validate.draft_body(params["body_text"]),
            quote_original=quote_original,
            reply_all=reply_all,
        )

    def _create_draft(self, account, provider, params):
        draft = self._draft(params)
        if "reply_to_message_id" in params:
            reply_id = params["reply_to_message_id"]
            draft.reply_to_native_id = self._resolve_message(account, reply_id)
            fetched, original = self._load(account, provider, reply_id)
            draft.in_reply_to = original.message_id
            draft.references = _build_references(original)
            draft.thread_id = fetched.thread_id
            if draft.reply_all:
                draft.to, draft.cc = _resolve_reply_all(
                    provider.address, original, draft.to, draft.cc
                )
            if draft.quote_original and provider.kind != "outlook":
                draft.body = build_quoted_body(
                    draft.body, original.sender, original.date, original.body
                )
        self._drafts.take()
        provider.create_draft(draft)
        return {
            "draft_id": "d_" + secrets.token_hex(12),
            "account_id": account,
            "to": draft.to,
            "cc": draft.cc,
            "note": "Bozza non inviata. Controlla destinatari e testo prima di inviarla a mano.",
        }


def _extract_valid_addresses(raw_values: list[str], self_lower: str) -> list[str]:
    """Estrae indirizzi nudi ASCII validi, scartando malformati e il proprio indirizzo."""
    extracted: list[str] = []
    for _, raw_addr in getaddresses(raw_values):
        addr = raw_addr.strip()
        if not addr or len(addr) > 254 or not validate.ADDRESS.fullmatch(addr):
            continue
        if addr.lower() == self_lower:
            continue
        extracted.append(addr)
    return extracted


def _build_references(original: mime.ParsedMessage) -> list[str]:
    """Costruisce la catena RFC 5322 References ordinata, deduplicata e limitata."""
    chain = (
        list(original.references)
        if original.references
        else ([original.in_reply_to] if original.in_reply_to else [])
    )
    if original.message_id:
        chain.append(original.message_id)
    return mime.cap_references(chain)


def _resolve_reply_all(
    self_address: str,
    original: mime.ParsedMessage,
    caller_to: list[str],
    caller_cc: list[str],
) -> tuple[list[str], list[str]]:
    """Deriva e fonde i destinatari reply-all, preferendo Reply-To a From, escludendo se stessi e deduplicando."""
    self_lower = self_address.strip().lower()
    primary = _extract_valid_addresses(list(original.reply_to), self_lower)
    if not primary:
        primary = _extract_valid_addresses(
            [original.sender] if original.sender else [], self_lower
        )
    derived_to = primary + _extract_valid_addresses(list(original.to), self_lower)
    derived_cc = _extract_valid_addresses(list(original.cc), self_lower)

    seen: set[str] = set()
    resolved_to: list[str] = []
    for addr in list(caller_to) + derived_to:
        key = addr.lower()
        if key not in seen:
            seen.add(key)
            resolved_to.append(addr)

    resolved_cc: list[str] = []
    for addr in list(caller_cc) + derived_cc:
        key = addr.lower()
        if key not in seen:
            seen.add(key)
            resolved_cc.append(addr)

    validate.recipients(resolved_to, "to", 1)
    validate.recipients(resolved_cc, "cc", 0)
    return resolved_to, resolved_cc
