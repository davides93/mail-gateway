"""Microsoft Graph. Nessuna rotta per send, move, delete o PATCH."""

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
from urllib.parse import parse_qs, quote, urlsplit

from ..errors import GatewayError
from ..sanitize import one_line
from .base import (
    DEFAULT_FETCH_WORKERS,
    MAX_ASC_SCAN,
    MAX_FOLDERS,
    MAX_MESSAGE_BYTES,
    MAX_THREAD_SCAN,
    AscCursorCache,
    Criteria,
    Draft,
    Fetched,
    Folder,
    SearchResult,
    Summary,
    Thread,
    collect_asc_pages,
    in_range,
    iso_utc,
    opt_int,
    run_concurrent_batch,
    thread_window,
)
from .http import HttpTransport

ALLOWED_HOSTS = frozenset({("graph.microsoft.com", 443)})
BASE_URL = "https://graph.microsoft.com"
_FOLDERS = {"inbox": "inbox", "sent": "sentitems", "drafts": "drafts"}
_EXCLUDED_WELL_KNOWN = frozenset({"deleteditems", "junkemail"})
_EXCLUDED_NAMES = frozenset({"deleted items", "junk email"})
_ROLE_BY_WELL_KNOWN = {
    "inbox": "inbox",
    "sentitems": "sent",
    "drafts": "drafts",
    "archive": "archive",
}
_ROLE_BY_NAME = {
    "inbox": "inbox",
    "sent items": "sent",
    "drafts": "drafts",
    "archive": "archive",
}
MAX_FOLDER_DEPTH = 3
MAX_FOLDER_WORKERS = 4
_FOLDER_SELECT = "id,displayName,childFolderCount,unreadItemCount,totalItemCount"
ROUTES = (
    ("GET", r"/v1\.0/me/mailFolders"),
    ("GET", r"/v1\.0/me/mailFolders/(deleteditems|junkemail)"),  # solo per averne l'id
    ("GET", r"/v1\.0/me/mailFolders/[A-Za-z0-9_%=-]+/childFolders"),
    ("GET", r"/v1\.0/me/mailFolders/[A-Za-z0-9_%=-]+/messages"),
    ("GET", r"/v1\.0/me/messages"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/\$value"),
    ("POST", r"/v1\.0/me/messages"),  # POST sulla collezione = nuova bozza
    ("POST", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/createReply"),
    ("POST", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/createReplyAll"),
)
_SELECT = "id,conversationId,subject,from,toRecipients,receivedDateTime,hasAttachments,isRead,flag,bodyPreview"
_THREAD_PAGE_SIZE = 100
_MAX_EXCLUDED_FOLDERS = 200  # Cestino, Indesiderata e le loro sottocartelle


def _term(value: str) -> str:
    # Frase tra virgolette con escape: niente operatori KQL dal chiamante.
    return '\\"' + value.replace('"', " ").replace("\\", " ") + '\\"'


def _has_kql(criteria: Criteria) -> bool:
    return bool(
        criteria.text or criteria.sender or criteria.recipient or criteria.subject
    )


def build_search(criteria: Criteria) -> str:
    terms = []
    if criteria.text:
        terms.append(_term(criteria.text))
    if criteria.sender:
        terms.append("from:" + _term(criteria.sender))
    if criteria.recipient:
        terms.append("to:" + _term(criteria.recipient))
    if criteria.subject:
        terms.append("subject:" + _term(criteria.subject))
    if criteria.after:
        terms.append(f"received>={iso_utc(criteria.after)}")
    if criteria.before:
        terms.append(f"received<{iso_utc(criteria.before)}")
    if criteria.unread_only:
        terms.append("isRead:false")
    if criteria.has_attachments:
        terms.append("hasAttachments:true")
    return f'"{" AND ".join(terms)}"' if terms else ""


def build_filter(criteria: Criteria) -> str:
    clauses = []
    if criteria.unread_only:
        clauses.append("isRead eq false")
    if criteria.flagged_only:
        clauses.append("flag/flagStatus eq 'flagged'")
    if criteria.has_attachments:
        clauses.append("hasAttachments eq true")
    if criteria.after:
        clauses.append(f"receivedDateTime ge {iso_utc(criteria.after)}")
    if criteria.before:
        clauses.append(f"receivedDateTime lt {iso_utc(criteria.before)}")
    return " and ".join(clauses)


def _address(entry) -> str:
    return one_line(((entry or {}).get("emailAddress") or {}).get("address") or "", 320)


def _is_flagged(item: dict) -> bool | None:
    flag = item.get("flag")
    if not isinstance(flag, dict):
        return None
    status = flag.get("flagStatus")
    if not isinstance(status, str):
        return None
    return status == "flagged"


def _summary(item: dict) -> Summary:
    return Summary(
        item["id"],
        item.get("receivedDateTime"),
        None,
        item.get("hasAttachments"),
        one_line(item.get("subject") or ""),
        _address(item.get("from")),
        [_address(r) for r in (item.get("toRecipients") or [])[:50]],
        one_line(item.get("bodyPreview") or "", 300),
        thread_id=item.get("conversationId"),
        is_unread=None if item.get("isRead") is None else not bool(item["isRead"]),
        is_flagged=_is_flagged(item),
    )


def _next_page_token(found: dict) -> str | None:
    # Dal nextLink si prende solo il token di pagina, mai l'URL.
    query = parse_qs(urlsplit(found.get("@odata.nextLink", "")).query)
    return next(
        (f"{k}={query[k][0]}" for k in ("$skiptoken", "$skip") if k in query), None
    )


def _is_excluded_folder(item: dict) -> bool:
    well_known = (item.get("wellKnownName") or "").strip().lower()
    if well_known:
        return well_known in _EXCLUDED_WELL_KNOWN
    folder_id = (item.get("id") or "").strip().lower()
    if folder_id in _EXCLUDED_WELL_KNOWN:
        return True
    name = (item.get("displayName") or "").strip().lower()
    return name in _EXCLUDED_NAMES


def _folder_role(item: dict) -> str:
    well_known = (item.get("wellKnownName") or "").strip().lower()
    if well_known:
        return _ROLE_BY_WELL_KNOWN.get(well_known, "custom")
    folder_id = (item.get("id") or "").strip().lower()
    if folder_id in _ROLE_BY_WELL_KNOWN:
        return _ROLE_BY_WELL_KNOWN[folder_id]
    name = (item.get("displayName") or "").strip().lower()
    return _ROLE_BY_NAME.get(name, "custom")


class OutlookProvider:
    kind = "outlook"

    def __init__(
        self, address: str, transport: HttpTransport, max_asc_scan: int = MAX_ASC_SCAN
    ):
        self.address = address
        self._http = transport
        self._max_asc_scan = max_asc_scan
        self._asc_cache: AscCursorCache[Summary] = AscCursorCache()
        self._lock = threading.Lock()
        self._excluded_ids: set[str] = set()
        self._excluded_loaded = False
        self._excluded_event: threading.Event | None = None

    def _fetch_folder_pages(
        self, path: str, max_items: int
    ) -> tuple[list[dict], list[str], bool]:
        kept: list[dict] = []
        excluded: list[str] = []
        token: str | None = None
        while True:
            params: dict = {"$top": 100, "$select": _FOLDER_SELECT}
            if token:
                key, _, value = token.partition("=")
                params[key] = value
            found = self._http.json("GET", path, params=params)
            for item in found.get("value", []):
                folder_id = item.get("id")
                if not isinstance(folder_id, str) or not folder_id:
                    continue
                if _is_excluded_folder(item):
                    excluded.append(folder_id)
                    continue
                if len(kept) >= max_items:
                    return kept, excluded, True
                kept.append(item)
            token = _next_page_token(found)
            if not token:
                return kept, excluded, False
            if len(kept) >= max_items:
                return kept, excluded, True

    def list_folders(self) -> tuple[list[Folder], bool]:
        out: list[Folder] = []
        excluded: set[str] = set()
        truncated = False
        frontier: list[tuple[str, str | None]] = [("/v1.0/me/mailFolders", None)]
        executor: ThreadPoolExecutor | None = None
        try:
            for depth in range(MAX_FOLDER_DEPTH + 1):
                if not frontier:
                    break
                if len(out) >= MAX_FOLDERS:
                    truncated = True
                    break
                remaining = MAX_FOLDERS - len(out)
                level_results: list = []
                if len(frontier) == 1:
                    level_results = [
                        self._fetch_folder_pages(frontier[0][0], remaining)
                    ]
                else:
                    if executor is None:
                        executor = ThreadPoolExecutor(
                            max_workers=MAX_FOLDER_WORKERS,
                            thread_name_prefix="outlook-folders",
                        )
                    future_to_index = {
                        executor.submit(self._fetch_folder_pages, path, remaining): idx
                        for idx, (path, _) in enumerate(frontier)
                    }
                    level_results = [None] * len(frontier)
                    for future in as_completed(future_to_index):
                        level_results[future_to_index[future]] = future.result()

                next_frontier: list[tuple[str, str | None]] = []
                for (_, parent_id), (items, page_excluded, page_truncated) in zip(
                    frontier, level_results, strict=False
                ):
                    excluded.update(page_excluded)
                    if page_truncated:
                        truncated = True
                    for item in items:
                        if len(out) >= MAX_FOLDERS:
                            truncated = True
                            break
                        folder_id = item["id"]
                        display_name = one_line(item.get("displayName") or folder_id)
                        out.append(
                            Folder(
                                folder_id,
                                display_name,
                                _folder_role(item),
                                parent_id,
                                unread_count=opt_int(item.get("unreadItemCount")),
                                total_count=opt_int(item.get("totalItemCount")),
                            )
                        )
                        if (item.get("childFolderCount") or 0) > 0:
                            if depth < MAX_FOLDER_DEPTH:
                                child_path = f"/v1.0/me/mailFolders/{quote(folder_id, safe='=')}/childFolders"
                                next_frontier.append((child_path, folder_id))
                            else:
                                truncated = True
                frontier = next_frontier
        finally:
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)

        with self._lock:
            # Solo un'aggiunta: i nomi dipendono dalla lingua, la lettura completa resta da fare.
            self._excluded_ids.update(excluded)
        return out, truncated

    def _ensure_excluded_ids(self) -> frozenset[str]:
        while True:
            with self._lock:
                if self._excluded_loaded:
                    return frozenset(self._excluded_ids)
                event = self._excluded_event
                if event is None:
                    event = threading.Event()
                    self._excluded_event = event
                    leader = True
                else:
                    leader = False
            if not leader:
                event.wait()
                continue
            try:
                discovered = self._excluded_folder_ids()
                with self._lock:
                    self._excluded_ids.update(discovered)
                    self._excluded_loaded = True
                    return frozenset(self._excluded_ids)
            finally:
                with self._lock:
                    if self._excluded_event is event:
                        self._excluded_event = None
                event.set()

    def _excluded_folder_ids(self) -> set[str]:
        """Id di Cestino e Indesiderata e di tutte le loro sottocartelle. Graph v1.0 non ha
        wellKnownName e i nomi sono nella lingua della casella: si parte dai nomi riservati nel
        percorso. Se non si riesce a sapere quali sono, errore: mai inclusione silenziosa."""
        failure = GatewayError(
            "PROVIDER_UNAVAILABLE",
            "Cestino o posta indesiderata non identificabili: nulla letto",
        )
        ids: set[str] = set()
        try:
            queue = [
                self._http.json(
                    "GET", f"/v1.0/me/mailFolders/{name}", params={"$select": "id"}
                ).get("id")
                for name in sorted(_EXCLUDED_WELL_KNOWN)
            ]
            while queue:
                folder_id = queue.pop()
                if not folder_id or len(ids) >= _MAX_EXCLUDED_FOLDERS:
                    raise failure
                if folder_id in ids:
                    continue
                ids.add(folder_id)
                path = f"/v1.0/me/mailFolders/{quote(folder_id, safe='=')}/childFolders"
                params = {
                    "$select": "id",
                    "$top": _THREAD_PAGE_SIZE,
                    "includeHiddenFolders": "true",
                }
                for _ in range(_MAX_EXCLUDED_FOLDERS):
                    found = self._http.json("GET", path, params=params)
                    queue.extend(child.get("id") for child in found.get("value", []))
                    token = _next_page_token(found)
                    if not token:
                        break
                    key, _, value = token.partition("=")
                    params[key] = value
                else:
                    raise failure
        except GatewayError as exc:
            if exc.code in ("AUTH_REQUIRED", "RATE_LIMITED"):
                raise
            raise failure from None
        return ids

    def close(self) -> None:
        self._http.close()

    def _search_target(self, criteria: Criteria) -> tuple[str, str, frozenset[str]]:
        select = _SELECT
        excluded_ids: frozenset[str] = frozenset()
        if criteria.folder_native_id is not None:
            path = f"/v1.0/me/mailFolders/{quote(criteria.folder_native_id, safe='=')}/messages"
        elif criteria.folder == "all":
            path = "/v1.0/me/messages"
            select += ",parentFolderId"
            excluded_ids = self._ensure_excluded_ids()
        else:
            path = f"/v1.0/me/mailFolders/{_FOLDERS[criteria.folder]}/messages"
        return path, select, excluded_ids

    def _search_kql_asc(self, criteria: Criteria, limit: int, cursor: str | None):
        if cursor:
            scan_id, summaries, offset = self._asc_cache.load(cursor)
        else:
            search = build_search(criteria)
            path, select, excluded_ids = self._search_target(criteria)

            def _fetch_page(
                page_size: int, token: str | None
            ) -> tuple[list[Summary], str | None]:
                params: dict = {"$top": page_size, "$select": select, "$search": search}
                if token:
                    key, _, value = token.partition("=")
                    params[key] = value
                found = self._http.json("GET", path, params=params)
                items = found.get("value", [])
                if criteria.folder == "all":
                    items = [
                        item
                        for item in items
                        if (item.get("parentFolderId") or "") not in excluded_ids
                        and (item.get("parentFolderId") or "").strip().lower()
                        not in _EXCLUDED_WELL_KNOWN
                    ]
                return [_summary(item) for item in items], _next_page_token(found)

            collected = collect_asc_pages(
                _fetch_page,
                max_scan=self._max_asc_scan,
                max_page_size=250,
            )
            summaries = [
                s
                for s in collected
                if in_range(s.received_at, criteria.after, criteria.before)
                and (not criteria.flagged_only or s.is_flagged is True)
            ]
            summaries.reverse()
            scan_id, offset = self._asc_cache.store(summaries), 0

        page = summaries[offset : offset + limit]
        next_offset = offset + len(page)
        more = (
            AscCursorCache.format_cursor(scan_id, next_offset)
            if next_offset < len(summaries)
            else None
        )
        return SearchResult(page, more, total_count=len(summaries), total_estimate=None)

    def search(
        self, criteria: Criteria, limit: int, cursor: str | None
    ) -> SearchResult:
        use_kql = _has_kql(criteria)
        if use_kql and criteria.order == "asc":
            return self._search_kql_asc(criteria, limit, cursor)
        path, select, excluded_ids = self._search_target(criteria)
        single_folder_filter = criteria.folder != "all" and not use_kql
        params: dict = {"$top": limit, "$select": select}
        if single_folder_filter:
            params["$count"] = "true"
        if use_kql:
            params["$search"] = build_search(criteria)
        else:
            if filt := build_filter(criteria):
                params["$filter"] = filt
            if criteria.order == "asc":
                params["$orderby"] = "receivedDateTime asc"
        if cursor:
            key, _, value = cursor.partition("=")
            params[key] = value
        found = self._http.json("GET", path, params=params)
        items = found.get("value", [])
        if criteria.folder == "all":
            items = [
                item
                for item in items
                if (item.get("parentFolderId") or "") not in excluded_ids
                and (item.get("parentFolderId") or "").strip().lower()
                not in _EXCLUDED_WELL_KNOWN
            ]
        results = [
            s
            for s in (_summary(item) for item in items[:limit])
            if in_range(s.received_at, criteria.after, criteria.before)
            and (not (use_kql and criteria.flagged_only) or s.is_flagged is True)
        ]
        next_token = _next_page_token(found)
        total_count: int | None = None
        if single_folder_filter:
            total_count = opt_int(found.get("@odata.count"))
            if (
                total_count is None
                and cursor is None
                and next_token is None
                and len(items) <= limit
            ):
                total_count = len(results)
        elif cursor is None and next_token is None and len(items) <= limit:
            total_count = len(results)
        return SearchResult(
            results, next_token, total_count=total_count, total_estimate=None
        )

    def _batch_workers(self) -> int:
        pool_size = getattr(self._http, "max_connections", DEFAULT_FETCH_WORKERS)
        if not isinstance(pool_size, int) or pool_size < 1:
            return DEFAULT_FETCH_WORKERS
        return pool_size

    def fetch(self, native_id: str) -> Fetched:
        path = f"/v1.0/me/messages/{quote(native_id, safe='=')}"
        meta = self._http.json(
            "GET", path, params={"$select": "receivedDateTime,conversationId"}
        )
        return Fetched(
            self._http.request("GET", path + "/$value"),
            meta.get("receivedDateTime"),
            meta.get("conversationId"),
            native_id=native_id,
        )

    def _conversation(self, native_thread_id: str) -> tuple[list[dict], bool]:
        """Tutti i messaggi della conversazione, seguendo nextLink; True se ne restano fuori."""
        escaped = native_thread_id.replace("'", "''")
        params = {
            "$filter": f"conversationId eq '{escaped}'",
            "$select": "id,receivedDateTime,conversationId,parentFolderId",
            "$top": _THREAD_PAGE_SIZE,
        }
        items: list[dict] = []
        for _ in range(MAX_THREAD_SCAN):  # anche con pagine cortissime il giro finisce
            found = self._http.json("GET", "/v1.0/me/messages", params=params)
            items.extend(found.get("value", []))
            token = _next_page_token(found)
            if len(items) >= MAX_THREAD_SCAN:
                return items[:MAX_THREAD_SCAN], bool(token) or len(
                    items
                ) > MAX_THREAD_SCAN
            if not token:
                if found.get("@odata.nextLink"):
                    break  # pagina successiva che non sappiamo seguire: si dichiara
                return items, False
            key, _, value = token.partition("=")
            params[key] = value
        return items, True

    def fetch_thread(
        self,
        native_thread_id: str,
        limit: int,
        start_id: str | None = None,
        include_trash_and_spam: bool = False,
    ) -> Thread:
        excluded = None if include_trash_and_spam else self._excluded_folder_ids()
        items, capped = self._conversation(native_thread_id)
        if excluded is not None:
            if any(not m.get("parentFolderId") for m in items):
                raise GatewayError(
                    "PROVIDER_UNAVAILABLE",
                    "cartella di un messaggio sconosciuta: nulla letto",
                )
            kept = [m for m in items if m["parentFolderId"] not in excluded]
            if items and not kept:
                raise GatewayError(
                    "NOT_FOUND",
                    "conversazione solo nel Cestino o in posta indesiderata: "
                    "per leggerla serve include_trash_and_spam",
                )
            items = kept
        items.sort(key=lambda m: (m.get("receivedDateTime") or "", m["id"]))
        page, next_id = thread_window(items, [m["id"] for m in items], start_id, limit)
        results: list[Fetched] = []
        for item in page:
            path = f"/v1.0/me/messages/{quote(item['id'], safe='=')}"
            results.append(
                Fetched(
                    self._http.request("GET", path + "/$value"),
                    item.get("receivedDateTime"),
                    item.get("conversationId") or native_thread_id,
                    native_id=item["id"],
                )
            )
        return Thread(
            results,
            len(items),
            next_id,
            limits=("scan_limit_reached",) if capped else (),
        )

    def fetch_many(
        self,
        native_ids: list[str],
        deadline: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> dict[str, Fetched | GatewayError]:
        unique_ids = list(dict.fromkeys(native_ids))
        if not unique_ids:
            return {}
        tasks: list[tuple[tuple[str, str], Callable[[], object]]] = []
        for nid in unique_ids:
            path = f"/v1.0/me/messages/{quote(nid, safe='=')}"
            tasks.append(
                (
                    (nid, "meta"),
                    partial(
                        self._http.json,
                        "GET",
                        path,
                        params={"$select": "receivedDateTime,conversationId"},
                    ),
                )
            )
            tasks.append(
                ((nid, "raw"), partial(self._http.request, "GET", path + "/$value"))
            )
        raw_results = run_concurrent_batch(
            tasks,
            max_workers=self._batch_workers(),
            deadline=deadline,
            clock=clock,
            thread_name_prefix="outlook-fetch",
        )
        results: dict[str, Fetched | GatewayError] = {}
        for nid in unique_ids:
            meta = raw_results.get((nid, "meta"))
            raw = raw_results.get((nid, "raw"))
            if isinstance(meta, GatewayError):
                results[nid] = meta
            elif isinstance(raw, GatewayError):
                results[nid] = raw
            elif not isinstance(meta, dict) or not isinstance(raw, bytes):
                results[nid] = GatewayError("PROVIDER_UNAVAILABLE")
            elif len(raw) > MAX_MESSAGE_BYTES:
                results[nid] = GatewayError("LIMIT_EXCEEDED")
            else:
                results[nid] = Fetched(
                    raw,
                    meta.get("receivedDateTime"),
                    meta.get("conversationId"),
                    native_id=nid,
                )
        return results

    def create_draft(self, draft: Draft) -> None:
        def recipients(values):
            return [{"emailAddress": {"address": a}} for a in values]

        message = {
            "subject": draft.subject,
            "toRecipients": recipients(draft.to),
            "ccRecipients": recipients(draft.cc),
        }
        if draft.reply_to_native_id:
            action = "createReplyAll" if draft.reply_all else "createReply"
            path = f"/v1.0/me/messages/{quote(draft.reply_to_native_id, safe='=')}/{action}"
            if draft.quote_original:
                payload = {"comment": draft.body, "message": message}
            else:
                message["body"] = {"contentType": "Text", "content": draft.body}
                payload = {"message": message}
            self._http.request("POST", path, payload=payload)
            return
        message["body"] = {"contentType": "Text", "content": draft.body}
        self._http.request("POST", "/v1.0/me/messages", payload=message)
