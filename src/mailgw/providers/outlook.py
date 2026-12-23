"""Microsoft Graph. Nessuna rotta per send, move, delete o PATCH."""
import collections
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, quote, urlsplit

from ..errors import GatewayError
from ..sanitize import one_line
from .base import MAX_FOLDERS, Criteria, Draft, Fetched, Folder, Summary, in_range, iso_utc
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
_SELECT = "id,subject,from,toRecipients,receivedDateTime,hasAttachments,isRead,bodyPreview"
MAX_ASC_SCAN = 1000
_MAX_ASC_CURSORS = 64
_THREAD_PAGE_SIZE = 100
_MAX_EXCLUDED_FOLDERS = 200  # Cestino, Indesiderata e le loro sottocartelle


def _term(value: str) -> str:
    # Frase tra virgolette con escape: niente operatori KQL dal chiamante.
    return '\\"' + value.replace('"', " ").replace("\\", " ") + '\\"'


def _has_kql(criteria: Criteria) -> bool:
    return bool(criteria.text or criteria.sender or criteria.recipient or criteria.subject)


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
    if criteria.has_attachments:
        clauses.append("hasAttachments eq true")
    if criteria.after:
        clauses.append(f"receivedDateTime ge {iso_utc(criteria.after)}")
    if criteria.before:
        clauses.append(f"receivedDateTime lt {iso_utc(criteria.before)}")
    return " and ".join(clauses)


def _address(entry) -> str:
    return one_line(((entry or {}).get("emailAddress") or {}).get("address") or "", 320)


def _summary(item: dict) -> Summary:
    return Summary(
        item["id"], item.get("receivedDateTime"), None, item.get("hasAttachments"),
        one_line(item.get("subject") or ""), _address(item.get("from")),
        [_address(r) for r in (item.get("toRecipients") or [])[:50]],
        one_line(item.get("bodyPreview") or "", 300),
        is_unread=None if item.get("isRead") is None else not bool(item["isRead"]))


def _next_page_token(found: dict) -> str | None:
    # Dal nextLink si prende solo il token di pagina, mai l'URL.
    query = parse_qs(urlsplit(found.get("@odata.nextLink", "")).query)
    return next((f"{k}={query[k][0]}" for k in ("$skiptoken", "$skip") if k in query), None)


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

    def __init__(self, address: str, transport: HttpTransport, max_asc_scan: int = MAX_ASC_SCAN):
        self.address = address
        self._http = transport
        self._max_asc_scan = max_asc_scan
        self._asc_cursors: collections.OrderedDict[str, list[Summary]] = collections.OrderedDict()
        self._asc_lock = threading.Lock()
        self._lock = threading.Lock()
        self._excluded_ids: set[str] = set()
        self._excluded_loaded = False
        self._excluded_event: threading.Event | None = None

    def _fetch_folder_pages(self, path: str, max_items: int) -> tuple[list[dict], list[str], bool]:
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
                if len(frontier) == 1:
                    level_results = [self._fetch_folder_pages(frontier[0][0], remaining)]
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
                for (_, parent_id), (items, page_excluded, page_truncated) in zip(frontier, level_results):
                    excluded.update(page_excluded)
                    if page_truncated:
                        truncated = True
                    for item in items:
                        if len(out) >= MAX_FOLDERS:
                            truncated = True
                            break
                        folder_id = item["id"]
                        display_name = one_line(item.get("displayName") or folder_id)
                        out.append(Folder(folder_id, display_name, _folder_role(item), parent_id))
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
        failure = GatewayError("PROVIDER_UNAVAILABLE",
                               "Cestino o posta indesiderata non identificabili: nulla letto")
        ids: set[str] = set()
        try:
            queue = [self._http.json("GET", f"/v1.0/me/mailFolders/{name}",
                                     params={"$select": "id"}).get("id")
                     for name in sorted(_EXCLUDED_WELL_KNOWN)]
            while queue:
                folder_id = queue.pop()
                if not folder_id or len(ids) >= _MAX_EXCLUDED_FOLDERS:
                    raise failure
                if folder_id in ids:
                    continue
                ids.add(folder_id)
                path = f"/v1.0/me/mailFolders/{quote(folder_id, safe='=')}/childFolders"
                params = {"$select": "id", "$top": _THREAD_PAGE_SIZE, "includeHiddenFolders": "true"}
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

    def _store_asc(self, summaries: list[Summary]) -> str:
        scan_id = secrets.token_hex(12)
        with self._asc_lock:
            self._asc_cursors[scan_id] = summaries
            self._asc_cursors.move_to_end(scan_id)
            while len(self._asc_cursors) > _MAX_ASC_CURSORS:
                self._asc_cursors.popitem(last=False)
        return scan_id

    def _load_asc(self, cursor: str) -> tuple[str, list[Summary], int]:
        parts = cursor.split(":")
        if len(parts) != 3 or parts[0] != "asc" or not parts[2].isdigit():
            raise GatewayError("CURSOR_EXPIRED")
        scan_id, offset = parts[1], int(parts[2])
        with self._asc_lock:
            summaries = self._asc_cursors.get(scan_id)
            if summaries is None:
                raise GatewayError("CURSOR_EXPIRED")
            self._asc_cursors.move_to_end(scan_id)
        return scan_id, summaries, offset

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
            scan_id, summaries, offset = self._load_asc(cursor)
        else:
            collected: list[Summary] = []
            search = build_search(criteria)
            token = None
            path, select, excluded_ids = self._search_target(criteria)
            for _ in range(self._max_asc_scan + 2):
                remaining = self._max_asc_scan - len(collected)
                params: dict = {"$top": min(250, remaining + 1), "$select": select, "$search": search}
                if token:
                    key, _, value = token.partition("=")
                    params[key] = value
                found = self._http.json("GET", path, params=params)
                items = found.get("value", [])
                if criteria.folder == "all":
                    items = [
                        item for item in items
                        if (item.get("parentFolderId") or "") not in excluded_ids
                        and (item.get("parentFolderId") or "").strip().lower() not in _EXCLUDED_WELL_KNOWN
                    ]
                collected.extend(_summary(item) for item in items)
                if len(collected) > self._max_asc_scan:
                    raise GatewayError(
                        "LIMIT_EXCEEDED",
                        "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                    )
                token = _next_page_token(found)
                if not token:
                    break
                if len(collected) >= self._max_asc_scan:
                    raise GatewayError(
                        "LIMIT_EXCEEDED",
                        "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                    )
            else:
                raise GatewayError(
                    "LIMIT_EXCEEDED",
                    "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                )
            summaries = [s for s in collected if in_range(s.received_at, criteria.after, criteria.before)]
            summaries.reverse()
            scan_id, offset = self._store_asc(summaries), 0

        page = summaries[offset:offset + limit]
        next_offset = offset + len(page)
        more = f"asc:{scan_id}:{next_offset}" if next_offset < len(summaries) else None
        return page, more

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        use_kql = _has_kql(criteria)
        if use_kql and criteria.order == "asc":
            return self._search_kql_asc(criteria, limit, cursor)
        path, select, excluded_ids = self._search_target(criteria)
        params: dict = {"$top": limit, "$select": select}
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
                item for item in items
                if (item.get("parentFolderId") or "") not in excluded_ids
                and (item.get("parentFolderId") or "").strip().lower() not in _EXCLUDED_WELL_KNOWN
            ]
        results = [
            s for s in (_summary(item) for item in items[:limit])
            if in_range(s.received_at, criteria.after, criteria.before)
        ]
        return results, _next_page_token(found)

    def fetch(self, native_id: str) -> Fetched:
        path = f"/v1.0/me/messages/{quote(native_id, safe='=')}"
        meta = self._http.json("GET", path, params={"$select": "receivedDateTime"})
        return Fetched(self._http.request("GET", path + "/$value"), meta.get("receivedDateTime"))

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
