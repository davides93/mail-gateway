"""Microsoft Graph. Nessuna rotta per send, move, delete o PATCH."""
import collections
import secrets
import threading
from urllib.parse import parse_qs, quote, urlsplit

from ..errors import GatewayError
from ..sanitize import one_line
from .base import (MAX_FOLDERS, MAX_THREAD_SCAN, Criteria, Draft, Fetched, Folder, Summary, Thread,
                   in_range, iso_utc, thread_window)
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
_SELECT = "id,conversationId,subject,from,toRecipients,receivedDateTime,hasAttachments,isRead,bodyPreview"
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
        thread_id=item.get("conversationId"),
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

    def _fetch_folder_pages(self, path: str, out: list[Folder], parent_id: str | None,
                            depth: int) -> bool:
        truncated = False
        token: str | None = None
        while True:
            params: dict = {"$top": 100}
            if token:
                key, _, value = token.partition("=")
                params[key] = value
            found = self._http.json("GET", path, params=params)
            items = found.get("value", [])
            for idx, item in enumerate(items):
                folder_id = item.get("id")
                if not isinstance(folder_id, str) or not folder_id:
                    continue
                if _is_excluded_folder(item):
                    with self._lock:
                        self._excluded_ids.add(folder_id)
                    continue
                if len(out) >= MAX_FOLDERS:
                    return True
                display_name = one_line(item.get("displayName") or folder_id)
                out.append(Folder(folder_id, display_name, _folder_role(item), parent_id))
                if (item.get("childFolderCount") or 0) > 0:
                    if depth < MAX_FOLDER_DEPTH:
                        child_path = f"/v1.0/me/mailFolders/{quote(folder_id, safe='=')}/childFolders"
                        if self._fetch_folder_pages(child_path, out, folder_id, depth + 1):
                            truncated = True
                            if len(out) >= MAX_FOLDERS:
                                return True
                    else:
                        truncated = True
            token = _next_page_token(found)
            if not token:
                break
            if len(out) >= MAX_FOLDERS:
                return True
        return truncated

    def list_folders(self) -> tuple[list[Folder], bool]:
        out: list[Folder] = []
        truncated = self._fetch_folder_pages("/v1.0/me/mailFolders", out, None, 0)
        with self._lock:
            self._excluded_loaded = True
        return out, truncated

    def _ensure_excluded_ids(self) -> frozenset[str]:
        with self._lock:
            loaded = self._excluded_loaded
            current = frozenset(self._excluded_ids)
        if loaded:
            return current
        try:
            self.list_folders()
        except GatewayError as exc:
            if exc.code != "NOT_FOUND":
                raise
        with self._lock:
            return frozenset(self._excluded_ids)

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
        meta = self._http.json("GET", path, params={"$select": "receivedDateTime,conversationId"})
        return Fetched(self._http.request("GET", path + "/$value"), meta.get("receivedDateTime"),
                       meta.get("conversationId"), native_id=native_id)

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
                return items[:MAX_THREAD_SCAN], bool(token) or len(items) > MAX_THREAD_SCAN
            if not token:
                if found.get("@odata.nextLink"):
                    break  # pagina successiva che non sappiamo seguire: si dichiara
                return items, False
            key, _, value = token.partition("=")
            params[key] = value
        return items, True

    def fetch_thread(self, native_thread_id: str, limit: int, start_id: str | None = None,
                     include_trash_and_spam: bool = False) -> Thread:
        excluded = None if include_trash_and_spam else self._excluded_folder_ids()
        items, capped = self._conversation(native_thread_id)
        if excluded is not None:
            if any(not m.get("parentFolderId") for m in items):
                raise GatewayError("PROVIDER_UNAVAILABLE",
                                   "cartella di un messaggio sconosciuta: nulla letto")
            kept = [m for m in items if m["parentFolderId"] not in excluded]
            if items and not kept:
                raise GatewayError(
                    "NOT_FOUND", "conversazione solo nel Cestino o in posta indesiderata: "
                                 "per leggerla serve include_trash_and_spam")
            items = kept
        items.sort(key=lambda m: (m.get("receivedDateTime") or "", m["id"]))
        page, next_id = thread_window(items, [m["id"] for m in items], start_id, limit)
        results: list[Fetched] = []
        for item in page:
            path = f"/v1.0/me/messages/{quote(item['id'], safe='=')}"
            results.append(Fetched(
                self._http.request("GET", path + "/$value"),
                item.get("receivedDateTime"),
                item.get("conversationId") or native_thread_id,
                native_id=item["id"]))
        return Thread(results, len(items), next_id,
                      limits=("scan_limit_reached",) if capped else ())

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
