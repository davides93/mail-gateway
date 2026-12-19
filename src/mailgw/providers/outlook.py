"""Microsoft Graph. Nessuna rotta per send, move, delete o PATCH."""
import threading
from urllib.parse import parse_qs, quote, urlsplit

from ..errors import GatewayError
from ..sanitize import one_line
from .base import MAX_FOLDERS, Criteria, Draft, Fetched, Folder, Summary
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
    ("GET", r"/v1\.0/me/mailFolders/[A-Za-z0-9_%=-]+/childFolders"),
    ("GET", r"/v1\.0/me/mailFolders/[A-Za-z0-9_%=-]+/messages"),
    ("GET", r"/v1\.0/me/messages"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/\$value"),
    ("POST", r"/v1\.0/me/messages"),  # POST sulla collezione = nuova bozza
    ("POST", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/createReply"),
    ("POST", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/createReplyAll"),
)


def _term(value: str) -> str:
    # Frase tra virgolette con escape: niente operatori KQL dal chiamante.
    return '\\"' + value.replace('"', " ").replace("\\", " ") + '\\"'


def build_search(criteria: Criteria) -> str:
    terms = []
    if criteria.text:
        terms.append(_term(criteria.text))
    if criteria.sender:
        terms.append("from:" + _term(criteria.sender))
    if criteria.subject:
        terms.append("subject:" + _term(criteria.subject))
    if criteria.after:
        terms.append(f"received>={criteria.after.isoformat()}")
    if criteria.before:
        terms.append(f"received<{criteria.before.isoformat()}")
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
        clauses.append(f"receivedDateTime ge {criteria.after.isoformat()}T00:00:00Z")
    if criteria.before:
        clauses.append(f"receivedDateTime lt {criteria.before.isoformat()}T00:00:00Z")
    return " and ".join(clauses)


def _address(entry) -> str:
    return one_line(((entry or {}).get("emailAddress") or {}).get("address") or "", 320)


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

    def __init__(self, address: str, transport: HttpTransport):
        self.address = address
        self._http = transport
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

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        select = "id,conversationId,subject,from,toRecipients,receivedDateTime,hasAttachments,isRead,bodyPreview"
        excluded_ids: frozenset[str] = frozenset()
        if criteria.folder_native_id is not None:
            path = f"/v1.0/me/mailFolders/{quote(criteria.folder_native_id, safe='=')}/messages"
        elif criteria.folder == "all":
            path = "/v1.0/me/messages"
            select += ",parentFolderId"
            excluded_ids = self._ensure_excluded_ids()
        else:
            path = f"/v1.0/me/mailFolders/{_FOLDERS[criteria.folder]}/messages"
        params: dict = {"$top": limit, "$select": select}
        if criteria.text or criteria.sender or criteria.subject:
            params["$search"] = build_search(criteria)
        elif odata_filter := build_filter(criteria):
            params["$filter"] = odata_filter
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
        results = [Summary(
            item["id"], item.get("receivedDateTime"), None, item.get("hasAttachments"),
            one_line(item.get("subject") or ""), _address(item.get("from")),
            [_address(r) for r in (item.get("toRecipients") or [])[:50]],
            one_line(item.get("bodyPreview") or "", 300),
            thread_id=item.get("conversationId"),
            is_unread=None if item.get("isRead") is None else not bool(item["isRead"]))
            for item in items[:limit]]
        return results, _next_page_token(found)

    def fetch(self, native_id: str) -> Fetched:
        path = f"/v1.0/me/messages/{quote(native_id, safe='=')}"
        meta = self._http.json("GET", path, params={"$select": "receivedDateTime,conversationId"})
        return Fetched(self._http.request("GET", path + "/$value"), meta.get("receivedDateTime"),
                       meta.get("conversationId"), native_id=native_id)

    def fetch_thread(self, native_thread_id: str, limit: int) -> list[Fetched]:
        escaped = native_thread_id.replace("'", "''")
        found = self._http.json("GET", "/v1.0/me/messages", params={
            "$filter": f"conversationId eq '{escaped}'",
            "$select": "id,receivedDateTime,conversationId",
            "$top": limit,
        })
        items = sorted(found.get("value", []), key=lambda m: m.get("receivedDateTime") or "")
        results: list[Fetched] = []
        for item in items[:limit]:
            path = f"/v1.0/me/messages/{quote(item['id'], safe='=')}"
            results.append(Fetched(
                self._http.request("GET", path + "/$value"),
                item.get("receivedDateTime"),
                item.get("conversationId") or native_thread_id,
                native_id=item["id"]))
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
