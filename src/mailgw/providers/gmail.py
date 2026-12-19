"""Gmail API. Lo scope `compose` permetterebbe l'invio: lo impedisce l'elenco ROUTES."""
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
from urllib.parse import quote

from ..mime import addresses, decode_words
from ..sanitize import one_line
from .base import MAX_FOLDERS, Criteria, Draft, Fetched, Folder, Summary, build_rfc822, iso
from .http import HttpTransport

ALLOWED_HOSTS = frozenset({("gmail.googleapis.com", 443)})
BASE_URL = "https://gmail.googleapis.com"
_ROOT = "/gmail/v1/users/me"
ROUTES = (
    ("GET", _ROOT + r"/labels"),
    ("GET", _ROOT + r"/messages"),
    ("GET", _ROOT + r"/messages/[A-Za-z0-9_-]+"),
    ("GET", _ROOT + r"/threads/[A-Za-z0-9_-]+"),
    ("POST", _ROOT + r"/drafts"),
)
_LABELS = {"inbox": "INBOX", "sent": "SENT", "drafts": "DRAFT"}
_EXCLUDED_LABELS = frozenset({"TRASH", "SPAM"})
_ROLE_OF_LABEL = {"INBOX": "inbox", "SENT": "sent", "DRAFT": "drafts"}
MAX_METADATA_WORKERS = 8
_GMAIL_FIELDS = (
    "id,threadId,internalDate,sizeEstimate,labelIds,snippet,"
    "payload(headers,parts(filename,body/attachmentId,parts))"
)
_MAX_PART_DEPTH = 20


def _literal(value: str) -> str:
    """Tra virgolette gli operatori di ricerca restano testo."""
    return '"' + value.replace('"', " ").replace("\\", " ") + '"'


def build_query(criteria: Criteria) -> str:
    terms = []
    if criteria.text:
        terms.append(_literal(criteria.text))
    if criteria.sender:
        terms.append("from:" + _literal(criteria.sender))
    if criteria.subject:
        terms.append("subject:" + _literal(criteria.subject))
    if criteria.after:
        terms.append(f"after:{criteria.after:%Y/%m/%d}")
    if criteria.before:
        terms.append(f"before:{criteria.before:%Y/%m/%d}")
    if criteria.unread_only:
        terms.append("is:unread")
    if criteria.has_attachments:
        terms.append("has:attachment")
    return " ".join(terms)


def _has_attachments(part, depth: int = 0) -> bool:
    if not isinstance(part, dict) or depth > _MAX_PART_DEPTH:
        return False
    body = part.get("body")
    if part.get("filename") or (isinstance(body, dict) and body.get("attachmentId")):
        return True
    return any(_has_attachments(child, depth + 1) for child in (part.get("parts") or ()))


def _when(milliseconds) -> str | None:
    if not milliseconds:
        return None
    return iso(datetime.datetime.fromtimestamp(int(milliseconds) / 1000, datetime.timezone.utc))


class GmailProvider:
    kind = "gmail"

    def __init__(self, address: str, transport: HttpTransport):
        self.address = address
        self._http = transport

    def list_folders(self) -> tuple[list[Folder], bool]:
        found = self._http.json("GET", _ROOT + "/labels")
        raw_labels = []
        for label in found.get("labels", []):
            label_id = label.get("id")
            if not isinstance(label_id, str) or not label_id:
                continue
            if label_id.upper() in _EXCLUDED_LABELS:
                continue
            raw_labels.append(label)
        truncated = len(raw_labels) > MAX_FOLDERS
        kept = raw_labels[:MAX_FOLDERS]
        by_name = {
            (lbl.get("name") or lbl["id"]): lbl["id"]
            for lbl in kept
        }
        folders = []
        for label in kept:
            label_id = label["id"]
            name = label.get("name") or label_id
            role = _ROLE_OF_LABEL.get(label_id)
            if role is None:
                role = "system" if label.get("type") == "system" else "custom"
            parent_native_id = None
            if "/" in name:
                parent_name = name.rsplit("/", 1)[0]
                parent_native_id = by_name.get(parent_name)
            folders.append(Folder(label_id, one_line(name), role, parent_native_id))
        return folders, truncated

    def _fetch_summary(self, message_id: str, thread_id: str | None = None) -> Summary:
        meta = self._http.json(
            "GET", f"{_ROOT}/messages/{quote(message_id, safe='')}",
            params={"format": "full", "fields": _GMAIL_FIELDS})
        payload = meta.get("payload") or {}
        headers = {h["name"].lower(): h["value"]
                   for h in payload.get("headers", [])}
        is_unread = "UNREAD" in (meta.get("labelIds") or ())
        return Summary(
            message_id, _when(meta.get("internalDate")), meta.get("sizeEstimate"),
            _has_attachments(payload),
            decode_words(headers.get("subject", "")),
            one_line(decode_words(headers.get("from", "")), 320),
            addresses(headers.get("to", "")), one_line(meta.get("snippet", ""), 300),
            thread_id=meta.get("threadId") or thread_id,
            is_unread=is_unread)

    def close(self) -> None:
        self._http.close()

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        params: dict = {"maxResults": limit}
        if criteria.folder_native_id is not None:
            params["labelIds"] = criteria.folder_native_id
        elif criteria.folder != "all":
            params["labelIds"] = _LABELS[criteria.folder]
        if query := build_query(criteria):
            params["q"] = query
        if cursor:
            params["pageToken"] = cursor
        found = self._http.json("GET", _ROOT + "/messages", params=params)
        items = found.get("messages", [])[:limit]
        if len(items) <= 1:
            results = [self._fetch_summary(item["id"], item.get("threadId")) for item in items]
        else:
            executor = ThreadPoolExecutor(
                max_workers=min(MAX_METADATA_WORKERS, len(items)),
                thread_name_prefix="gmail-meta",
            )
            try:
                future_to_index = {
                    executor.submit(self._fetch_summary, item["id"], item.get("threadId")): idx
                    for idx, item in enumerate(items)
                }
                results = [None] * len(items)
                for future in as_completed(future_to_index):
                    results[future_to_index[future]] = future.result()
            finally:
                executor.shutdown(wait=True, cancel_futures=True)
        return results, found.get("nextPageToken")

    def fetch(self, native_id: str) -> Fetched:
        data = self._http.json("GET", f"{_ROOT}/messages/{quote(native_id, safe='')}",
                               params={"format": "raw"})
        raw = data["raw"]
        return Fetched(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)),
                       _when(data.get("internalDate")), data.get("threadId"),
                       native_id=native_id)

    def fetch_thread(self, native_thread_id: str, limit: int) -> list[Fetched]:
        data = self._http.json("GET", f"{_ROOT}/threads/{quote(native_thread_id, safe='')}",
                               params={"format": "minimal"})
        items = sorted(data.get("messages", []),
                       key=lambda m: int(m.get("internalDate") or 0))
        results: list[Fetched] = []
        for item in items[:limit]:
            if "raw" in item:
                raw = item["raw"]
                results.append(Fetched(
                    base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)),
                    _when(item.get("internalDate")),
                    item.get("threadId") or native_thread_id,
                    native_id=item.get("id")))
            else:
                results.append(self.fetch(item["id"]))
        return results

    def create_draft(self, draft: Draft) -> None:
        message = {"raw": base64.urlsafe_b64encode(build_rfc822(self.address, draft)).decode()}
        if draft.thread_id:
            message["threadId"] = draft.thread_id
        self._http.request("POST", _ROOT + "/drafts", payload={"message": message})
