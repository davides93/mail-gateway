"""Gmail API. Lo scope `compose` permetterebbe l'invio: lo impedisce l'elenco ROUTES."""
import base64
import collections
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import secrets
import threading
from urllib.parse import quote

from ..errors import GatewayError
from ..mime import addresses, decode_words
from ..sanitize import one_line
from .base import (MAX_FOLDERS, Criteria, Draft, Fetched, Folder, Summary,
                   as_utc, build_rfc822, in_range, is_subday, iso)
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
MAX_ASC_SCAN = 1000
_MAX_ASC_CURSORS = 64
_EXCLUDED_LABELS = frozenset({"TRASH", "SPAM"})
_ROLE_OF_LABEL = {"INBOX": "inbox", "SENT": "sent", "DRAFT": "drafts"}
MAX_METADATA_WORKERS = 8
_GMAIL_PARTS_MASK_DEPTH = 6


def _parts_field_mask(depth: int) -> str:
    if depth < 1:
        raise ValueError("depth must be >= 1")
    mask = "parts(filename,body/attachmentId)"
    for _ in range(depth - 1):
        mask = f"parts(filename,body/attachmentId,{mask})"
    return mask


_GMAIL_FIELDS = (
    "id,threadId,internalDate,sizeEstimate,labelIds,snippet,"
    f"payload(headers,{_parts_field_mask(_GMAIL_PARTS_MASK_DEPTH)})"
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
    if criteria.recipient:
        terms.append("to:" + _literal(criteria.recipient))
    if criteria.subject:
        terms.append("subject:" + _literal(criteria.subject))
    if criteria.after:
        if is_subday(criteria.after):
            terms.append(f"after:{int(as_utc(criteria.after).timestamp())}")
        else:
            terms.append(f"after:{criteria.after:%Y/%m/%d}")
    if criteria.before:
        if is_subday(criteria.before):
            utc_before = as_utc(criteria.before)
            epoch = int(utc_before.timestamp()) + (1 if utc_before.microsecond else 0)
            terms.append(f"before:{epoch}")
        else:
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

    def __init__(self, address: str, transport: HttpTransport, max_asc_scan: int = MAX_ASC_SCAN):
        self.address = address
        self._http = transport
        self._max_asc_scan = max_asc_scan
        self._asc_cursors: collections.OrderedDict[str, list[str]] = collections.OrderedDict()
        self._asc_lock = threading.Lock()

    def _store_asc(self, ids: list[str]) -> str:
        scan_id = secrets.token_hex(12)
        with self._asc_lock:
            self._asc_cursors[scan_id] = ids
            self._asc_cursors.move_to_end(scan_id)
            while len(self._asc_cursors) > _MAX_ASC_CURSORS:
                self._asc_cursors.popitem(last=False)
        return scan_id

    def _load_asc(self, cursor: str) -> tuple[str, list[str], int]:
        parts = cursor.split(":")
        if len(parts) != 3 or parts[0] != "asc" or not parts[2].isdigit():
            raise GatewayError("CURSOR_EXPIRED")
        scan_id, offset = parts[1], int(parts[2])
        with self._asc_lock:
            ids = self._asc_cursors.get(scan_id)
            if ids is None:
                raise GatewayError("CURSOR_EXPIRED")
            self._asc_cursors.move_to_end(scan_id)
        return scan_id, ids, offset

    def _search_asc(self, criteria: Criteria, limit: int, cursor: str | None):
        if cursor:
            scan_id, ids, offset = self._load_asc(cursor)
        else:
            ids = []
            page_token = None
            query = build_query(criteria)
            for _ in range(self._max_asc_scan + 2):
                remaining = self._max_asc_scan - len(ids)
                params: dict = {"maxResults": min(500, remaining + 1)}
                if criteria.folder_native_id is not None:
                    params["labelIds"] = criteria.folder_native_id
                elif criteria.folder != "all":
                    params["labelIds"] = _LABELS[criteria.folder]
                if query:
                    params["q"] = query
                if page_token:
                    params["pageToken"] = page_token
                found = self._http.json("GET", _ROOT + "/messages", params=params)
                ids.extend(item["id"] for item in found.get("messages", []))
                if len(ids) > self._max_asc_scan:
                    raise GatewayError(
                        "LIMIT_EXCEEDED",
                        "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                    )
                page_token = found.get("nextPageToken")
                if not page_token:
                    break
                if len(ids) >= self._max_asc_scan:
                    raise GatewayError(
                        "LIMIT_EXCEEDED",
                        "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                    )
            else:
                raise GatewayError(
                    "LIMIT_EXCEEDED",
                    "troppi messaggi per l'ordinamento crescente: restringere l'intervallo di date",
                )
            ids.reverse()
            scan_id, offset = self._store_asc(ids), 0

        results: list[Summary] = []
        next_offset = offset
        pos = offset
        remaining = max(0, len(ids) - offset)
        has_date_bounds = criteria.after is not None or criteria.before is not None
        use_pool = limit > 0 and remaining > 1 and (has_date_bounds or limit > 1)
        executor: ThreadPoolExecutor | None = None
        if use_pool:
            pool_cap = remaining if has_date_bounds else min(limit, remaining)
            executor = ThreadPoolExecutor(
                max_workers=min(MAX_METADATA_WORKERS, pool_cap),
                thread_name_prefix="gmail-meta",
            )
        try:
            while pos < len(ids) and len(results) < limit:
                needed = limit - len(results)
                if has_date_bounds:
                    chunk_size = min(max(needed, MAX_METADATA_WORKERS), len(ids) - pos)
                else:
                    chunk_size = min(needed, len(ids) - pos)
                chunk_start = pos
                summaries = self._fetch_summaries(
                    ids[chunk_start:chunk_start + chunk_size],
                    executor=executor,
                )
                for i, summary in enumerate(summaries):
                    next_offset = chunk_start + i + 1
                    if not in_range(summary.received_at, criteria.after, criteria.before):
                        continue
                    results.append(summary)
                    if len(results) == limit:
                        break
                pos += chunk_size
        finally:
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
        more = f"asc:{scan_id}:{next_offset}" if next_offset < len(ids) else None
        return results, more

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

    def _fetch_summaries(
        self,
        message_ids: list[str],
        executor: ThreadPoolExecutor | None = None,
        thread_ids: dict[str, str | None] | None = None,
    ) -> list[Summary]:
        if len(message_ids) <= 1:
            return [self._fetch_summary(mid, thread_ids.get(mid) if thread_ids else None)
                    for mid in message_ids]
        own_executor = executor is None
        if own_executor:
            executor = ThreadPoolExecutor(
                max_workers=min(MAX_METADATA_WORKERS, len(message_ids)),
                thread_name_prefix="gmail-meta",
            )
        try:
            future_to_index = {
                executor.submit(
                    self._fetch_summary,
                    mid,
                    thread_ids.get(mid) if thread_ids else None,
                ): idx
                for idx, mid in enumerate(message_ids)
            }
            results: list[Summary | None] = [None] * len(message_ids)
            for future in as_completed(future_to_index):
                results[future_to_index[future]] = future.result()
            return results  # type: ignore[return-value]
        finally:
            if own_executor:
                executor.shutdown(wait=True, cancel_futures=True)

    def close(self) -> None:
        self._http.close()

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        if criteria.order == "asc":
            return self._search_asc(criteria, limit, cursor)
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
        results = self._fetch_summaries(
            [item["id"] for item in items],
            thread_ids={item["id"]: item.get("threadId") for item in items},
        )
        if criteria.after is not None or criteria.before is not None:
            results = [s for s in results if in_range(s.received_at, criteria.after, criteria.before)]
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
