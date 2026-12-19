"""Gmail API. Lo scope `compose` permetterebbe l'invio: lo impedisce l'elenco ROUTES."""

import base64
import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

from ..mime import addresses, decode_words
from ..sanitize import one_line
from .base import Criteria, Draft, Fetched, Summary, build_rfc822, iso
from .http import HttpTransport

ALLOWED_HOSTS = frozenset({("gmail.googleapis.com", 443)})
BASE_URL = "https://gmail.googleapis.com"
_ROOT = "/gmail/v1/users/me"
ROUTES = (
    ("GET", _ROOT + r"/messages"),
    ("GET", _ROOT + r"/messages/[A-Za-z0-9_-]+"),
    ("POST", _ROOT + r"/drafts"),
)
_LABELS = {"inbox": "INBOX", "sent": "SENT", "drafts": "DRAFT"}
MAX_METADATA_WORKERS = 8
_GMAIL_FIELDS = (
    "id,internalDate,sizeEstimate,labelIds,snippet,"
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
    return any(
        _has_attachments(child, depth + 1) for child in (part.get("parts") or ())
    )


def _when(milliseconds) -> str | None:
    if not milliseconds:
        return None
    return iso(datetime.datetime.fromtimestamp(int(milliseconds) / 1000, datetime.UTC))


class GmailProvider:
    kind = "gmail"
    supports_reply = True

    def __init__(self, address: str, transport: HttpTransport):
        self.address = address
        self._http = transport

    def _fetch_summary(self, message_id: str) -> Summary:
        meta = self._http.json(
            "GET",
            f"{_ROOT}/messages/{quote(message_id, safe='')}",
            params={"format": "full", "fields": _GMAIL_FIELDS},
        )
        payload = meta.get("payload") or {}
        headers = {h["name"].lower(): h["value"] for h in payload.get("headers", [])}
        is_unread = "UNREAD" in (meta.get("labelIds") or ())
        return Summary(
            message_id,
            _when(meta.get("internalDate")),
            meta.get("sizeEstimate"),
            _has_attachments(payload),
            decode_words(headers.get("subject", "")),
            one_line(decode_words(headers.get("from", "")), 320),
            addresses(headers.get("to", "")),
            one_line(meta.get("snippet", ""), 300),
            is_unread=is_unread,
        )

    def close(self) -> None:
        self._http.close()

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        params = {"maxResults": limit, "labelIds": _LABELS[criteria.folder]}
        if query := build_query(criteria):
            params["q"] = query
        if cursor:
            params["pageToken"] = cursor
        found = self._http.json("GET", _ROOT + "/messages", params=params)
        items = found.get("messages", [])[:limit]
        if len(items) <= 1:
            results = [self._fetch_summary(item["id"]) for item in items]
        else:
            executor = ThreadPoolExecutor(
                max_workers=min(MAX_METADATA_WORKERS, len(items)),
                thread_name_prefix="gmail-meta",
            )
            try:
                future_to_index = {
                    executor.submit(self._fetch_summary, item["id"]): idx
                    for idx, item in enumerate(items)
                }
                pending: list[Summary | None] = [None] * len(items)
                for future in as_completed(future_to_index):
                    pending[future_to_index[future]] = future.result()
                results = [summary for summary in pending if summary is not None]
            finally:
                executor.shutdown(wait=True, cancel_futures=True)
        return results, found.get("nextPageToken")

    def fetch(self, native_id: str) -> Fetched:
        data = self._http.json(
            "GET",
            f"{_ROOT}/messages/{quote(native_id, safe='')}",
            params={"format": "raw"},
        )
        raw = data["raw"]
        return Fetched(
            base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)),
            _when(data.get("internalDate")),
            data.get("threadId"),
        )

    def create_draft(self, draft: Draft) -> None:
        message = {
            "raw": base64.urlsafe_b64encode(build_rfc822(self.address, draft)).decode()
        }
        if draft.thread_id:
            message["threadId"] = draft.thread_id
        self._http.request("POST", _ROOT + "/drafts", payload={"message": message})
