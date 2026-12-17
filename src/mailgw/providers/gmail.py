"""Gmail API. Lo scope `compose` permetterebbe l'invio: lo impedisce l'elenco ROUTES."""
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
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
    return " ".join(terms)


def _when(milliseconds) -> str | None:
    if not milliseconds:
        return None
    return iso(datetime.datetime.fromtimestamp(int(milliseconds) / 1000, datetime.timezone.utc))


class GmailProvider:
    kind = "gmail"
    supports_reply = True

    def __init__(self, address: str, transport: HttpTransport):
        self.address = address
        self._http = transport

    def _fetch_summary(self, message_id: str) -> Summary:
        meta = self._http.json(
            "GET", f"{_ROOT}/messages/{quote(message_id, safe='')}",
            params={"format": "metadata",
                    "metadataHeaders": ["From", "To", "Subject", "Date"]})
        headers = {h["name"].lower(): h["value"]
                   for h in meta.get("payload", {}).get("headers", [])}
        return Summary(
            message_id, _when(meta.get("internalDate")), meta.get("sizeEstimate"), None,
            decode_words(headers.get("subject", "")),
            one_line(decode_words(headers.get("from", "")), 320),
            addresses(headers.get("to", "")), one_line(meta.get("snippet", ""), 300))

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
                       _when(data.get("internalDate")), data.get("threadId"))

    def create_draft(self, draft: Draft) -> None:
        message = {"raw": base64.urlsafe_b64encode(build_rfc822(self.address, draft)).decode()}
        if draft.thread_id:
            message["threadId"] = draft.thread_id
        self._http.request("POST", _ROOT + "/drafts", payload={"message": message})
