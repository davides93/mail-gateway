"""Gmail API. Lo scope `compose` permetterebbe l'invio: lo impedisce l'elenco ROUTES."""
import base64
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
    ("POST", _ROOT + r"/drafts"),
)
_LABELS = {"inbox": "INBOX", "sent": "SENT", "drafts": "DRAFT"}
_EXCLUDED_LABELS = frozenset({"TRASH", "SPAM"})
_ROLE_OF_LABEL = {"INBOX": "inbox", "SENT": "sent", "DRAFT": "drafts"}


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
        results = []
        for item in found.get("messages", [])[:limit]:
            meta = self._http.json(
                "GET", f"{_ROOT}/messages/{quote(item['id'], safe='')}",
                params={"format": "metadata",
                        "metadataHeaders": ["From", "To", "Subject", "Date"]})
            headers = {h["name"].lower(): h["value"]
                       for h in meta.get("payload", {}).get("headers", [])}
            results.append(Summary(
                item["id"], _when(meta.get("internalDate")), meta.get("sizeEstimate"), None,
                decode_words(headers.get("subject", "")),
                one_line(decode_words(headers.get("from", "")), 320),
                addresses(headers.get("to", "")), one_line(meta.get("snippet", ""), 300)))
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
