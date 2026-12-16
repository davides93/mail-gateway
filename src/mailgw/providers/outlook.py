"""Microsoft Graph. Nessuna rotta per send, move, delete o PATCH."""
from urllib.parse import parse_qs, quote, urlsplit

from ..sanitize import one_line
from .base import Criteria, Draft, Fetched, Summary
from .http import HttpTransport

ALLOWED_HOSTS = frozenset({("graph.microsoft.com", 443)})
BASE_URL = "https://graph.microsoft.com"
_FOLDERS = {"inbox": "inbox", "sent": "sentitems", "drafts": "drafts"}
ROUTES = (
    ("GET", r"/v1\.0/me/mailFolders/(?:inbox|sentitems|drafts)/messages"),
    ("GET", r"/v1\.0/me/messages"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+"),
    ("GET", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/\$value"),
    ("POST", r"/v1\.0/me/messages"),  # POST sulla collezione = nuova bozza
    ("POST", r"/v1\.0/me/messages/[A-Za-z0-9_%=-]+/createReply"),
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
    return f'"{" AND ".join(terms)}"' if terms else ""


def _address(entry) -> str:
    return one_line(((entry or {}).get("emailAddress") or {}).get("address") or "", 320)


class OutlookProvider:
    kind = "outlook"
    supports_reply = True

    def __init__(self, address: str, transport: HttpTransport):
        self.address = address
        self._http = transport

    def search(self, criteria: Criteria, limit: int, cursor: str | None):
        params = {"$top": limit, "$select":
                  "id,conversationId,subject,from,toRecipients,receivedDateTime,hasAttachments,bodyPreview"}
        if search := build_search(criteria):
            params["$search"] = search
        if cursor:
            key, _, value = cursor.partition("=")
            params[key] = value
        found = self._http.json(
            "GET", f"/v1.0/me/mailFolders/{_FOLDERS[criteria.folder]}/messages", params=params)
        results = [Summary(
            item["id"], item.get("receivedDateTime"), None, item.get("hasAttachments"),
            one_line(item.get("subject") or ""), _address(item.get("from")),
            [_address(r) for r in (item.get("toRecipients") or [])[:50]],
            one_line(item.get("bodyPreview") or "", 300),
            thread_id=item.get("conversationId"))
            for item in found.get("value", [])[:limit]]
        # Dal nextLink si prende solo il token di pagina, mai l'URL.
        query = parse_qs(urlsplit(found.get("@odata.nextLink", "")).query)
        more = next((f"{k}={query[k][0]}" for k in ("$skiptoken", "$skip") if k in query), None)
        return results, more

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
            "body": {"contentType": "Text", "content": draft.body},
            "toRecipients": recipients(draft.to),
            "ccRecipients": recipients(draft.cc),
        }
        if draft.reply_to_native_id:
            path = f"/v1.0/me/messages/{quote(draft.reply_to_native_id, safe='=')}/createReply"
            self._http.request("POST", path, payload={"message": message})
            return
        self._http.request("POST", "/v1.0/me/messages", payload=message)
