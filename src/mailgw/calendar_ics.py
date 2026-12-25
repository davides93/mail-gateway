"""Estrazione limitata di eventi iCalendar (RFC 5545) con sola libreria standard.

Nessuna dipendenza esterna, nessuna richiesta di rete, nessuna eccezione propagata.
"""
import codecs
from dataclasses import dataclass, field
import json
import re
from urllib.parse import urlsplit

from .sanitize import MAX_HEADER_CHARS, _safe_url, clean_text, one_line

MAX_CALENDAR_PART_BYTES = 1024 * 1024  # 1 MiB per parte calendario
MAX_CALENDAR_EVENTS = 20
MAX_CALENDAR_ATTENDEES = 50
MAX_CALENDAR_URLS = 20
MAX_CALENDAR_COMPACT_URLS = 3
MAX_CALENDAR_DESCRIPTION_CHARS = 2_000
# Byte di calendari analizzati per email, allegate comprese: due parti al massimo della taglia
# (un invito reale pesa pochi KB). Si consumano anche se non esce nessun evento.
MAX_CALENDAR_TOTAL_BYTES = 2 * MAX_CALENDAR_PART_BYTES
# Caratteri JSON degli eventi in una risposta (tutto il batch), come una pagina di corpo.
MAX_CALENDAR_OUTPUT_CHARS = 20_000
# Codec della libreria standard con decodifica quadratica o fatta per i nomi di dominio.
_UNSAFE_CHARSETS = frozenset({"punycode", "idna"})

CALENDAR_CONTENT_TYPES = frozenset({
    "text/calendar",
    "application/ics",
    "text/x-vcalendar",
})

_FOLD = re.compile(r"\n[ \t]")
_ICAL_ESCAPE = re.compile(r"\\([nN,;\\])")
_ICAL_DATE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")
_ICAL_DATETIME = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})([Zz])?$")
_URL_RE = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.IGNORECASE)
_TRAILING_URL_PUNCT = ".,;:!?)>]\"'"


def is_calendar_part(content_type: str, filename: str | None) -> bool:
    """Riconosce parti calendario per MIME type o estensione .ics."""
    if content_type.lower() in CALENDAR_CONTENT_TYPES:
        return True
    if filename:
        return filename.strip().lower().endswith(".ics")
    return False


@dataclass
class CalendarEvent:
    method: str = ""
    status: str = ""
    uid: str = ""
    recurrence_id: str = ""
    summary: str = ""
    start: str = ""
    end: str = ""
    timezone: str = ""
    duration: str = ""
    recurrence: str = ""
    location: str = ""
    organizer: str = ""
    description: str = ""
    attendees: list[dict[str, str]] = field(default_factory=list)
    meeting_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "status": self.status,
            "uid": self.uid,
            "recurrence_id": self.recurrence_id,
            "summary": self.summary,
            "start": self.start,
            "end": self.end,
            "timezone": self.timezone,
            "duration": self.duration,
            "recurrence": self.recurrence,
            "location": self.location,
            "organizer": self.organizer,
            "description": self.description,
            "attendees": list(self.attendees),
            "meeting_urls": list(self.meeting_urls),
        }

    def to_compact_dict(self) -> dict:
        return {
            "method": self.method,
            "status": self.status,
            "summary": self.summary,
            "start": self.start,
            "end": self.end,
            "timezone": self.timezone,
            "location": self.location,
            "organizer": self.organizer,
            "attendees_count": len(self.attendees),
            "meeting_urls": list(self.meeting_urls[:MAX_CALENDAR_COMPACT_URLS]),
        }


def _unescape_text(raw: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        ch = match.group(1)
        if ch in ("n", "N"):
            return "\n"
        return ch

    return _ICAL_ESCAPE.sub(_replace, raw)


def _unfold_lines(text: str) -> list[str]:
    if text.startswith("\ufeff"):
        text = text[1:]
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    # Un solo passaggio: il motore `re` raccoglie i pezzi e li unisce una volta (tempo lineare).
    # La prima riga non ha un "\n" davanti, quindi resta invariata anche se inizia con uno spazio.
    return _FOLD.sub("", normalized).split("\n")


def _split_property(line: str) -> tuple[str, dict[str, str], str] | None:
    """Divide `NAME;P1=V1;P2="V:2":VALUE` gestendo i parametri tra virgolette."""
    in_quotes = False
    colon_idx = -1
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ":" and not in_quotes:
            colon_idx = idx
            break
    if colon_idx <= 0:
        return None
    head = line[:colon_idx]
    value = line[colon_idx + 1:]

    segments: list[str] = []
    start = 0
    in_quotes = False
    for idx, ch in enumerate(head):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ";" and not in_quotes:
            segments.append(head[start:idx])
            start = idx + 1
    segments.append(head[start:])

    name = segments[0].strip().upper()
    if not name:
        return None

    params: dict[str, str] = {}
    for seg in segments[1:]:
        if "=" not in seg:
            continue
        p_name, p_val = seg.split("=", 1)
        p_key = p_name.strip().upper()
        p_val = p_val.strip()
        if len(p_val) >= 2 and p_val[0] == '"' and p_val[-1] == '"':
            p_val = p_val[1:-1]
        if p_key:
            params[p_key] = p_val
    return name, params, value


def _format_ical_time(raw: str) -> tuple[str, bool]:
    """Normalizza data/ora iCalendar in ISO-8601 leggibile; restituisce (valore, is_utc)."""
    cleaned = one_line(raw, 128)
    if not cleaned:
        return "", False
    match = _ICAL_DATETIME.fullmatch(cleaned)
    if match:
        y, mo, d, h, mi, s, z = match.groups()
        iso = f"{y}-{mo}-{d}T{h}:{mi}:{s}" + ("Z" if z else "")
        return iso, bool(z)
    match = _ICAL_DATE.fullmatch(cleaned)
    if match:
        y, mo, d = match.groups()
        return f"{y}-{mo}-{d}", False
    return cleaned, False


def _strip_mailto(value: str) -> str:
    stripped = value.strip()
    if stripped.lower().startswith("mailto:"):
        return stripped[7:].strip()
    return stripped


def _format_person(params: dict[str, str], value: str) -> str:
    addr = one_line(_strip_mailto(value), 320)
    cn = one_line(params.get("CN", ""), 320)
    if cn and addr and cn.lower() != addr.lower():
        return one_line(f"{cn} <{addr}>", 320)
    return addr or cn


def _format_attendee(params: dict[str, str], value: str) -> dict[str, str] | None:
    addr = one_line(_strip_mailto(value), 320)
    cn = one_line(params.get("CN", ""), 320)
    partstat = one_line(params.get("PARTSTAT", ""), 64).upper()
    role = one_line(params.get("ROLE", ""), 64).upper()
    if not addr and not cn:
        return None
    entry: dict[str, str] = {}
    if addr:
        entry["address"] = addr
    if cn:
        entry["name"] = cn
    if partstat:
        entry["status"] = partstat
    if role:
        entry["role"] = role
    return entry


def _safe_http_url(raw: str) -> str | None:
    safe = _safe_url(raw)
    if safe is None:
        return None
    try:
        scheme = urlsplit(safe).scheme.lower()
    except ValueError:
        return None
    if scheme not in ("http", "https"):
        return None
    return safe


def _extract_meeting_urls(url_prop: str, location: str, description: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        if len(urls) >= MAX_CALENDAR_URLS:
            return
        safe = _safe_http_url(candidate)
        if safe and safe not in seen:
            seen.add(safe)
            urls.append(safe)

    if url_prop:
        _add(url_prop)
    for text in (location, description):
        if not text or len(urls) >= MAX_CALENDAR_URLS:
            continue
        for match in _URL_RE.finditer(text):
            if len(urls) >= MAX_CALENDAR_URLS:
                break
            candidate = match.group(0).rstrip(_TRAILING_URL_PUNCT)
            _add(candidate)
    return urls


def _build_event(raw_event: dict, cal_method: str, cal_tz: str) -> CalendarEvent:
    start_val, start_is_utc = _format_ical_time(raw_event["dtstart"])
    end_val, end_is_utc = _format_ical_time(raw_event["dtend"])
    rec_val, _ = _format_ical_time(raw_event["recurrence_id"])

    timezone = one_line(raw_event["dtstart_tz"], 128)
    if not timezone and start_is_utc:
        timezone = "UTC"
    if not timezone:
        timezone = one_line(raw_event["dtend_tz"], 128)
    if not timezone and end_is_utc:
        timezone = "UTC"
    if not timezone and cal_tz:
        timezone = cal_tz

    raw_location = _unescape_text(raw_event["location"])
    raw_description = _unescape_text(raw_event["description"])
    raw_url = raw_event["url"]

    meeting_urls = _extract_meeting_urls(raw_url, raw_location, raw_description)

    return CalendarEvent(
        method=one_line(cal_method, 64).upper(),
        status=one_line(raw_event["status"], 64).upper(),
        uid=one_line(raw_event["uid"], 256),
        recurrence_id=rec_val,
        summary=one_line(_unescape_text(raw_event["summary"]), MAX_HEADER_CHARS),
        start=start_val,
        end=end_val,
        timezone=timezone,
        duration=one_line(raw_event["duration"], 64),
        recurrence=one_line(raw_event["rrule"], MAX_HEADER_CHARS),
        location=one_line(raw_location, MAX_HEADER_CHARS),
        organizer=raw_event["organizer"],
        description=clean_text(raw_description, MAX_CALENDAR_DESCRIPTION_CHARS),
        attendees=raw_event["attendees"],
        meeting_urls=meeting_urls,
    )


def _new_raw_event() -> dict:
    return {
        "status": "",
        "uid": "",
        "recurrence_id": "",
        "summary": "",
        "dtstart": "",
        "dtstart_tz": "",
        "dtend": "",
        "dtend_tz": "",
        "duration": "",
        "rrule": "",
        "location": "",
        "organizer": "",
        "description": "",
        "url": "",
        "attendees": [],
    }


def _has_fields(event: CalendarEvent) -> bool:
    """Un campo proprio dell'evento; metodo e fuso possono venire dal calendario e non contano."""
    return any((
        event.status, event.uid, event.recurrence_id, event.summary, event.start, event.end,
        event.duration, event.recurrence, event.location, event.organizer, event.description,
        event.attendees, event.meeting_urls,
    ))


def _decode_calendar(raw: bytes, charset: str | None) -> str:
    """Il charset lo sceglie il mittente: quelli non sicuri o sconosciuti diventano UTF-8."""
    try:
        codec = codecs.lookup(charset or "utf-8").name
        if codec not in _UNSAFE_CHARSETS:
            return raw.decode(codec, "replace")
    except (LookupError, ValueError):
        pass
    return raw.decode("utf-8", "replace")


def parse_ics(
    raw: bytes,
    *,
    charset: str | None = None,
    content_type_method: str = "",
    limit: int = MAX_CALENDAR_EVENTS,
) -> list[CalendarEvent]:
    """Estrae fino a `limit` eventi VEVENT da un payload iCalendar. Non solleva mai.

    Gli eventi senza alcun campo sono scartati e non contano nel limite.
    """
    try:
        if not raw or len(raw) > MAX_CALENDAR_PART_BYTES or limit <= 0:
            return []
        text = _decode_calendar(raw, charset)

        events: list[CalendarEvent] = []
        stack: list[str] = []
        cal_method = one_line(content_type_method, 64).upper()
        cal_tz = ""
        current: dict | None = None

        for line in _unfold_lines(text):
            if not line:
                continue
            parsed = _split_property(line)
            if parsed is None:
                continue
            name, params, value = parsed
            if name == "BEGIN":
                comp = value.strip().upper()
                stack.append(comp)
                if comp == "VEVENT" and len(stack) >= 1 and current is None:
                    current = _new_raw_event()
                continue
            if name == "END":
                comp = value.strip().upper()
                if comp == "VEVENT" and stack and stack[-1] == "VEVENT":
                    stack.pop()
                    if current is not None:
                        # Il primo controllo evita di costruire i VEVENT del tutto vuoti.
                        if any(v for k, v in current.items() if not k.endswith("_tz")):
                            event = _build_event(current, cal_method, cal_tz)
                            if _has_fields(event):
                                events.append(event)
                        current = None
                        if len(events) >= limit:
                            break
                elif stack and stack[-1] == comp:
                    stack.pop()
                continue

            top = stack[-1] if stack else ""
            if top == "VCALENDAR":
                if name == "METHOD" and value.strip():
                    cal_method = one_line(value, 64).upper()
                elif name == "X-WR-TIMEZONE" and value.strip() and not cal_tz:
                    cal_tz = one_line(value, 128)  # una volta sola, non per ogni evento
                continue

            if top != "VEVENT" or current is None:
                continue

            if name == "STATUS":
                current["status"] = value
            elif name == "UID":
                current["uid"] = value
            elif name == "RECURRENCE-ID":
                current["recurrence_id"] = value
            elif name == "SUMMARY":
                current["summary"] = value
            elif name == "DTSTART":
                current["dtstart"] = value
                if "TZID" in params:
                    current["dtstart_tz"] = params["TZID"]
            elif name == "DTEND":
                current["dtend"] = value
                if "TZID" in params:
                    current["dtend_tz"] = params["TZID"]
            elif name == "DURATION":
                current["duration"] = value
            elif name == "RRULE":
                current["rrule"] = value
            elif name == "LOCATION":
                current["location"] = value
            elif name == "ORGANIZER":
                current["organizer"] = _format_person(params, value)
            elif name == "DESCRIPTION":
                current["description"] = value
            elif name == "URL":
                current["url"] = value
            elif name == "ATTENDEE":
                if len(current["attendees"]) < MAX_CALENDAR_ATTENDEES:
                    attendee = _format_attendee(params, value)
                    if attendee is not None:
                        current["attendees"].append(attendee)

        return events
    except Exception:
        return []


def _json_chars(value: object) -> int:
    return len(json.dumps(value, ensure_ascii=False))


def _event_lists(content: dict):
    """Le liste `calendar_events` di un contenuto e di tutte le email allegate."""
    yield content["calendar_events"]
    for child in content["attached_messages"]:
        yield from _event_lists(child)


def _event_core(event: dict) -> dict:
    """L'evento senza i campi che possono crescere: partecipanti, link e descrizione."""
    core = dict(event)
    for key in ("attendees", "meeting_urls"):
        if key in core:
            core[key] = []
    if "description" in core:
        core["description"] = ""
    return core


def _fit_event(event: dict, limit: int) -> dict | None:
    """Riduce un evento a `limit` caratteri JSON; None se nemmeno i campi principali ci stanno."""
    fitted = _event_core(event)
    room = limit - _json_chars(fitted)
    if room < 0:
        return None

    def _take(key: str) -> None:
        nonlocal room
        for item in event.get(key, ()):
            cost = _json_chars(item) + 2  # separatore
            if cost > room:
                break
            fitted[key].append(item)
            room -= cost

    _take("meeting_urls")
    if "description" in event:
        text = event["description"][:room]
        excess = _json_chars(text) - 2 - room  # caratteri aggiunti dall'escape JSON
        if excess > 0:
            text = text[:-excess]
        fitted["description"] = text
        room -= _json_chars(text) - 2
    _take("attendees")
    return fitted


def _fit_events(slots: list[tuple[int, list, int]], budget: int) -> tuple[int, bool]:
    """Fa stare gli eventi di un'email in `budget` caratteri; restituisce (usati, ridotto).

    Parte dagli eventi piccoli, così uno enorme non toglie spazio agli altri.
    Ogni evento costa 2 caratteri in più per il separatore.
    """
    left = budget
    truncated = False
    for position, (size, events, index) in enumerate(sorted(slots, key=lambda slot: slot[0])):
        share = left // (len(slots) - position) - 2
        if size > share:
            event = events[index]
            fitted = _fit_event(event, share)
            if fitted is None:
                core = _event_core(event)
                fitted = core if _json_chars(core) + 2 <= left else None
            truncated = truncated or fitted != event
            events[index] = fitted
            if fitted is None:
                continue
            size = _json_chars(fitted)
        left -= size + 2
    return budget - left, truncated


def cap_calendar_output(contents: list[dict], max_chars: int = MAX_CALENDAR_OUTPUT_CHARS) -> list[bool]:
    """Fa stare le liste di eventi di tutti i contenuti in `max_chars`; indica quali ha ridotto.

    Modifica le liste `calendar_events` (copie create per la risposta, mai quelle in cache).
    Il conto è sul JSON delle liste, parentesi e separatori compresi. Se non basta, ogni email
    ha una quota uguale e quello che non usa passa alle altre.
    """
    truncated = [False] * len(contents)
    lists = [list(_event_lists(content)) for content in contents]
    if sum(_json_chars(events) for own in lists for events in own) <= max_chars:
        return truncated
    slots = [
        [(_json_chars(event), events, index) for events in own for index, event in enumerate(events)]
        for own in lists
    ]
    demand = [sum(size + 2 for size, _, _ in own) for own in slots]
    remaining = max_chars - 2 * sum(len(own) for own in lists)  # "[]" di ogni lista
    # Prima chi chiede meno: chi sta nella sua quota resta intero.
    for position, owner in enumerate(sorted(range(len(contents)), key=demand.__getitem__)):
        used, truncated[owner] = _fit_events(slots[owner], remaining // (len(contents) - position))
        remaining -= used
    for own in lists:
        for events in own:
            events[:] = [event for event in events if event is not None]
    return truncated
