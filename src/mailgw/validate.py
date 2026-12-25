"""Validazione degli input del chiamante (non fidati, proxy compreso)."""

import datetime
import re
import unicodedata

from .errors import GatewayError

_ACCOUNT = re.compile(r"[a-z0-9_-]{1,32}")
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,512}")
ADDRESS = _ADDRESS = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
)


def _bad(message: str) -> GatewayError:
    return GatewayError("INVALID_ARGUMENT", message)


def _string(value, name: str) -> str:
    if not isinstance(value, str):
        raise _bad(f"{name} deve essere una stringa")
    return value


def account_id(value) -> str:
    if not _ACCOUNT.fullmatch(_string(value, "account_id")):
        raise _bad("account_id non valido")
    return value


def opaque(value, name: str) -> str:
    if not _OPAQUE.fullmatch(_string(value, name)):
        raise _bad(f"{name} non valido")
    return value


def message_ids(value, max_items: int = 10) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= max_items:
        raise _bad(f"message_ids: servono da 1 a {max_items} ID")
    ids = [opaque(item, "message_ids") for item in value]
    if len(set(ids)) != len(ids):
        raise _bad("message_ids non può contenere duplicati")
    return ids


def single_line(value, name: str, limit: int) -> str:
    """Rifiuta (non ripulisce) CR, LF, NUL e ogni altro separatore o controllo."""
    if len(_string(value, name)) > limit:
        raise _bad(f"{name} troppo lungo")
    if any(
        unicodedata.category(c)[0] == "C" or unicodedata.category(c) in ("Zl", "Zp")
        for c in value
    ):
        raise _bad(f"{name} contiene a capo o caratteri di controllo")
    return value


def integer(value, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise _bad(f"{name} deve essere un intero tra {low} e {high}")
    return value


def boolean(value, name: str) -> bool:
    if type(value) is not bool:
        raise _bad(f"{name} deve essere un booleano")
    return value


_DATE_ONLY = re.compile(r"\d{4}-\d{2}-\d{2}")
_ISO_TS = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)


def date(value, name: str) -> datetime.datetime:
    text = _string(value, name)
    if _DATE_ONLY.fullmatch(text):
        try:
            day = datetime.date.fromisoformat(text)
            return datetime.datetime(day.year, day.month, day.day, tzinfo=datetime.UTC)
        except ValueError:
            pass
    elif _ISO_TS.fullmatch(text):
        try:
            parsed = datetime.datetime.fromisoformat(text)
            if parsed.tzinfo is not None:
                return parsed.astimezone(datetime.UTC)
        except ValueError:
            pass
    raise _bad(f"{name} deve essere YYYY-MM-DD o ISO-8601 con Z o offset ±HH:MM")


def recipients(value, name: str, minimum: int) -> list[str]:
    if not isinstance(value, list) or not minimum <= len(value) <= 20:
        raise _bad(f"{name}: servono da {minimum} a 20 indirizzi")
    for item in value:
        if not _ADDRESS.fullmatch(single_line(item, name, 254)):
            raise _bad(f"{name}: solo indirizzi semplici, senza nome visualizzato")
    return value


def draft_subject(value) -> str:
    single_line(value, "subject", 200)
    if "=?" in value:  # una parola codificata verrebbe decodificata nella bozza
        raise _bad("subject non può contenere =?")
    return value


def draft_body(value) -> str:
    value = _string(value, "body_text").replace("\r\n", "\n")
    if len(value) > 20_000:
        raise _bad("body_text troppo lungo")
    if (
        "\u2028" in value or "\u2029" in value
    ):  # a capo che l'occhio non distingue dalle righe vere
        raise _bad("body_text contiene separatori di riga Unicode")
    # Ammessi solo i due "joiner" usati da emoji e alcune lingue.
    if any(
        c not in "\n\t\u200c\u200d" and unicodedata.category(c) in ("Cc", "Cs", "Cf")
        for c in value
    ):
        raise _bad("body_text contiene caratteri di controllo o invisibili")
    return value
