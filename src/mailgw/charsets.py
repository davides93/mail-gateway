"""Il charset di un'email lo sceglie il mittente: qui sta l'unica regola su come usarlo."""

import codecs
from email.message import Message

# Codec della libreria standard che non servono a leggere testo: punycode e idna sono fatti per i
# nomi di dominio (punycode ha tempo più che lineare), undefined solleva sempre.
_NOT_FOR_TEXT = frozenset({"punycode", "idna", "undefined"})


def safe_charset(name: str) -> str:
    """`name`, oppure utf-8 se non va usato. Un nome sconosciuto resta com'è."""
    try:
        codec = codecs.lookup(name).name
    except LookupError:
        return name
    except ValueError:  # nome non valido (per esempio con un NUL)
        return "utf-8"
    return "utf-8" if codec in _NOT_FOR_TEXT else name


def decode_text(raw: bytes, charset: str | None) -> str:
    """Decodifica con sostituzione; charset assente, sconosciuto o non di testo: utf-8."""
    try:
        return raw.decode(safe_charset(charset or "utf-8"), "replace")
    except (LookupError, ValueError):
        return raw.decode("utf-8", "replace")


class SafeMessage(Message):
    """`Message` che applica la regola anche dove decodifica la libreria standard.

    Va passata a ogni parser: get_filename, get_boundary (usato mentre si legge il messaggio) e
    get_content_charset passano da qui, comprese le parti annidate.
    """

    def get_param(self, param, failobj=None, header="content-type", unquote=True):
        value = super().get_param(param, failobj, header, unquote)
        if isinstance(value, tuple):  # RFC 2231: (charset, lingua, testo)
            charset, language, text = value
            return (charset and safe_charset(charset)), language, text
        return value

    def get_content_charset(self, failobj=None):
        value = super().get_content_charset(failobj)
        return safe_charset(value) if isinstance(value, str) else value
