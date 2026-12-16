"""Helper condiviso per generare documenti HTML5 accessibili (solo libreria standard)."""
import html
from collections.abc import Iterable


def document_head(title: str, *, stylesheet: str | None = None, lang: str = "it") -> str:
    """Restituisce l'intestazione HTML5 fino all'apertura di `<main>`."""
    e = html.escape
    link = f'<link rel="stylesheet" href="{e(stylesheet, quote=True)}">' if stylesheet else ""
    return (
        f'<!doctype html><html lang="{e(lang, quote=True)}"><head>'
        f'<meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{e(title)}</title>'
        f'{link}'
        f'</head><body><main>'
    )


def render_status_page(
    title: str,
    heading: str,
    paragraphs: Iterable[str] = (),
    *,
    messages: Iterable[tuple[str, str]] = (),
    stylesheet: str | None = None,
    card: bool | None = None,
    lang: str = "it",
) -> str:
    """Costruisce una pagina di stato HTML5 completa con landmark `<main>` e `<h1>`."""
    e = html.escape
    use_card = (stylesheet is not None) if card is None else card
    parts = [document_head(title, stylesheet=stylesheet, lang=lang)]
    if use_card:
        parts.append("<section>")
    parts.append(f"<h1>{e(heading)}</h1>")
    for kind, text in messages:
        if stylesheet:
            cls = "flash err" if kind == "err" else "flash"
            role = "alert" if kind == "err" else "status"
            parts.append(f'<div class="{cls}" role="{role}">{e(text)}</div>')
        else:
            parts.append(f"<p>{e(text)}</p>")
    for text in paragraphs:
        parts.append(f"<p>{e(text)}</p>")
    if use_card:
        parts.append("</section>")
    parts.append("</main></body></html>")
    return "".join(parts)
