"""Helper condiviso per generare documenti HTML5 accessibili (solo libreria standard)."""

import html
from collections.abc import Iterable


def document_head(
    title: str,
    *,
    stylesheet: str | None = None,
    lang: str = "it",
    main_class: str | None = None,
) -> str:
    """Restituisce l'intestazione HTML5 fino all'apertura di `<main>`."""
    e = html.escape
    link = (
        f"<link rel='stylesheet' href='{e(stylesheet, quote=True)}'>"
        if stylesheet
        else ""
    )
    mcls = f" class='{e(main_class, quote=True)}'" if main_class else ""
    return (
        f"<!doctype html><html lang='{e(lang, quote=True)}'><head>"
        f"<meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{e(title)}</title>"
        f"{link}"
        f"</head><body><main{mcls}>"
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
    main_class: str | None = None,
    card_class: str | None = None,
    paragraph_class: str | None = None,
    paragraph_role: str | None = None,
    paragraph_live: str | None = None,
    hint: str | None = None,
) -> str:
    """Costruisce una pagina di stato HTML5 completa con landmark `<main>` e `<h1>`."""
    e = html.escape
    use_card = (stylesheet is not None) if card is None else card
    parts = [
        document_head(title, stylesheet=stylesheet, lang=lang, main_class=main_class)
    ]
    if use_card:
        scls = f" class='{e(card_class, quote=True)}'" if card_class else ""
        parts.append(f"<section{scls}>")
    parts.append(f"<h1>{e(heading)}</h1>")
    for kind, text in messages:
        if stylesheet:
            cls = "flash err" if kind == "err" else "flash"
            role = "alert" if kind == "err" else "status"
            parts.append(f"<div class='{cls}' role='{role}'>{e(text)}</div>")
        else:
            parts.append(f"<p>{e(text)}</p>")
    pcls = f" class='{e(paragraph_class, quote=True)}'" if paragraph_class else ""
    para_html = "".join(f"<p{pcls}>{e(text)}</p>" for text in paragraphs)
    if paragraph_role or paragraph_live:
        attrs = []
        if paragraph_role:
            attrs.append(f"role='{e(paragraph_role, quote=True)}'")
        if paragraph_live:
            attrs.append(f"aria-live='{e(paragraph_live, quote=True)}'")
        parts.append(f"<div {' '.join(attrs)}>{para_html}</div>")
    elif para_html:
        parts.append(para_html)
    if hint:
        parts.append(f"<p class='hint'>{e(hint)}</p>")
    if use_card:
        parts.append("</section>")
    parts.append("</main></body></html>")
    return "".join(parts)
