"""Verifica pulizia testi italiani, assenza di nomi personali e copertura codici di CONTRACT.md §5."""
import json
import re
from pathlib import Path

import pytest

from mailgw import consent, errors, setup_ui

ROOT = Path(__file__).resolve().parent.parent
PERSONAL_NAMES = re.compile(r"\b(?:Davide|Ada|Rigel)\b")


def _extract_swift_dict_keys(source: str, name: str) -> set[str]:
    match = re.search(rf"\b{re.escape(name)}\b[^=]*=\s*\[(.*?)\n\]", source, re.DOTALL)
    assert match, f"dizionario Swift {name} non trovato"
    return set(re.findall(r'"([A-Za-z0-9_]+)"\s*:', match.group(1)))


def test_no_personal_names_in_operator_surfaces():
    targets = [ROOT / "README.md"]
    for folder in ("src", "app", "deploy"):
        targets.extend(
            p for p in (ROOT / folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        )
    offenders = []
    for path in targets:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if PERSONAL_NAMES.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")
    assert offenders == []
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "(scheletro)" not in readme


def test_errors_messages_are_neutral_and_preserve_contract_codes():
    expected_codes = {
        "INVALID_ARGUMENT", "UNKNOWN_ACCOUNT", "NOT_FOUND", "CURSOR_EXPIRED",
        "LIMIT_EXCEEDED", "RATE_LIMITED", "AUTH_REQUIRED", "PROVIDER_UNAVAILABLE",
        "ATTACHMENTS_DISABLED", "FILE_EXISTS", "DRAFT_STATE_UNKNOWN", "SERVICE_UNAVAILABLE",
        "UNSUPPORTED_VERSION", "TOOL_DISABLED", "APPROVAL_PENDING", "APPROVAL_DENIED",
        "APPROVAL_UNAVAILABLE", "CONTENT_CHANGED", "UNAUTHORIZED", "BAD_SIGNATURE",
        "UNKNOWN_REQUEST", "ALREADY_DECIDED", "TOOL_LOCKED", "INTERNAL",
    }
    assert set(errors.MESSAGES) == expected_codes
    assert errors.MESSAGES["AUTH_REQUIRED"] == "l'account va ricollegato dall'amministratore"
    assert errors.MESSAGES["TOOL_DISABLED"] == "strumento disattivato dall'amministratore"
    assert errors.RETRYABLE == frozenset({
        "RATE_LIMITED", "PROVIDER_UNAVAILABLE", "SERVICE_UNAVAILABLE", "APPROVAL_PENDING",
    })


def test_microsoft_missing_scope_error_uses_plain_italian(monkeypatch):
    monkeypatch.setattr(consent, "_post", lambda *a, **kw: (200, {"scope": "openid email", "refresh_token": "tok"}))
    with pytest.raises(consent.ConsentError) as exc_info:
        consent.exchange_microsoft("code", "ver", "http://localhost:1234/oauth/callback",
                                   "cid", None, "consumers")
    assert str(exc_info.value) == "permessi mancanti: servono lettura e bozze"
    assert "Mail.ReadWrite" not in str(exc_info.value)


def test_setup_ui_plain_italian_copy_and_provider_placeholders(tmp_path):
    for d in ("secrets", "state", "etc"):
        (tmp_path / d).mkdir(mode=0o700)
    raw = {
        "socket_path": "/x/s",
        "allowed_uids": [501],
        "secrets_dir": str(tmp_path / "secrets"),
        "accounts_file": str(tmp_path / "state" / "accounts.json"),
        "accounts": {
            "archivio": {
                "type": "gmail", "address": "archivio@example.it",
                "client_id_name": "i", "client_secret_name": "s", "refresh_token_name": "r",
            },
        },
        "enabled_tools": ["list_accounts", "search_messages", "read_message", "list_attachments", "save_attachment"],
        "providers": {
            "google": {"client_id_name": "google-client-id", "client_secret_name": "google-client-secret"},
            "microsoft": {"client_id_name": "microsoft-client-id", "tenant": "consumers"},
        },
    }
    cfg = tmp_path / "etc" / "config.json"
    cfg.write_text(json.dumps(raw))
    for secret_name in ("google-client-id", "google-client-secret", "microsoft-client-id"):
        p = tmp_path / "secrets" / secret_name
        p.write_text("dummy-value")
        p.chmod(0o400)

    app = setup_ui.SetupApp(str(cfg), root_check=lambda _: None, reload_service=lambda _: False)
    reload_msg = app.reload(str(tmp_path / "state"))
    assert "launchctl" not in reload_msg
    assert "riavvia Mail Gateway per applicare le modifiche" in reload_msg

    app.save_provider({"provider": "unknown"})
    app.start_oauth({"provider": "unknown", "name": "x"})
    for _, text in app.flash:
        assert "config.json" not in text
    app.flash.clear()

    html_page = app.page()
    assert "Nome breve (es. gmail1)" in html_page
    assert "Nome breve (es. outlook1)" in html_page
    assert "gestita dalla configurazione di sistema" in html_page
    assert "(bloccato dalla configurazione di sistema)" in html_page
    assert "Disattivare «Crea bozza» e «Salva allegato su disco» abilita la sola lettura." in html_page
    assert "gestita da root" not in html_page
    assert "bloccato da root" not in html_page
    assert "launchctl" not in html_page
    assert "config.json" not in html_page
    assert "Spegnere create_draft" not in html_page


def test_swift_outcome_names_and_error_fallbacks_cover_all_contract_codes():
    views_swift = (ROOT / "app" / "Sources" / "Views.swift").read_text(encoding="utf-8")
    client_swift = (ROOT / "app" / "Sources" / "Client.swift").read_text(encoding="utf-8")
    keys_swift = (ROOT / "app" / "Sources" / "Keys.swift").read_text(encoding="utf-8")

    outcome_keys = _extract_swift_dict_keys(views_swift, "outcomeNames")
    fallback_keys = _extract_swift_dict_keys(client_swift, "contractErrorMessages")
    contract_codes = set(errors.MESSAGES)
    gate_outcomes = {
        "ok", "APPROVAL_EXPIRED", "APPROVAL_UNUSED",
        "MODE_OFF", "MODE_FREE", "MODE_ASK",
        "PROVIDER_SAVED", "ACCOUNT_SAVED", "ACCOUNT_REMOVED",
    }

    assert contract_codes <= outcome_keys, f"mancano in outcomeNames: {sorted(contract_codes - outcome_keys)}"
    assert gate_outcomes <= outcome_keys, f"mancano esiti gate in outcomeNames: {sorted(gate_outcomes - outcome_keys)}"
    assert contract_codes <= fallback_keys, f"mancano in contractErrorMessages: {sorted(contract_codes - fallback_keys)}"
    assert "portachiavi: errore \\(status)" not in keys_swift
    assert "Nome breve (es. outlook1)" in views_swift
    assert '"Pronta"' in views_swift and '"Da ricollegare"' in views_swift and '"Non raggiungibile"' in views_swift
