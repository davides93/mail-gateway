"""Verifica pulizia testi italiani, assenza di nomi personali e copertura codici di CONTRACT.md §5."""

import re
from pathlib import Path

import pytest

from mailgw import consent, errors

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
            p
            for p in (ROOT / folder).rglob("*")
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
        "INVALID_ARGUMENT",
        "UNKNOWN_ACCOUNT",
        "NOT_FOUND",
        "CURSOR_EXPIRED",
        "LIMIT_EXCEEDED",
        "RATE_LIMITED",
        "AUTH_REQUIRED",
        "PROVIDER_UNAVAILABLE",
        "ATTACHMENTS_DISABLED",
        "FILE_EXISTS",
        "DRAFT_STATE_UNKNOWN",
        "SERVICE_UNAVAILABLE",
        "UNSUPPORTED_VERSION",
        "TOOL_DISABLED",
        "APPROVAL_PENDING",
        "APPROVAL_EXPIRED",
        "APPROVAL_DENIED",
        "APPROVAL_UNAVAILABLE",
        "CONTENT_CHANGED",
        "UNAUTHORIZED",
        "BAD_SIGNATURE",
        "UNKNOWN_REQUEST",
        "ALREADY_DECIDED",
        "TOOL_LOCKED",
        "INTERNAL",
    }
    assert set(errors.MESSAGES) == expected_codes
    assert (
        errors.MESSAGES["AUTH_REQUIRED"]
        == "l'account va ricollegato dall'amministratore"
    )
    assert (
        errors.MESSAGES["TOOL_DISABLED"] == "strumento disattivato dall'amministratore"
    )
    assert errors.RETRYABLE == frozenset(
        {
            "RATE_LIMITED",
            "PROVIDER_UNAVAILABLE",
            "SERVICE_UNAVAILABLE",
            "APPROVAL_PENDING",
        }
    )


def test_microsoft_missing_scope_error_uses_plain_italian(monkeypatch):
    monkeypatch.setattr(
        consent,
        "_post",
        lambda *a, **kw: (200, {"scope": "openid email", "refresh_token": "tok"}),
    )
    with pytest.raises(consent.ConsentError) as exc_info:
        consent.exchange_microsoft(
            "code",
            "ver",
            "http://localhost:1234/oauth/callback",
            "cid",
            None,
            "consumers",
        )
    assert str(exc_info.value) == "permessi mancanti: servono lettura e bozze"
    assert "Mail.ReadWrite" not in str(exc_info.value)


def test_swift_outcome_names_and_error_fallbacks_cover_all_contract_codes():
    views_swift = (ROOT / "app" / "Sources" / "Views.swift").read_text(encoding="utf-8")
    model_swift = (ROOT / "app" / "Sources" / "Model.swift").read_text(encoding="utf-8")
    accessibility_swift = (ROOT / "app" / "Sources" / "Accessibility.swift").read_text(
        encoding="utf-8"
    )
    client_swift = (ROOT / "app" / "Sources" / "Client.swift").read_text(
        encoding="utf-8"
    )
    keys_swift = (ROOT / "app" / "Sources" / "Keys.swift").read_text(encoding="utf-8")

    outcome_keys = _extract_swift_dict_keys(model_swift, "outcomeNames")
    fallback_keys = _extract_swift_dict_keys(client_swift, "contractErrorMessages")
    contract_codes = set(errors.MESSAGES)
    gate_outcomes = {
        "ok",
        "APPROVAL_EXPIRED",
        "APPROVAL_UNUSED",
        "MODE_OFF",
        "MODE_FREE",
        "MODE_ASK",
        "PROVIDER_SAVED",
        "ACCOUNT_SAVED",
        "ACCOUNT_REMOVED",
    }

    assert contract_codes <= outcome_keys, (
        f"mancano in outcomeNames: {sorted(contract_codes - outcome_keys)}"
    )
    assert gate_outcomes <= outcome_keys, (
        f"mancano esiti gate in outcomeNames: {sorted(gate_outcomes - outcome_keys)}"
    )
    assert contract_codes <= fallback_keys, (
        f"mancano in contractErrorMessages: {sorted(contract_codes - fallback_keys)}"
    )
    assert "portachiavi: errore \\(status)" not in keys_swift
    assert 'provider == "google" ? "es. gmail1" : "es. outlook1"' in views_swift
    assert (
        '"Pronta"' in accessibility_swift
        and '"Da ricollegare"' in accessibility_swift
        and '"Non raggiungibile"' in accessibility_swift
    )
