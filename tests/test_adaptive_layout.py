"""WCAG 2.2 SC 1.4.4 / 1.4.10 adaptive layout regression checks for MailGateway.app."""

import re
from pathlib import Path

APP_SOURCES = Path(__file__).resolve().parent.parent / "app" / "Sources"
ADAPTIVE_LAYOUT = APP_SOURCES / "AdaptiveLayout.swift"
ACCESSIBILITY = APP_SOURCES / "Accessibility.swift"
VIEWS = APP_SOURCES / "Views.swift"


def _section(source: str, start_marker: str, end_marker: str | None = None) -> str:
    after = source.split(start_marker, 1)[1]
    return after.split(end_marker, 1)[0] if end_marker else after


def test_adaptive_layout_exports_all_shared_primitives():
    source = ADAPTIVE_LAYOUT.read_text(encoding="utf-8")
    for name in (
        "struct AdaptiveScrollContainer",
        "struct AdaptiveLabeledRow",
        "struct AdaptiveActionRow",
        "struct AdaptiveTrailingRow",
    ):
        assert name in source, f"Missing {name} in {ADAPTIVE_LAYOUT}"

    trailing = _section(source, "struct AdaptiveTrailingRow")
    assert "ViewThatFits(in: .horizontal)" in trailing
    assert "HStack(" in trailing
    assert "VStack(alignment: .leading" in trailing


def test_labeled_input_row_uses_adaptive_labeled_row_and_hides_duplicate_label():
    source = VIEWS.read_text(encoding="utf-8")
    labeled_row = _section(
        source, "private struct LabeledInputRow", "private struct AccountsTab"
    )
    assert "AdaptiveLabeledRow(" in labeled_row
    assert "labelWidth: 180" in labeled_row
    assert "minContentWidth: 180" in labeled_row
    assert ".accessibilityHidden(true)" in labeled_row
    assert "LabeledContent" not in labeled_row
    assert ".frame(width: 180" not in labeled_row


def test_accounts_tab_uses_adaptive_scroll_container_and_wraps_status_texts():
    source = VIEWS.read_text(encoding="utf-8")
    accounts = _section(
        source, "private struct AccountsTab: View", "private struct HistoryTab: View"
    )
    assert "AdaptiveScrollContainer {" in accounts
    assert "ScrollView {" not in accounts
    assert "ForEach(model.accounts)" in accounts
    assert "visible(" not in accounts

    for snippet in (
        r'verbatim\(\s*"Nessuna casella collegata\.[^"]*"\s*\)(?:\s*\.foregroundStyle\(\.secondary\))?\s*\.fixedSize\(horizontal: false, vertical: true\)',
        r"verbatim\(accountResultText\)\.font\(\.caption\)\s*\.fixedSize\(horizontal: false, vertical: true\)",
        r'verbatim\("App già configurata\."\)\.font\(\.caption\)\s*\.fixedSize\(horizontal: false, vertical: true\)',
    ):
        assert re.search(snippet, accounts), (
            f"Missing vertical wrapping for pattern: {snippet}"
        )


def test_account_row_uses_adaptive_trailing_and_action_rows_with_a11y_labels():
    source = ACCESSIBILITY.read_text(encoding="utf-8")
    account_row = _section(source, "struct AccountRow: View")
    assert "AdaptiveTrailingRow" in account_row
    assert "AdaptiveActionRow" in account_row
    assert "HStack" not in account_row
    assert re.search(
        r"verbatim\(account\.detailsSummary\)\s*\.textSelection\(\.enabled\)\s*\.fixedSize\(horizontal: false, vertical: true\)",
        account_row,
    )
    assert (
        ".accessibilityLabel(Text(verbatim: account.reconnectAccessibilityLabel))"
        in account_row
    )
    assert (
        ".accessibilityLabel(Text(verbatim: account.disconnectAccessibilityLabel))"
        in account_row
    )


def test_history_tab_retains_list_and_uses_adaptive_action_row():
    source = VIEWS.read_text(encoding="utf-8")
    history = _section(
        source, "private struct HistoryTab: View", "private struct KeyTab: View"
    )
    assert "List(model.history)" in history
    assert "AdaptiveActionRow {" in history
    assert "HStack" not in history
    assert "visible(" not in history
    assert re.search(
        r'verbatim\("Il richiedente è il nome dichiarato dal chiamante, non verificato\."\)\s*\.font\(\.caption\)\s*\.fixedSize\(horizontal: false, vertical: true\)',
        history,
    )
    assert re.search(
        r"verbatim\(row\.summary\)\s*\.textSelection\(\.enabled\)\s*\.fixedSize\(horizontal: false, vertical: true\)",
        history,
    )


def test_expiry_countdown_wraps_timestamp_and_warning():
    source = VIEWS.read_text(encoding="utf-8")
    expiry = _section(
        source,
        "private struct ExpiryCountdownView: View",
        "private struct RequestView: View",
    )
    assert re.search(
        r'verbatim\("Scade alle \\\(clock\(item\.expires\)\)\."\)\.font\(\.caption\)\s*\.fixedSize\(horizontal: false, vertical: true\)',
        expiry,
    )
    assert expiry.count(".fixedSize(horizontal: false, vertical: true)") >= 2
