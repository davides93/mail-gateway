"""Cross-platform verification of shared SwiftUI semantic components in Accessibility.swift and Views.swift."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACCESSIBILITY_SWIFT = ROOT / "app" / "Sources" / "Accessibility.swift"
VIEWS_SWIFT = ROOT / "app" / "Sources" / "Views.swift"


def _struct_block(source: str, signature: str) -> str:
    start = source.index(signature)
    brace_start = source.index("{", start)
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unbalanced braces for {signature}")


def test_section_heading_component():
    source = ACCESSIBILITY_SWIFT.read_text(encoding="utf-8")
    block = _struct_block(source, "struct SectionHeading: View")
    assert "verbatim(" in block
    assert "visible(" in block
    assert ".accessibilityAddTraits(.isHeader)" in block
    assert ".accessibilityHeading(level)" in block


def test_metadata_field_row_component():
    source = ACCESSIBILITY_SWIFT.read_text(encoding="utf-8")
    block = _struct_block(source, "struct MetadataFieldRow: View")
    assert "verbatim(" in block
    assert ".bold()" in block
    assert ".textSelection(.enabled)" in block
    assert ".accessibilityElement(children: .combine)" in block
    assert "LabeledContent" not in block


def test_status_dot_component():
    source = ACCESSIBILITY_SWIFT.read_text(encoding="utf-8")
    block = _struct_block(source, "struct StatusDot: View")
    assert "Circle()" in block
    assert ".accessibilityHidden(true)" in block
    assert "verbatim(" in block
    assert "visible(" in block


def test_accessible_segmented_picker_component():
    source = ACCESSIBILITY_SWIFT.read_text(encoding="utf-8")
    block = _struct_block(
        source,
        "struct AccessibleSegmentedPicker<SelectionValue: Hashable, Content: View>: View",
    )
    assert "verbatim(" in block
    assert "visible(" in block
    assert ".pickerStyle(.segmented)" in block
    assert ".labelsHidden()" in block
    assert ".accessibilityLabel(Text(verbatim: accessibleLabel))" in block


def test_views_adopt_semantic_accessibility_components():
    views = VIEWS_SWIFT.read_text(encoding="utf-8")

    content_view = _struct_block(views, "struct ContentView: View")
    assert "SectionHeading(model.status, level: .h1, font: .headline)" in content_view

    request_view = _struct_block(views, "private struct RequestView: View")
    assert (
        "SectionHeading(shown.operation, level: .h1, font: .title.bold(), sanitized: true)"
        in request_view
    )
    assert (
        'SectionHeading("Richiedente: \\(requesterLabel(shown.requester))", level: .h2, font: .title3.bold(), sanitized: true)'
        in request_view
    )
    assert (
        "MetadataFieldRow(label: field.label, values: field.values, sanitized: true)"
        in request_view
    )

    accounts_tab = _struct_block(views, "private struct AccountsTab: View")
    assert (
        'AccessibleSegmentedPicker("Fornitore", selection: $provider)' in accounts_tab
    )
    assert "visible(" not in accounts_tab

    key_tab = _struct_block(views, "private struct KeyTab: View")
    assert "StatusDot(color: connectionColor, label: connectionLabel)" in key_tab
    assert "Circle()" not in key_tab


def test_interactive_rows_do_not_combine_accessibility_children():
    views = VIEWS_SWIFT.read_text(encoding="utf-8")
    accessibility = ACCESSIBILITY_SWIFT.read_text(encoding="utf-8")

    labeled_input_row = _struct_block(
        views, "private struct LabeledInputRow<Content: View>: View"
    )
    assert ".accessibilityElement(children: .combine)" not in labeled_input_row

    account_row = _struct_block(accessibility, "struct AccountRow: View")
    assert ".accessibilityElement(children: .combine)" not in account_row
