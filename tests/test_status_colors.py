"""WCAG 2.2 contrast verification for adaptive StatusColor tokens in app/Sources/Views.swift."""

import re
from pathlib import Path

import pytest

VIEWS_SWIFT = Path(__file__).resolve().parent.parent / "app" / "Sources" / "Views.swift"

LIGHT_SURFACES = {"#FFFFFF": 0xFFFFFF, "#ECECEC": 0xECECEC}
DARK_SURFACES = {"#1E1E1E": 0x1E1E1E, "#262626": 0x262626}


def _relative_luminance(hex_color: int) -> float:
    def linearize(channel: int) -> float:
        c = channel / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r = linearize((hex_color >> 16) & 0xFF)
    g = linearize((hex_color >> 8) & 0xFF)
    b = linearize(hex_color & 0xFF)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(fg: int, bg: int) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def _parse_status_colors() -> dict[str, dict[str, int]]:
    source = VIEWS_SWIFT.read_text(encoding="utf-8")
    pattern = re.compile(
        r"static let (?P<name>warning|error) = Color\(\s*nsColor:\s*dynamic\("
        r"\s*light:\s*0x(?P<light>[0-9A-Fa-f]{6}),"
        r"\s*lightHighContrast:\s*0x(?P<light_hc>[0-9A-Fa-f]{6}),"
        r"\s*dark:\s*0x(?P<dark>[0-9A-Fa-f]{6}),"
        r"\s*darkHighContrast:\s*0x(?P<dark_hc>[0-9A-Fa-f]{6})"
        r"\s*\)\)",
        re.MULTILINE,
    )
    tokens: dict[str, dict[str, int]] = {}
    for match in pattern.finditer(source):
        tokens[match.group("name")] = {
            "light": int(match.group("light"), 16),
            "lightHighContrast": int(match.group("light_hc"), 16),
            "dark": int(match.group("dark"), 16),
            "darkHighContrast": int(match.group("dark_hc"), 16),
        }
    return tokens


@pytest.mark.parametrize("token_name", ["warning", "error"])
def test_status_colors_meet_wcag_contrast(token_name):
    tokens = _parse_status_colors()
    assert token_name in tokens, (
        f"StatusColor.{token_name} definition not found in {VIEWS_SWIFT}"
    )
    variants = tokens[token_name]

    # WCAG 2.2 SC 1.4.3 / G18 (>= 4.5:1) for standard Light & Dark Mode (also >= 3.0:1 for SC 1.4.11)
    for surface_name, bg in LIGHT_SURFACES.items():
        ratio = _contrast_ratio(variants["light"], bg)
        assert ratio >= 4.5, (
            f"StatusColor.{token_name} light on {surface_name}: {ratio:.2f}:1 < 4.5:1"
        )

    for surface_name, bg in DARK_SURFACES.items():
        ratio = _contrast_ratio(variants["dark"], bg)
        assert ratio >= 4.5, (
            f"StatusColor.{token_name} dark on {surface_name}: {ratio:.2f}:1 < 4.5:1"
        )

    # WCAG 2.2 G17 (>= 7.0:1) for macOS Increase Contrast modes
    for surface_name, bg in LIGHT_SURFACES.items():
        ratio = _contrast_ratio(variants["lightHighContrast"], bg)
        assert ratio >= 7.0, (
            f"StatusColor.{token_name} lightHighContrast on {surface_name}: {ratio:.2f}:1 < 7.0:1"
        )

    for surface_name, bg in DARK_SURFACES.items():
        ratio = _contrast_ratio(variants["darkHighContrast"], bg)
        assert ratio >= 7.0, (
            f"StatusColor.{token_name} darkHighContrast on {surface_name}: {ratio:.2f}:1 < 7.0:1"
        )


def test_views_use_status_color_for_status_text_and_borders():
    source = VIEWS_SWIFT.read_text(encoding="utf-8")
    assert ".foregroundStyle(StatusColor.warning)" in source
    assert ".foregroundStyle(StatusColor.error)" in source
    assert (
        ".foregroundStyle(item.approved ? StatusColor.warning : .secondary)" in source
    )
    assert ".border(StatusColor.warning)" in source
    assert ".foregroundStyle(.orange)" not in source
    assert ".foregroundStyle(.red)" not in source
    assert ".border(.orange)" not in source
