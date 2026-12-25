"""Cross-platform verification of Italian bundle localization metadata for MailGateway.app (WCAG 2.2 SC 3.1.1)."""

import plistlib
import re
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent / "app"
INFO_PLIST = APP_DIR / "Info.plist"
BUILD_APP_SH = APP_DIR / "build-app.sh"


def test_info_plist_declares_italian_localization():
    plist = plistlib.loads(INFO_PLIST.read_bytes())
    assert plist["CFBundleDevelopmentRegion"] == "it"
    assert plist["CFBundleLocalizations"] == ["it"]


def test_build_app_creates_it_lproj_before_codesign():
    script = BUILD_APP_SH.read_text(encoding="utf-8")
    mkdir_match = re.search(
        r'^\s*mkdir\s+-p\b[^\n]*"\$APP/Contents/Resources/it\.lproj"',
        script,
        re.MULTILINE,
    )
    assert mkdir_match is not None, (
        "build-app.sh must create $APP/Contents/Resources/it.lproj via mkdir -p"
    )

    codesign_match = re.search(r"^\s*codesign\b", script, re.MULTILINE)
    assert codesign_match is not None, "build-app.sh must invoke codesign"
    assert mkdir_match.start() < codesign_match.start(), (
        "build-app.sh must create $APP/Contents/Resources/it.lproj before codesign runs"
    )
