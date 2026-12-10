#!/bin/sh
# Costruisce app firmata, sigtool e .pkg in build/. Uso: SIGN_ID=<SHA-1 identità Apple Development> ./build.sh
set -eu
cd "$(dirname "$0")"
: "${SIGN_ID:?imposta SIGN_ID (security find-identity -v -p codesigning)}"
umask 022
rm -rf build
APP=build/MailGatewayGateSpike.app
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
xcrun swiftc -O -parse-as-library -target arm64-apple-macos14.0 app/Approval.swift app/DemoService.swift app/App.swift \
  -o "$APP/Contents/MacOS/MailGatewayGateSpike"
cp app/Info.plist "$APP/Contents/Info.plist"
cp gate/demo_service.py gate/gate.py gate/verify.py "$APP/Contents/Resources/"
codesign --force --options runtime --timestamp=none --sign "$SIGN_ID" "$APP"
codesign --verify --strict --deep "$APP"
xcrun swiftc -parse-as-library -target arm64-apple-macos14.0 app/Approval.swift tests/sigtool.swift -o build/sigtool

ROOT=build/root
SUPPORT="$ROOT/Library/Application Support/mailgw-spike"
mkdir -p "$ROOT/Applications" "$ROOT/Library/LaunchDaemons" "$SUPPORT/bin" "$SUPPORT/gate" "$SUPPORT/etc"
ditto "$APP" "$ROOT/Applications/MailGatewayGateSpike.app"
cp pkg/it.mailgw.spike.gate.plist "$ROOT/Library/LaunchDaemons/"
cp gate/gate.py gate/verify.py gate/register_key.py "$SUPPORT/gate/"
cp pkg/register-key pkg/probe.sh "$SUPPORT/bin/"
chmod -R u=rwX,go=rX "$ROOT"
chmod 755 "$SUPPORT/bin/register-key" "$SUPPORT/bin/probe.sh"
# Senza questo, Installer può "rilocare" l'app su una copia con lo stesso identificativo (es. in build/).
pkgbuild --analyze --root "$ROOT" build/component.plist >/dev/null
/usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" build/component.plist
COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --component-plist build/component.plist --scripts pkg/scripts \
  --identifier it.mailgw.spike.gate --version 0.0.1 --install-location / --ownership recommended \
  build/MailGatewayGateSpike-unsigned.pkg
# pkgbuild chiede di riscrivere i permessi delle cartelle esistenti (/Applications è root:admin): lo spegniamo.
pkgutil --expand build/MailGatewayGateSpike-unsigned.pkg build/flat
sed -i '' 's/overwrite-permissions="true"/overwrite-permissions="false"/' build/flat/PackageInfo
grep -q 'overwrite-permissions="false"' build/flat/PackageInfo
pkgutil --flatten build/flat build/MailGatewayGateSpike-unsigned.pkg
rm -rf build/flat
