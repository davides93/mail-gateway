#!/bin/sh
# Costruisce e firma l'app dall'albero corrente.
# Uso: SIGN_ID=... build-app.sh prod|demo DESTINAZIONE.app [PROFILE=percorso del provisioning profile]
set -eu
cd "$(dirname "$0")"
: "${SIGN_ID:?imposta SIGN_ID (security find-identity -v -p codesigning)}"
VARIANT=$1
APP=$2
NAME=MailGatewayGateSpike
BUNDLE_ID=it.mailgw.spike.gate.app
GROUP=it.mailgw.spike.approver
case $VARIANT in prod) FLAGS="" ;; demo) FLAGS="-D DEMO" ;; *) echo "variante: prod o demo" >&2; exit 2 ;; esac
mkdir -p "$APP/Contents/MacOS"
cp app/Info.plist "$APP/Contents/Info.plist"
# shellcheck disable=SC2086
MODULES=$(mktemp -d)
xcrun swiftc -O -module-cache-path "$MODULES" -parse-as-library -target arm64-apple-macos14.0 $FLAGS \
  app/Approval.swift app/Keys.swift app/Request.swift app/Client.swift app/App.swift -o "$APP/Contents/MacOS/$NAME"
rm -rf "$MODULES"
[ "$VARIANT" = demo ] && /usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID.demo" "$APP/Contents/Info.plist"

ENTITLEMENTS=""
if [ "$VARIANT" = prod ] && [ -n "${PROFILE:-}" ]; then
  TMP=$(mktemp -d)
  /usr/bin/security cms -D -i "$PROFILE" > "$TMP/profile.plist"
  TEAM=$(/usr/libexec/PlistBuddy -c "Print :TeamIdentifier:0" "$TMP/profile.plist")
  ALLOWED=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$TMP/profile.plist")
  [ "$ALLOWED" = "$TEAM.$BUNDLE_ID" ] || [ "$ALLOWED" = "$TEAM.*" ] || { echo "il profilo non è per $BUNDLE_ID" >&2; exit 1; }
  ENTITLEMENTS="$TMP/app.entitlements"
  cat > "$ENTITLEMENTS" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$TEAM.$BUNDLE_ID</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>keychain-access-groups</key><array><string>$TEAM.$GROUP</string></array>
</dict></plist>
PLIST
  cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
  /usr/libexec/PlistBuddy -c "Add :MailGWAccessGroup string $TEAM.$GROUP" "$APP/Contents/Info.plist"
elif [ "$VARIANT" = prod ]; then
  echo "ATTENZIONE: senza PROFILE l'app non può creare la chiave riservata (e lo dice)." >&2
fi
codesign --force --options runtime --timestamp=none ${ENTITLEMENTS:+--entitlements "$ENTITLEMENTS"} --sign "$SIGN_ID" "$APP"
codesign --verify --strict --deep "$APP"
if codesign -d --entitlements - --xml "$APP" 2>/dev/null | grep -q get-task-allow; then
  echo "get-task-allow presente: rifiuto" >&2
  exit 1
fi
