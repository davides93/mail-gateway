#!/bin/sh
# Costruisce e firma l'app. Tutto ciò che dipende dall'account Apple è un parametro:
#   BUNDLE_ID=... ACCESS_GROUP=... TEAM_ID=... SIGN_ID=<SHA-1 | -> [PROFILE=percorso] build-app.sh DEST.app
# Senza PROFILE l'app si compila ma non può creare la chiave riservata (e lo dice). Mai build di debug.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"
: "${BUNDLE_ID:?imposta BUNDLE_ID}" "${ACCESS_GROUP:?imposta ACCESS_GROUP}" "${TEAM_ID:?imposta TEAM_ID}"
: "${SIGN_ID:?imposta SIGN_ID (security find-identity -v -p codesigning), oppure - per la sola prova}"
fail() { echo "$1" >&2; exit 1; }
# I parametri finiscono in plist e riga di comando: forma stretta.
matches() { printf '%s' "$1" | LC_ALL=C grep -Eqx -e "$2" && [ "$(printf '%s' "$1" | wc -l)" -eq 0 ]; }
matches "$BUNDLE_ID" '[A-Za-z0-9][A-Za-z0-9.-]*' || fail "BUNDLE_ID non valido"
matches "$ACCESS_GROUP" '[A-Za-z0-9][A-Za-z0-9.-]*' || fail "ACCESS_GROUP non valido (senza il team davanti)"
matches "$TEAM_ID" '[A-Z0-9]{10}' || fail "TEAM_ID: dieci caratteri maiuscoli o cifre"
matches "$SIGN_ID" '-|[0-9A-Fa-f]{40}' || fail "SIGN_ID: impronta SHA-1 dell'identità, oppure -"
APP=$1
[ ! -e "$APP" ] || fail "$APP esiste già"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/it.lproj"
sed "s/__BUNDLE_ID__/$BUNDLE_ID/" Info.plist > "$APP/Contents/Info.plist"
ARCH=$(uname -m)
case "$ARCH" in
  arm64|x86_64) ;;
  *) fail "architettura non supportata: $ARCH" ;;
esac
xcrun swiftc -O -warnings-as-errors -module-cache-path "$TMP/modules" -parse-as-library -target "${ARCH}-apple-macos14.0" \
  Sources/*.swift -o "$APP/Contents/MacOS/MailGateway"

set --
if [ -n "${PROFILE:-}" ]; then
  [ "$SIGN_ID" != - ] || fail "con PROFILE serve un'identità vera"
  security cms -D -i "$PROFILE" > "$TMP/profile.plist"
  TEAM=$(/usr/libexec/PlistBuddy -c "Print :TeamIdentifier:0" "$TMP/profile.plist")
  [ "$TEAM" = "$TEAM_ID" ] || fail "il profilo è di un altro team"
  ALLOWED=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$TMP/profile.plist")
  [ "$ALLOWED" = "$TEAM.$BUNDLE_ID" ] || [ "$ALLOWED" = "$TEAM.*" ] || fail "il profilo non è per $BUNDLE_ID"
  cat > "$TMP/app.entitlements" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$TEAM.$BUNDLE_ID</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>keychain-access-groups</key><array><string>$TEAM.$ACCESS_GROUP</string></array>
</dict></plist>
PLIST
  cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
  /usr/libexec/PlistBuddy -c "Add :MailGWAccessGroup string $TEAM.$ACCESS_GROUP" "$APP/Contents/Info.plist"
  set -- --entitlements "$TMP/app.entitlements"
else
  echo "ATTENZIONE: senza PROFILE l'app non può creare la chiave riservata: non è da installare per l'uso." >&2
fi
codesign --force --options runtime --timestamp=none --sign "$SIGN_ID" "$@" "$APP"
codesign --verify --strict "$APP"
# Hardened runtime presente; nessuna eccezione che permetta di entrare nel processo.
codesign -d --verbose=2 "$APP" 2>&1 | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime' || fail "hardened runtime assente"
codesign -d --entitlements - --xml "$APP" > "$TMP/signed.xml" 2>/dev/null
if grep -Eq 'get-task-allow|com\.apple\.security\.(cs\.|get-task-allow)' "$TMP/signed.xml"; then
  fail "entitlement vietato nella firma"
fi
