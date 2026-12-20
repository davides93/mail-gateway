#!/bin/sh
# Installato di root come "Rinnova.command": un doppio clic installa o rinnova l'app (profilo
# gratuito, 7 giorni). Usa SOLO la sorgente di root verificata da deploy/one-user.sh.
# Chiede una volta la password di amministratore, per scrivere l'app nella cartella di root.
BASE="/Library/Application Support/mailgw-app"
# Ambiente pulito: variabili impostate nella shell dell'utente non devono cambiare ciò che si compila.
if [ "${1:-}" != --pulito ]; then
  exec /usr/bin/env -i HOME="$HOME" USER="$(/usr/bin/id -un)" PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    LANG=it_IT.UTF-8 xcrun_nocache=1 /bin/sh "$BASE/Rinnova.command" --pulito
fi
set -eu
fail() { echo; echo "FERMO: $1" >&2; exit 1; }
[ "$(stat -f '%u' "$BASE/Rinnova.command")" = 0 ] || fail "Rinnova.command non è di root"
SRC="$BASE/src/app"
TEAM_ID=$(sed -n 's/^TEAM_ID=//p' "$BASE/conf")
SIGN_ID=$(sed -n 's/^SIGN_ID=//p' "$BASE/conf")
BUNDLE_ID=it.mailgw.console ACCESS_GROUP=it.mailgw.approver
! pgrep -f /Applications/OpenMausBot.app/ >/dev/null || fail "chiudi OpenMausBot (⌘Q) e rilancia"
for _ in 1 2 3 4 5; do pgrep -x MailGateway >/dev/null || break; sleep 1; done
! pgrep -x MailGateway >/dev/null || fail "chiudi Mail Gateway e rilancia"

WORK=$(mktemp -d)
PROFILES="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
LOG_DIR="$HOME/Library/Logs"
RENEW_LOG="$LOG_DIR/mailgw-renew.log"
ARCH=$(uname -m)
case "$ARCH" in
  arm64|x86_64) ;;
  *) fail "architettura non supportata: $ARCH" ;;
esac
DONE=0
finish() {
  # Se qualcosa va storto i profili spostati tornano al loro posto.
  if [ "$DONE" != 1 ]; then
    for p in "$WORK"/old/*; do [ ! -f "$p" ] || mv -n "$p" "$PROFILES/"; done
  fi
  rm -rf "$WORK"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
mkdir "$WORK/old"

echo "1/3 Chiedo ad Apple un profilo nuovo (circa un minuto)…"
# Xcode riusa un profilo ancora valido: quelli di QUESTA app si mettono da parte.
for p in "$PROFILES"/*.provisionprofile; do
  [ -f "$p" ] || continue
  security cms -D -i "$p" > "$WORK/p.plist" 2>/dev/null || continue
  id=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$WORK/p.plist" 2>/dev/null) || continue
  [ "$id" != "$TEAM_ID.$BUNDLE_ID" ] || mv "$p" "$WORK/old/"
done
xcodebuild -project "$SRC/profile/Profilo.xcodeproj" -scheme Profilo -configuration Release \
  -destination "platform=macOS,arch=$ARCH" -derivedDataPath "$WORK/dd" \
  -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
  DEVELOPMENT_TEAM="$TEAM_ID" build > "$WORK/xcode.log" 2>&1 || {
  mkdir -p "$LOG_DIR"
  rm -f "$RENEW_LOG"
  install -m 0600 "$WORK/xcode.log" "$RENEW_LOG" 2>/dev/null || {
    (umask 077 && cp "$WORK/xcode.log" "$RENEW_LOG")
    chmod 0600 "$RENEW_LOG"
  }
  grep -E "error:" "$WORK/xcode.log" | head -5 || true
  echo "Log completo di Xcode salvato in: $RENEW_LOG" >&2
  fail "Xcode non ha creato il profilo. Se parla di account: Xcode > Impostazioni > Account, accedi di nuovo e rilancia."
}
PROFILE="$WORK/dd/Build/Products/Release/Profilo.app/Contents/embedded.provisionprofile"
[ -f "$PROFILE" ] || fail "profilo assente nel risultato di Xcode"
security cms -D -i "$PROFILE" > "$WORK/new.plist"
EXPIRES=$(/usr/libexec/PlistBuddy -c "Print :ExpirationDate" "$WORK/new.plist")

echo "2/3 Costruisco e firmo l'app dal sorgente verificato…"
BUNDLE_ID=$BUNDLE_ID ACCESS_GROUP=$ACCESS_GROUP TEAM_ID=$TEAM_ID SIGN_ID=$SIGN_ID PROFILE="$PROFILE" \
  "$SRC/build-app.sh" "$WORK/MailGateway.app"

echo "3/3 Installo: serve la password di amministratore."
/usr/bin/sudo -k
/usr/bin/sudo "$BASE/installa.sh" "$WORK/MailGateway.app"
/usr/bin/sudo -k
DONE=1
echo
echo "FATTO. Il profilo scade: $EXPIRES"
open "$BASE/MailGateway.app"
