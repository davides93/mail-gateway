#!/bin/bash
# Installazione con un solo utente macOS. Eseguire la COPIA di root verificata, insieme alle copie di
# upgrade.sh e uninstall.sh (come in deploy/README.md), mai il file nel progetto.
#   sudo one-user.sh prepare PROJECT APP_HASH TEAM_ID CERT_SHA1
#   sudo one-user.sh upgrade PROJECT MANIFEST_SHA256       (salva il servizio, poi upgrade.sh)
#   sudo one-user.sh restore                               (torna al servizio salvato)
#   sudo one-user.sh remove-app
#   one-user.sh app-hash PROJECT                           (senza privilegi, per la review)
# Alias italiani: prepara, aggiorna, ripristina, rimuovi-app, impronta-app.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
fail() { echo "$1" >&2; exit 1; }
BASE="/Library/Application Support/mailgw"
APPDIR="/Library/Application Support/mailgw-app"
BACKUP=/var/root/mailgw-backup
STAGE=""
trap '[ -z "$STAGE" ] || rm -rf "$STAGE"' EXIT

copy_app() {  # PROGETTO DEST: solo ciò che serve a costruire e installare l'app
  mkdir -p "$2/Sources" "$2/profile/Profilo.xcodeproj"
  cp -P "$1/app/Info.plist" "$1/app/build-app.sh" "$1/app/renew.sh" "$1/app/install-app.sh" "$2/"
  cp -P "$1"/app/Sources/*.swift "$2/Sources/"
  cp -P "$1/app/profile/main.swift" "$1/app/profile/Profilo.entitlements" "$2/profile/"
  cp -P "$1/app/profile/Profilo.xcodeproj/project.pbxproj" "$2/profile/Profilo.xcodeproj/"
  [ -z "$(find "$2" -type l)" ] || fail "link simbolici non ammessi"
  [ -z "$(find "$2" -name '*[[:space:]]*' -path "$2/*/*")" ] || fail "nome di file non ammesso"
}
app_hash() {
  (cd "$1" && find . -type f | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f" || exit 1; done) |
    shasum -a 256 | cut -d' ' -f1
}

if { [ "${1:-}" = app-hash ] || [ "${1:-}" = impronta-app ]; } && [ $# -eq 2 ]; then
  STAGE=$(mktemp -d)
  copy_app "$(cd "$2" && pwd)" "$STAGE/app"
  app_hash "$STAGE/app"
  exit 0
fi
[ "$(id -u)" -eq 0 ] || fail "serve sudo"
[ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] || fail "esegui la copia di root verificata"
HERE=$(cd "$(dirname "$0")" && pwd)

case "${1:-}" in
  prepare|prepara)
    [ $# -eq 5 ] || fail "prepare PROJECT APP_HASH TEAM_ID CERT_SHA1"
    printf '%s' "$4" | grep -Eqx '[A-Z0-9]{10}' || fail "TEAM_ID non valido"
    printf '%s' "$5" | grep -Eqx '[0-9A-F]{40}' || fail "SHA-1 del certificato non valido"
    SRC=$(cd "$2" && pwd); cd /
    STAGE=$(mktemp -d /var/root/mailgw-setup.XXXXXX)
    copy_app "$SRC" "$STAGE/app"
    [ "$(app_hash "$STAGE/app")" = "$3" ] || fail "il sorgente dell'app non coincide con quello revisionato"
    printf 'TEAM_ID=%s\nSIGN_ID=%s\n' "$4" "$5" > "$STAGE/conf"
    chown -R root:wheel "$STAGE/app" "$STAGE/conf"
    chmod -R u=rwX,go=rX "$STAGE/app"
    chmod 0755 "$STAGE/app/build-app.sh"
    chmod 0644 "$STAGE/conf"
    [ ! -L "$APPDIR" ] || fail "$APPDIR è un link"
    install -d -o root -g wheel -m 0755 "$APPDIR" "$APPDIR/src"
    chown root:wheel "$APPDIR"; chmod 0755 "$APPDIR"
    rm -rf "$APPDIR/src/app"
    mv "$STAGE/app" "$APPDIR/src/app"
    mv "$STAGE/conf" "$APPDIR/conf"
    install -o root -g wheel -m 0755 "$APPDIR/src/app/renew.sh" "$APPDIR/Rinnova.command"
    install -o root -g wheel -m 0755 "$APPDIR/src/app/install-app.sh" "$APPDIR/installa.sh"
    echo "PRONTO: $APPDIR/Rinnova.command" ;;
  upgrade|aggiorna)
    [ $# -eq 3 ] || fail "upgrade PROJECT MANIFEST_SHA256"
    if [ ! -e "$BACKUP" ]; then
      STAGE=$(mktemp -d /var/root/mailgw-backup-new.XXXXXX)
      cp -Rp "$BASE/app" "$STAGE/app"
      cp -p "$BASE/etc/config.json" "$STAGE/config.json"
      mv "$STAGE" "$BACKUP"; STAGE=""
      echo "Servizio attuale salvato in $BACKUP"
    else
      echo "Salvataggio già presente in $BACKUP: lo tengo."
    fi
    "$HERE/upgrade.sh" --execute "$2" "$3" ;;
  restore|ripristina)
    [ -d "$BACKUP/app" ] && [ -f "$BACKUP/config.json" ] || fail "salvataggio mancante"
    rm -rf "$BASE/app"
    cp -Rp "$BACKUP/app" "$BASE/app"
    cp -p "$BACKUP/config.json" "$BASE/etc/config.json"
    rm -rf "$BASE/Configura Mail Gateway.app"
    sudo -u _mailgw rm -f "$BASE/state/mailgw.pid"
    launchctl kickstart -k system/it.mailgw
    sleep 2
    launchctl print system/it.mailgw | grep "state =" ;;
  remove-app|rimuovi-app)
    rm -rf "$APPDIR"
    rm -f "$BASE/etc/keys.json"
    echo "App e registrazione della chiave rimosse." ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
