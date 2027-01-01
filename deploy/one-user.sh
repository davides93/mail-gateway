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
PLIST=/Library/LaunchDaemons/it.mailgw.plist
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
    [[ "$4" =~ ^[A-Z0-9]{10}$ ]] || fail "TEAM_ID non valido"
    [[ "$5" =~ ^[0-9A-F]{40}$ ]] || fail "SHA-1 del certificato non valido"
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
    STAGE=$(mktemp -d /var/root/mailgw-backup-new.XXXXXX)
    cp -Rp "$BASE/app" "$STAGE/app"
    cp -p "$BASE/etc/config.json" "$STAGE/config.json"
    [ -f "$PLIST" ] && cp -p "$PLIST" "$STAGE/it.mailgw.plist"
    [ -d "$BASE/Configura Mail Gateway.app" ] && cp -Rp "$BASE/Configura Mail Gateway.app" "$STAGE/Configura Mail Gateway.app"
    rm -rf "$BACKUP.prev"
    [ -e "$BACKUP" ] && mv "$BACKUP" "$BACKUP.prev"
    mv "$STAGE" "$BACKUP"; STAGE=""
    rm -rf "$BACKUP.prev"
    echo "Servizio attuale salvato in $BACKUP"
    "$HERE/upgrade.sh" --execute "$2" "$3" ;;
  restore|ripristina)
    [ -d "$BACKUP/app" ] && [ -f "$BACKUP/config.json" ] || fail "salvataggio mancante"
    [ -f "$HERE/revoke-stale-permit.sh" ] && [ ! -L "$HERE/revoke-stale-permit.sh" ] \
      && [ "$(stat -f '%u' "$HERE/revoke-stale-permit.sh")" = 0 ] \
      || fail "revoke-stale-permit.sh mancante o non verificato in $HERE (deploy/README.md)"
    [ -f "$HERE/fit-state.sh" ] && [ ! -L "$HERE/fit-state.sh" ] && [ "$(stat -f '%u' "$HERE/fit-state.sh")" = 0 ] \
      || fail "fit-state.sh mancante o non verificato in $HERE (deploy/README.md)"
    # Il permesso salvato resta solo se lo conoscono sia il codice installato sia quello da ripristinare.
    # Si toglie dal salvataggio, e la configurazione va al suo posto PRIMA del codice: così un arresto
    # a metà non lascia il codice nuovo accanto a un permesso superato.
    for code in "$BASE/app" "$BACKUP/app"; do
      "$HERE/revoke-stale-permit.sh" "$code" "$BACKUP/config.json" "$BASE/python/bin/python3"
    done
    cp -p "$BACKUP/config.json" "$BASE/etc/config.json"
    rm -rf "$BASE/app"
    cp -Rp "$BACKUP/app" "$BASE/app"
    if [ -d "$BACKUP/Configura Mail Gateway.app" ]; then
      rm -rf "$BASE/Configura Mail Gateway.app"
      cp -Rp "$BACKUP/Configura Mail Gateway.app" "$BASE/Configura Mail Gateway.app"
    fi
    PLIST_RESTORED=0
    if [ -f "$BACKUP/it.mailgw.plist" ]; then
      if [ ! -f "$PLIST" ] || ! cmp -s "$BACKUP/it.mailgw.plist" "$PLIST"; then
        install -o root -g wheel -m 0644 "$BACKUP/it.mailgw.plist" "$PLIST"
        PLIST_RESTORED=1
      fi
    fi
    # Lo stato non è nel salvataggio: resta quello attuale, adattato al codice appena ripristinato.
    "$HERE/fit-state.sh" "$BASE/app" "$BASE/etc/config.json" "$BASE/state" "$BASE/python/bin/python3" \
      || echo "ATTENZIONE: caselle o modi potrebbero non essere leggibili dalla versione ripristinata" >&2
    sudo -u _mailgw rm -f "$BASE/state/mailgw.pid"
    if [ "$PLIST_RESTORED" = 1 ]; then
      launchctl bootout system/it.mailgw 2>/dev/null || true
      launchctl bootstrap system "$PLIST"
    else
      launchctl kickstart -k system/it.mailgw
    fi
    sleep 2
    launchctl print system/it.mailgw | grep "state =" ;;
  remove-app|rimuovi-app)
    rm -rf "$APPDIR"
    rm -f "$BASE/etc/keys.json"
    echo "App e registrazione della chiave rimosse." ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
