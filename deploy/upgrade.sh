#!/bin/bash
# Aggiorna un'installazione v2 esistente: codice, cartella di stato, app per provider, mini-app.
# Non cancella account né segreti. Si può rieseguire.
#
#   sudo ./upgrade.sh --esegui PROGETTO MANIFEST_SHA256
#
# Eseguire la COPIA di root verificata (deploy/README.md), mai il file nel progetto.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

[ "${1:-}" = "--esegui" ] && [ $# -eq 3 ] || { sed -n '2,7p' "$0"; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
[ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/manifest.sh" ] && [ ! -L "$HERE/manifest.sh" ] && [ "$(stat -f '%u' "$HERE/manifest.sh")" = 0 ] \
  || { echo "manifest.sh mancante o non verificato in $HERE (deploy/README.md)" >&2; exit 1; }
SRC=$(cd "$2" && pwd) MANIFEST_SHA=$3
cd /

BASE="/Library/Application Support/mailgw"
PLIST=/Library/LaunchDaemons/it.mailgw.plist
APP="$BASE/Configura Mail Gateway.app"
CFG="$BASE/etc/config.json"; STATE="$BASE/state"; SECRETS="$BASE/secrets"
PY="$BASE/python/bin/python3"
[ -d "$BASE/app" ] && [ -f "$PLIST" ] && [ -f "$CFG" ] && [ ! -L "$CFG" ] && [ -x "$PY" ] \
  || { echo "installazione v2 non trovata: usa install.sh" >&2; exit 1; }
[ "$(stat -f '%Su %Lp' "$CFG")" = "root 644" ] || { echo "config.json non è root 0644" >&2; exit 1; }
[ "$(stat -f '%Su %Lp' "$SECRETS")" = "_mailgw 700" ] || { echo "cartella segreti non conforme" >&2; exit 1; }
[ ! -L "$STATE" ] || { echo "$STATE è un link" >&2; exit 1; }

STAGE=$(mktemp -d /var/root/mailgw-stage.XXXXXX)
DONE=0 SWAPPED=0 NEWCFG=0 NEWPLIST=0 PLIST_CHANGED=0 WORK=""
restart() {
  local mode="${1:-}" reload="${2:-0}" sock
  sock=$("$PY" -I -B -c 'import json,sys;print(json.load(open(sys.argv[1]))["socket_path"])' "$CFG")
  sudo -u _mailgw rm -f "$STATE/mailgw.pid"
  if [ "$reload" = 1 ]; then
    launchctl bootout system/it.mailgw 2>/dev/null || true
    launchctl bootstrap system "$PLIST" || return 1
  else
    launchctl kickstart -k system/it.mailgw || return 1
  fi
  for _ in $(seq 1 20); do
    sleep 0.5
    if [ -S "$sock" ] && launchctl print system/it.mailgw 2>/dev/null | grep -q "state = running"; then
      # Il codice nuovo scrive il pid dopo il bind; quello vecchio (ripristino) non lo scrive.
      [ "$mode" = vecchio ] || [ -f "$STATE/mailgw.pid" ] && return 0
    fi
  done
  return 1
}
finish() {
  set +e
  [ -n "$WORK" ] && rm -f "$WORK"
  if [ "$DONE" != 1 ] && [ "$SWAPPED$NEWCFG$NEWPLIST" != 000 ]; then
    echo "aggiornamento fallito: ripristino codice e configurazione precedenti" >&2
    [ "$NEWPLIST" = 1 ] && [ -f "$STAGE/it.mailgw.plist.prev" ] && cp -p "$STAGE/it.mailgw.plist.prev" "$PLIST"
    [ "$NEWCFG" = 1 ] && mv -f "$CFG.prev" "$CFG"
    [ "$SWAPPED" = 1 ] && rm -rf "$BASE/app" && mv "$BASE/app.prev" "$BASE/app"
    restart vecchio "$NEWPLIST" || echo "RIPRISTINO FALLITO: controlla /var/log/mailgw.log" >&2
  fi
  rm -rf "$STAGE" "$BASE/app.new"
}
trap finish EXIT

# 1. Copia in un'area di root e SOLO DOPO verifica.
mkdir -p "$STAGE/src" "$STAGE/deploy"
cp -R -P "$SRC/src/mailgw" "$STAGE/src/"
cp -R -P "$SRC/deploy/." "$STAGE/deploy/"
[ -z "$(find "$STAGE" -type l)" ] || { echo "link simbolici non ammessi" >&2; exit 1; }
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
# Calcolo del manifest con la copia di root verificata di manifest.sh (mai quella del progetto).
got=$("$HERE/manifest.sh" "$STAGE" | shasum -a 256 | cut -d' ' -f1)
[ "$got" = "$MANIFEST_SHA" ] || { echo "il codice non coincide con quello revisionato" >&2; exit 1; }
cmp -s "$STAGE/deploy/it.mailgw.plist" "$PLIST" || PLIST_CHANGED=1
# La mini-app si compila prima di toccare il servizio.
/usr/bin/osacompile -o "$STAGE/setup.app" "$STAGE/deploy/setup-app.applescript"
chown -R root:wheel "$STAGE/setup.app"
chmod -R go-w "$STAGE/setup.app"

# 2. Codice nuovo accanto al vecchio, poi scambio.
rm -rf "$BASE/app.new" "$BASE/app.prev"
install -d -o root -g wheel -m 0755 "$BASE/app.new"
cp -R "$STAGE/src/mailgw" "$BASE/app.new/"
cp "$STAGE/deploy/launch.py" "$BASE/app.new/"
install -m 0755 "$STAGE/deploy/setup-ui.sh" "$BASE/app.new/setup-ui.sh"
install -m 0755 "$STAGE/deploy/register-key.sh" "$BASE/app.new/register-key.sh"
chown -R root:wheel "$BASE/app.new"
chmod -R go-w "$BASE/app.new"
mv "$BASE/app" "$BASE/app.prev"; SWAPPED=1; mv "$BASE/app.new" "$BASE/app"

# 3. Stato e segreti: tutto ciò che sta in cartelle di _mailgw si scrive COME _mailgw.
[ -d "$STATE" ] || install -d -o _mailgw -g _mailgw -m 0700 "$STATE"
sudo -u _mailgw "$PY" -I -B - "$BASE/app" "$SECRETS" "$STATE/accounts.json" <<'PYEOF'
import os, sys
sys.path.insert(0, sys.argv[1])
from mailgw import config, migrate, setup_ui
secrets_dir, accounts = sys.argv[2:4]
for old, new in migrate.REUSE:   # copia (l'originale resta): l'app Google già salvata si riusa
    if setup_ui.secret_exists(secrets_dir, old) and not setup_ui.secret_exists(secrets_dir, new):
        setup_ui.write_secret(secrets_dir, new, config.file_secret(secrets_dir, old)())
        print(f"{old} copiato in {new}")
if not os.path.lexists(accounts):
    setup_ui.write_json_atomic(accounts, {"accounts": {}})
PYEOF

# 4. Configurazione: aggiunge accounts_file e providers, validata come _mailgw prima di sostituire.
WORK=$(mktemp "$BASE/etc/.config.XXXXXX")
"$PY" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
from mailgw import migrate
sys.exit(migrate.main(sys.argv[2:]))' "$BASE/app" "$CFG" "$WORK" "$STATE"
chown root:wheel "$WORK"; chmod 0644 "$WORK"
sudo -u _mailgw "$PY" -I -B - "$BASE/app" "$WORK" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from mailgw import config
config.load(sys.argv[2])
PYEOF
cp -p "$CFG" "$CFG.prev"
mv -f "$WORK" "$CFG"; WORK=""; NEWCFG=1

if [ "$PLIST_CHANGED" = 1 ]; then
  cp -p "$PLIST" "$STAGE/it.mailgw.plist.prev"
  install -o root -g wheel -m 0644 "$STAGE/deploy/it.mailgw.plist" "$PLIST"
  NEWPLIST=1
fi

# 5. Riavvio con controllo, poi la mini-app.
restart "" "$NEWPLIST" || { echo "il servizio non riparte" >&2; tail -n 20 /var/log/mailgw.log >&2; exit 1; }
DONE=1
rm -rf "$BASE/app.prev" "$CFG.prev"
rm -rf "$APP"
mv "$STAGE/setup.app" "$APP"
echo "Aggiornato. Per collegare le caselle apri: $APP"
LEGACY_APP="/Applications/Configura Mail Gateway.app"
if [ -e "$LEGACY_APP" ] || [ -L "$LEGACY_APP" ]; then
  echo "Nota: rimuovi manualmente la vecchia copia in $LEGACY_APP"
fi
