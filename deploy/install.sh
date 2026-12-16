#!/bin/bash
# Prima installazione (segreti in file di _mailgw, niente Portachiavi) - NON ESEGUIRE prima della review di Rigel.
#
#   sudo ./install.sh --esegui PROGETTO MANIFEST_SHA256 PYTHON_TAR_GZ PYTHON_SHA256 UID_CLIENT
#
# PROGETTO        cartella mail-gateway
# MANIFEST_SHA256 `deploy/manifest.sh | shasum -a 256` annotato alla review
# PYTHON_TAR_GZ   build "install_only" di python-build-standalone (Python >= 3.12)
# PYTHON_SHA256   hash pubblicato dall'editore, verificato alla review
# UID_CLIENT      uid dell'utente dei bot (id -u)
#
# Eseguire una COPIA di questo script letta e conservata in una cartella di root:
# l'originale è modificabile da chi ha il tuo utente.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

[ "${1:-}" = "--esegui" ] && [ $# -eq 6 ] || { sed -n '2,14p' "$0"; exit 2; }
SRC=$2 MANIFEST_SHA=$3 PY_TAR=$4 PY_SHA=$5 CLIENT_UID=$6
[ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
# Contro le sviste (il vero controllo è lo SHA-256 sulla copia): niente avvio dal progetto.
[ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
[[ "$CLIENT_UID" =~ ^[0-9]+$ ]] || { echo "uid non valido" >&2; exit 1; }
CLIENT_USER=$(id -un "$CLIENT_UID")

BASE="/Library/Application Support/mailgw"
RUN=/var/db/mailgw-run
PLIST=/Library/LaunchDaemons/it.mailgw.plist
APP="$BASE/Configura Mail Gateway.app"
# Prima installazione soltanto: nessuna sovrascrittura silenziosa.
LOG=/var/log/mailgw.log
for p in "$BASE" "$PLIST" "$RUN" "$APP"; do
  [ ! -e "$p" ] && [ ! -L "$p" ] || { echo "esiste già: $p (aggiornamento: upgrade.sh; rimozione: deploy/README.md)" >&2; exit 1; }
done
# Utenti o gruppi preesistenti non vengono riusati: attributi e membri sono ignoti.
for g in _mailgw mailgwclients; do
  ! dscl . -read "/Groups/$g" >/dev/null 2>&1 || { echo "il gruppo $g esiste già" >&2; exit 1; }
done
! dscl . -read /Users/_mailgw >/dev/null 2>&1 || { echo "l'utente _mailgw esiste già" >&2; exit 1; }

# 1. Copia in un'area di root e SOLO DOPO verifica (evita modifiche tra verifica e uso).
STAGE=$(mktemp -d /var/root/mailgw-stage.XXXXXX)
# Se qualcosa fallisce si rimuove solo ciò che QUESTA esecuzione ha creato.
DONE=0 MADE_USER=0 MADE_GROUPS="" MADE_FILES=0 MADE_LOG=0 MADE_APP=0
finish() {
  set +e
  if [ "$DONE" != 1 ]; then
    echo "installazione fallita: ripristino" >&2
    if [ "$MADE_FILES" = 1 ]; then
      launchctl bootout system/it.mailgw 2>/dev/null
      rm -f "$PLIST"; rm -rf "$BASE" "$RUN"
    fi
    [ "$MADE_LOG" = 1 ] && rm -f "$LOG"
    [ "$MADE_APP" = 1 ] && rm -rf "$APP"
    [ "$MADE_USER" = 1 ] && dscl . -delete /Users/_mailgw
    for g in $MADE_GROUPS; do dseditgroup -o delete "$g"; done
  fi
  rm -rf "$STAGE"
}
trap finish EXIT
mkdir -p "$STAGE/src" "$STAGE/deploy"
cp -R -P "$SRC/src/mailgw" "$STAGE/src/"
cp -R -P "$SRC/deploy/." "$STAGE/deploy/"
cp "$PY_TAR" "$STAGE/python.tar.gz"
[ -z "$(find "$STAGE" -type l)" ] || { echo "link simbolici non ammessi" >&2; exit 1; }
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
# Stesso elenco di manifest.sh, ricalcolato QUI: nessun codice non verificato gira da root.
[ -z "$(find "$STAGE/src" -name '*[[:space:]]*')" ] || { echo "nome di file non ammesso nel codice" >&2; exit 1; }
got=$(cd "$STAGE" && { find src/mailgw -type f
  printf '%s\n' deploy/launch.py deploy/it.mailgw.plist deploy/setup-ui.sh deploy/setup-app.applescript deploy/register-key.sh
} | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f" || exit 1; done | shasum -a 256 | cut -d' ' -f1)
[ "$got" = "$MANIFEST_SHA" ] || { echo "il codice non coincide con quello revisionato" >&2; exit 1; }
echo "$PY_SHA  $STAGE/python.tar.gz" | shasum -a 256 -c - >/dev/null

# 2. Utente di servizio e gruppo dei client.
free_id() { local i; for i in $(seq 350 499); do
  dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$i" && continue
  dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$i" && continue
  echo "$i"; return; done; return 1; }
make_group() { local id; id=$(free_id) || { echo "nessun id libero" >&2; exit 1; }
  MADE_GROUPS="$MADE_GROUPS $1"
  dseditgroup -o create -i "$id" "$1"; }
make_group _mailgw
make_group mailgwclients
SERVICE_GID=$(dscl . -read /Groups/_mailgw PrimaryGroupID | awk '{print $2}')
CLIENT_GID=$(dscl . -read /Groups/mailgwclients PrimaryGroupID | awk '{print $2}')
uid=$(free_id) || { echo "nessun id libero" >&2; exit 1; }
MADE_USER=1
dscl . -create /Users/_mailgw
dscl . -create /Users/_mailgw UniqueID "$uid"
dscl . -create /Users/_mailgw PrimaryGroupID "$SERVICE_GID"
dscl . -create /Users/_mailgw UserShell /usr/bin/false
dscl . -create /Users/_mailgw NFSHomeDirectory /var/empty
dscl . -create /Users/_mailgw IsHidden 1
dscl . -create /Users/_mailgw Password '*'
dseditgroup -o edit -a _mailgw -t user mailgwclients
dseditgroup -o edit -a "$CLIENT_USER" -t user mailgwclients

# 3. Runtime e codice di root.
MADE_FILES=1
install -d -o root -g wheel -m 0755 "$BASE" "$BASE/app" "$BASE/etc"
tar -xzf "$STAGE/python.tar.gz" -C "$BASE"      # crea $BASE/python
cp -R "$STAGE/src/mailgw" "$BASE/app/"
cp "$STAGE/deploy/launch.py" "$BASE/app/"
install -m 0755 "$STAGE/deploy/setup-ui.sh" "$BASE/app/setup-ui.sh"
install -m 0755 "$STAGE/deploy/register-key.sh" "$BASE/app/register-key.sh"
chown -R root:wheel "$BASE"
chmod -R go-w "$BASE"
sudo -u _mailgw "$BASE/python/bin/python3" -I -B -c 'import sys,ssl,imaplib,ctypes; sys.exit(sys.version_info < (3,12))'

# 4. Segreti e stato (caselle, strumenti scelti): solo _mailgw (0700). Li scrive la pagina di configurazione.
install -d -o _mailgw -g _mailgw -m 0700 "$BASE/secrets" "$BASE/state"

# 5. Configurazione senza account (si aggiungono dalla app), socket, log, launchd.
cat > "$BASE/etc/config.json" <<JSON
{
  "socket_path": "$RUN/mailgw.sock",
  "socket_gid": $CLIENT_GID,
  "allowed_uids": [$CLIENT_UID],
  "secrets_dir": "$BASE/secrets",
  "accounts_file": "$BASE/state/accounts.json",
  "providers": {
    "google": {"client_id_name": "google-client-id", "client_secret_name": "google-client-secret"},
    "microsoft": {"client_id_name": "microsoft-client-id", "tenant": "consumers"}
  },
  "accounts": {}
}
JSON
chmod 0644 "$BASE/etc/config.json"
install -d -o _mailgw -g mailgwclients -m 0750 "$RUN"
[ ! -L "$LOG" ] || { echo "$LOG è un link" >&2; exit 1; }
if [ ! -e "$LOG" ]; then   # un log esistente non viene azzerato
  MADE_LOG=1
  install -o _mailgw -g _mailgw -m 0600 /dev/null "$LOG"
else
  chown _mailgw:_mailgw "$LOG"; chmod 0600 "$LOG"
fi
install -o root -g wheel -m 0644 "$STAGE/deploy/it.mailgw.plist" "$PLIST"
launchctl bootstrap system "$PLIST"
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$RUN/mailgw.sock" ] && break; sleep 1; done
[ -S "$RUN/mailgw.sock" ] || { echo "il servizio non parte" >&2; tail -n 20 "$LOG" >&2; exit 1; }
# 6. App «Configura Mail Gateway», di root (dal sorgente verificato).
/usr/bin/osacompile -o "$STAGE/setup.app" "$STAGE/deploy/setup-app.applescript"
chown -R root:wheel "$STAGE/setup.app"
chmod -R go-w "$STAGE/setup.app"
MADE_APP=1
mv "$STAGE/setup.app" "$APP"
DONE=1

echo "Caselle e app OAuth: apri $APP."
echo "Fatto. uid del servizio (il proxy lo ricava da solo): $(id -u _mailgw)"
echo "Esci e rientra nella sessione per rendere effettivo il gruppo mailgwclients."
