#!/bin/bash
# Prima installazione headless su Linux (systemd, utente isolato _mailgw, segreti 0400).
#
#   sudo ./install-linux.sh --esegui PROGETTO MANIFEST_SHA256 UID_CLIENT
#
# PROGETTO        cartella mail-gateway
# MANIFEST_SHA256 `bash deploy/manifest.sh | sha256sum` annotato alla review
# UID_CLIENT      uid dell'utente dei bot (id -u)
#
# Eseguire una COPIA di questo script letta e conservata in una cartella di root:
# l'originale è modificabile da chi ha il tuo utente.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

[ "${1:-}" = "--esegui" ] && [ $# -eq 4 ] || { sed -n '2,11p' "$0"; exit 2; }
SRC=$2 MANIFEST_SHA=$3 CLIENT_UID=$4
[ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
# Contro le sviste (il vero controllo è lo SHA-256 sulla copia): niente avvio dal progetto.
[ "$(stat -c '%u' "$0")" = 0 ] && [ "$(stat -c '%u' "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README-linux.md)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/manifest.sh" ] && [ ! -L "$HERE/manifest.sh" ] && [ "$(stat -c '%u' "$HERE/manifest.sh")" = 0 ] \
  || { echo "manifest.sh mancante o non verificato in $HERE (deploy/README-linux.md)" >&2; exit 1; }
[[ "$CLIENT_UID" =~ ^[0-9]+$ ]] || { echo "uid non valido" >&2; exit 1; }
CLIENT_USER=$(id -un "$CLIENT_UID")

BASE=/opt/mailgw
ETC=/etc/mailgw
RUN=/run/mailgw
UNIT=/etc/systemd/system/mailgw.service
PY=/usr/bin/python3

[ -x "$PY" ] || { echo "interprete Python mancante: $PY" >&2; exit 1; }
PY_REAL=$(readlink -f "$PY")
[ "$(stat -c '%u' "$PY_REAL")" = 0 ] || { echo "interprete Python non di proprietà di root: $PY_REAL" >&2; exit 1; }

# Prima installazione soltanto: nessuna sovrascrittura silenziosa.
for p in "$BASE" "$ETC" "$RUN" "$UNIT"; do
  [ ! -e "$p" ] && [ ! -L "$p" ] || { echo "esiste già: $p (rimozione: deploy/README-linux.md)" >&2; exit 1; }
done
# Utenti o gruppi preesistenti non vengono riusati: attributi e membri sono ignoti.
for g in _mailgw mailgwclients; do
  ! getent group "$g" >/dev/null 2>&1 || { echo "il gruppo $g esiste già" >&2; exit 1; }
done
! getent passwd _mailgw >/dev/null 2>&1 || { echo "l'utente _mailgw esiste già" >&2; exit 1; }

# 1. Copia in un'area di root e SOLO DOPO verifica (evita modifiche tra verifica e uso).
STAGE=$(mktemp -d /root/mailgw-stage.XXXXXX)
# Se qualcosa fallisce si rimuove solo ciò che QUESTA esecuzione ha creato.
DONE=0 MADE_USER=0 MADE_GROUPS="" MADE_FILES=0
finish() {
  set +e
  if [ "$DONE" != 1 ]; then
    echo "installazione fallita: ripristino" >&2
    if [ "$MADE_FILES" = 1 ]; then
      systemctl disable --now mailgw.service 2>/dev/null || true
      rm -f "$UNIT"
      systemctl daemon-reload 2>/dev/null || true
      rm -rf "$BASE" "$ETC" "$RUN"
    fi
    [ "$MADE_USER" = 1 ] && userdel _mailgw 2>/dev/null
    for g in $MADE_GROUPS; do groupdel "$g" 2>/dev/null; done
  fi
  rm -rf "$STAGE"
}
trap finish EXIT

mkdir -p "$STAGE/src" "$STAGE/deploy"
cp -R -P "$SRC/src/mailgw" "$STAGE/src/"
cp -R -P "$SRC/deploy/." "$STAGE/deploy/"
[ -z "$(find "$STAGE" -type l)" ] || { echo "link simbolici non ammessi" >&2; exit 1; }
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
# Calcolo del manifest con la copia di root verificata di manifest.sh (mai quella del progetto).
got=$("$HERE/manifest.sh" "$STAGE" | sha256sum | cut -d' ' -f1)
[ "$got" = "$MANIFEST_SHA" ] || { echo "il codice non coincide con quello revisionato" >&2; exit 1; }

# 2. Utente di servizio e gruppo dei client.
groupadd --system _mailgw
MADE_GROUPS="_mailgw"
groupadd --system mailgwclients
MADE_GROUPS="$MADE_GROUPS mailgwclients"
CLIENT_GID=$(getent group mailgwclients | cut -d: -f3)
NOLOGIN=/usr/sbin/nologin
[ -x "$NOLOGIN" ] || NOLOGIN=/bin/false
useradd --system --gid _mailgw --home-dir /nonexistent --no-create-home --shell "$NOLOGIN" _mailgw
MADE_USER=1
usermod -aG mailgwclients _mailgw
usermod -aG mailgwclients "$CLIENT_USER"

# 3. Codice di root e verifica runtime Python >= 3.12.
MADE_FILES=1
install -d -o root -g root -m 0755 "$BASE" "$BASE/app" "$ETC"
cp -R "$STAGE/src/mailgw" "$BASE/app/"
cp "$STAGE/deploy/launch.py" "$BASE/app/"
chown -R root:root "$BASE"
chmod -R go-w "$BASE"
sudo -u _mailgw "$PY" -I -B -c 'import sys,ssl,imaplib,ctypes; sys.exit(sys.version_info < (3,12))'

# 4. Segreti e stato (caselle, modi degli strumenti): solo _mailgw (0700).
install -d -o _mailgw -g _mailgw -m 0700 "$BASE/secrets" "$BASE/state"

# 5. Configurazione senza account e servizio systemd.
cat > "$ETC/config.json" <<JSON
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
chown root:root "$ETC/config.json"
chmod 0644 "$ETC/config.json"

install -o root -g root -m 0644 "$STAGE/deploy/mailgw.service" "$UNIT"
systemctl daemon-reload
systemctl enable --now mailgw.service
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$RUN/mailgw.sock" ] && break; sleep 1; done
[ -S "$RUN/mailgw.sock" ] || {
  echo "il servizio non parte" >&2
  journalctl -u mailgw.service -n 20 --no-pager >&2 2>/dev/null || true
  exit 1
}
DONE=1

echo "Prossimo passo: configura segreti e account con set-secret.sh e add-account.sh (deploy/README-linux.md)."
echo "Fatto. uid del servizio (il proxy lo ricava da solo): $(id -u _mailgw)"
echo "Esci e rientra nella sessione per rendere effettivo il gruppo mailgwclients."
