#!/bin/bash
# Inserisce UN segreto per il servizio. Il valore si digita al prompt (nascosto): mai come argomento.
#   sudo /var/root/mailgw-deploy/set-secret.sh NOME   (macOS)
#   sudo /root/mailgw-deploy/set-secret.sh NOME       (Linux)
# Crea (o sostituisce) "$DIR/NOME": proprietario _mailgw, modo 0400.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
OS=$(uname -s)
if [ "$OS" = "Linux" ]; then
  stat_uid() { stat -c '%u' "$1"; }
  stat_owner_mode() { stat -c '%U %a' "$1"; }
  DIR="/opt/mailgw/secrets"
else
  stat_uid() { stat -f '%u' "$1"; }
  stat_owner_mode() { stat -f '%Su %Lp' "$1"; }
  DIR="/Library/Application Support/mailgw/secrets"
fi
[ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
[ "$(stat_uid "$0")" = 0 ] && [ "$(stat_uid "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
[ $# -eq 1 ] && [[ "$1" =~ ^[a-z0-9_-]{1,32}$ ]] || { echo "uso: set-secret.sh NOME (a-z 0-9 _ -, max 32)" >&2; exit 2; }
[ -d "$DIR" ] && [ ! -L "$DIR" ] && [ "$(stat_owner_mode "$DIR")" = "_mailgw 700" ] \
  || { echo "cartella dei segreti non conforme: $DIR" >&2; exit 1; }
[ -t 0 ] || { echo "serve un terminale: il valore si digita, non si passa in pipe" >&2; exit 1; }
umask 077
IFS= read -r -s -p "Valore per $1 (non verrà mostrato): " VALUE; echo
[ -n "$VALUE" ] || { echo "valore vuoto" >&2; exit 1; }
# R12: il file si prepara in area di root (non scrivibile da _mailgw), poi si sposta con un rename.
STAGE="$(dirname "$0")"
TMP=$(mktemp "$STAGE/.tmp-secret.XXXXXX")
trap 'rm -f "$TMP"' EXIT
printf '%s' "$VALUE" > "$TMP"; unset VALUE
chown _mailgw:_mailgw "$TMP"; chmod 0400 "$TMP"
[ ! -d "$DIR/$1" ] || { echo "esiste una cartella chiamata $1 in $DIR: abort" >&2; exit 1; }
mv -f "$TMP" "$DIR/$1"
echo "OK: $1 salvato ($(stat_owner_mode "$DIR/$1"))."
