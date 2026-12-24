#!/bin/bash
# Passo 2 (v2): prova i file segreti con un valore FINTO. Nessuna credenziale reale.
#   sudo ./test-secrets.sh setup | verify | cleanup
# Il test negativo gira come l'utente che ha lanciato sudo (quello dei bot): deve essere NEGATO.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
[ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
CLIENT=${SUDO_USER:?lancia con sudo da utente normale}
[ "$CLIENT" != root ] || { echo "SUDO_USER non valido" >&2; exit 1; }
BASE="/Library/Application Support/mailgw"
DIR="$BASE/secrets"; F="$DIR/test-finto"
[ -d "$DIR" ] && [ ! -L "$DIR" ] && [ "$(stat -f '%Su %Lp' "$DIR")" = "_mailgw 700" ] \
  || { echo "cartella dei segreti non conforme: $DIR" >&2; exit 1; }
PY="$BASE/python/bin/python3"
fail() { echo "FALLITO: $*" >&2; exit 1; }

case "${1:-}" in
setup)
  [ ! -e "$F" ] && [ ! -L "$F" ] || fail "test-finto esiste già (esegui cleanup)"
  # R12: il file si prepara in area di root (non scrivibile da _mailgw), poi si sposta con un rename.
  STAGE="$(dirname "$0")"
  TMP=$(mktemp "$STAGE/.tmp-test-finto.XXXXXX")
  trap 'rm -f "$TMP"' EXIT
  (umask 077; printf 'FINTO-%s' "$(uuidgen)" > "$TMP")
  chown _mailgw:_mailgw "$TMP"; chmod 0400 "$TMP"
  [ ! -d "$F" ] || fail "esiste una cartella chiamata test-finto in $DIR"
  mv -f "$TMP" "$F"
  echo "creato $F (finto)";;
verify)
  [ -f "$F" ] && [ ! -L "$F" ] || fail "manca test-finto (esegui setup)";;
cleanup)
  rm -f "$F"; echo "rimosso test-finto"; exit 0;;
*) sed -n '2,5p' "$0"; exit 2;;
esac

# Positivo: _mailgw legge con la STESSA funzione del servizio.
got=$(sudo -u _mailgw env -i "$PY" -I -B -c '
import sys; sys.path.insert(0, "'"$BASE"'/app")
from mailgw.config import file_secret
print(file_secret("'"$DIR"'", "test-finto")(), end="")')
[ "${got#FINTO-}" != "$got" ] || fail "_mailgw non legge il segreto"
echo "OK _mailgw legge il segreto"
# Negativi: l'utente dei bot non deve poter né leggere né elencare.
if sudo -u "$CLIENT" cat "$F" >/dev/null 2>&1; then fail "L'UTENTE DEI BOT LEGGE IL SEGRETO"; fi
echo "OK $CLIENT non può leggere il file"
if sudo -u "$CLIENT" ls "$DIR" >/dev/null 2>&1; then fail "L'UTENTE DEI BOT ELENCA LA CARTELLA"; fi
echo "OK $CLIENT non può elencare la cartella"
echo "Prova completata."
