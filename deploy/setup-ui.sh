#!/bin/bash
# Apre la pagina «Configura Mail Gateway» (provider, login OAuth, scelta degli strumenti).
# Lo avvia la mini-app «Configura Mail Gateway» con la richiesta amministratore;
# la pagina gira come _mailgw, MAI come root, ed è raggiungibile solo da questo Mac (127.0.0.1).
# Copia di root installata in /Library/Application Support/mailgw/app/ (verificata dal manifest).
# L'indirizzo contiene un gettone monouso: viaggia solo su pipe, mai in un file o negli argomenti
# di un processo (che qualunque utente può elencare con `ps`).
# Prova senza privilegi: MAILGW_TEST_ROOT=/cartella MAILGW_TEST_PY=... MAILGW_TEST_OPEN=...
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [ -n "${MAILGW_TEST_ROOT:-}" ]; then
  [ "$(id -u)" -ne 0 ] || { echo "MAILGW_TEST_ROOT è solo per prove senza root" >&2; exit 1; }
  BASE="$MAILGW_TEST_ROOT"; TEST=1; PY="${MAILGW_TEST_PY:-python3}"
  OPENER=("${MAILGW_TEST_OPEN:?}"); AS_SERVICE=(); ERRLOG="$BASE/setup.log"
else
  [ "$(id -u)" -eq 0 ] || { echo "serve l'autorizzazione di amministratore" >&2; exit 1; }
  [ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
    || { echo "script non di root: rifiutato" >&2; exit 1; }
  BASE="/Library/Application Support/mailgw"; TEST=0; PY="$BASE/python/bin/python3"
  AS_SERVICE=(sudo -u _mailgw); ERRLOG=/var/log/mailgw.log
  CLIENT_UID=$(stat -f '%u' /dev/console)          # l'utente seduto davanti al Mac
  [[ "$CLIENT_UID" =~ ^[0-9]+$ ]] && [ "$CLIENT_UID" -ne 0 ] || { echo "nessun utente in sessione" >&2; exit 1; }
  # `open location` letto da stdin, nella sessione grafica e con l'uid dell'utente (non root).
  OPENER=(launchctl asuser "$CLIENT_UID" sudo -u "#$CLIENT_UID" /usr/bin/osascript -)
fi
STATE="$BASE/state"; CFG="$BASE/etc/config.json"
[ -d "$STATE" ] && [ ! -L "$STATE" ] || { echo "manca $STATE: esegui prima upgrade.sh" >&2; exit 1; }
[ -f "$CFG" ] && [ ! -L "$CFG" ] || { echo "config.json mancante" >&2; exit 1; }
if [ "$TEST" = 0 ]; then
  [ "$(stat -f '%Su %Lp' "$CFG")" = "root 644" ] || { echo "config.json non è root 0644" >&2; exit 1; }
  # Una pagina rimasta aperta (scheda chiusa per sbaglio) si sostituisce con una nuova.
  pkill -u _mailgw -f 'import setup_ui' 2>/dev/null || true
fi

LOG_OFFSET=$(wc -c < "$ERRLOG" 2>/dev/null | tr -d '[:space:]' || true)
LOG_OFFSET=${LOG_OFFSET:-0}
exec 3< <(
  cd /
  exec ${AS_SERVICE[@]+"${AS_SERVICE[@]}"} "$PY" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
from mailgw import setup_ui
sys.exit(setup_ui.main(sys.argv[2:]))' "$BASE/app" --config "$CFG" </dev/null 2>>"$ERRLOG"
)
URL=""
IFS= read -r -t 15 URL <&3 || true
exec 3<&-
if [[ ! "$URL" =~ ^http://127\.0\.0\.1:[0-9]{4,5}/\?token=[A-Za-z0-9_-]{20,}$ ]]; then
  SUMMARY=""
  if [ -r "$ERRLOG" ]; then
    SUMMARY=$(
      tail -c +"$((LOG_OFFSET + 1))" "$ERRLOG" 2>/dev/null \
        | sed -E \
          -e 's#https?://[^[:space:]"'\'']+#[url]#g' \
          -e 's#[Tt][Oo][Kk][Ee][Nn][[:space:]]*[:=][[:space:]]*[^[:space:]&,"'\'']+#token=[rimosso]#g' \
          -e 's#[Cc][Oo][Dd][Ee][[:space:]]*[:=][[:space:]]*[^[:space:]&,"'\'']+#code=[rimosso]#g' \
          -e 's#[Ss][Ee][Cc][Rr][Ee][Tt][[:space:]]*[:=][[:space:]]*[^[:space:]&,"'\'']+#secret=[rimosso]#g' \
          -e 's#[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd][[:space:]]*[:=][[:space:]]*[^[:space:]&,"'\'']+#password=[rimosso]#g' \
        | grep -v '^[[:space:]]*$' \
        | tail -n 5 || true
    )
  fi
  echo "la pagina non è partita" >&2
  if [ -n "$SUMMARY" ]; then
    printf 'dettaglio avvio:\n%s\n' "$SUMMARY" >&2
  fi
  echo "per il log completo esegui: sudo tail -n 50 $ERRLOG" >&2
  exit 1
fi
printf 'open location "%s"\n' "$URL" | "${OPENER[@]}" >/dev/null
echo "Pagina aperta nel browser. Si chiude da sola dopo 5 minuti di inattività."
