#!/bin/bash
# Sceglie quali dei 9 strumenti sono attivi (campo "enabled_tools" di config.json) e li applica
# subito al servizio con SIGHUP (senza riavvio, senza toccare account e segreti).
#   sudo /var/root/mailgw-deploy/set-tools.sh show
#   sudo /var/root/mailgw-deploy/set-tools.sh all
#   sudo /var/root/mailgw-deploy/set-tools.sh set list_accounts,search_messages,read_message,read_messages
#   sudo /var/root/mailgw-deploy/set-tools.sh set none          # tutto spento
# Strumenti: list_accounts list_folders search_messages read_message read_messages read_thread list_attachments save_attachment create_draft
# Prova senza privilegi: MAILGW_TEST_ROOT=/cartella/temporanea (solo se non si è root).
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
OS=$(uname -s)
if [ "$OS" = "Linux" ]; then
  stat_uid() { stat -c '%u' "$1"; }
  stat_owner_mode() { stat -c '%U %a' "$1"; }
else
  stat_uid() { stat -f '%u' "$1"; }
  stat_owner_mode() { stat -f '%Su %Lp' "$1"; }
fi
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -n "${MAILGW_TEST_ROOT:-}" ]; then
  [ "$(id -u)" -ne 0 ] || { echo "MAILGW_TEST_ROOT è solo per prove senza root" >&2; exit 1; }
  BASE="$MAILGW_TEST_ROOT"; CFG="$BASE/etc/config.json"; TEST=1; PY="${MAILGW_TEST_PY:-python3}"
else
  [ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
  [ "$(stat_uid "$0")" = 0 ] && [ "$(stat_uid "$(dirname "$0")")" = 0 ] \
    || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
  [ -f "$HERE/commit-config.sh" ] && [ ! -L "$HERE/commit-config.sh" ] && [ "$(stat_uid "$HERE/commit-config.sh")" = 0 ] \
    || { echo "commit-config.sh mancante o non verificato in $HERE (deploy/README.md)" >&2; exit 1; }
  if [ "$OS" = "Linux" ]; then
    BASE="/opt/mailgw"; CFG="/etc/mailgw/config.json"; PY="/usr/bin/python3"
  else
    BASE="/Library/Application Support/mailgw"; CFG="$BASE/etc/config.json"; PY="$BASE/python/bin/python3"
  fi
  TEST=0
fi
ALL="list_accounts list_folders search_messages read_message read_messages read_thread list_attachments save_attachment create_draft"
CMD="${1:-}"; LIST=""
case "$CMD" in
  show|all) [ $# -eq 1 ] || { echo "uso: set-tools.sh show|all|set ELENCO" >&2; exit 2; } ;;
  set) [ $# -eq 2 ] || { echo "uso: set-tools.sh set nome1,nome2|none" >&2; exit 2; }
       LIST="$2"
       [[ "$LIST" =~ ^[a-z_,]{1,200}$ ]] || { echo "elenco non valido" >&2; exit 2; }
       if [ "$LIST" != none ]; then
         IFS=, read -r -a ITEMS <<< "$LIST"
         for t in "${ITEMS[@]}"; do
           case " $ALL " in *" $t "*) ;; *) echo "strumento sconosciuto: $t" >&2; exit 2 ;; esac
         done
       fi ;;
  *) echo "uso: set-tools.sh show|all|set ELENCO" >&2; exit 2 ;;
esac
[ -f "$CFG" ] && [ ! -L "$CFG" ] || { echo "config.json mancante o non regolare" >&2; exit 1; }
if [ "$TEST" = 0 ]; then
  [ "$(stat_owner_mode "$CFG")" = "root 644" ] || { echo "config.json non è root 0644" >&2; exit 1; }
fi
if [ "$CMD" = show ]; then
  "$PY" -I -B -c '
import json, sys
t = json.load(open(sys.argv[1], encoding="utf-8")).get("enabled_tools")
print("attivi: " + (", ".join(t) if t is not None else "tutti (default)") if t != [] else "attivi: nessuno")' "$CFG"
  exit 0
fi
WORK=$(mktemp "$(dirname "$CFG")/.config.XXXXXX"); trap 'rm -f "$WORK"' EXIT
"$PY" -I -B - "$CFG" "$WORK" "$CMD" "$LIST" <<'PYEOF'
import json, sys
src, dst, cmd, lst = sys.argv[1:5]
cfg = json.load(open(src, encoding="utf-8"))
if cmd == "all":
    cfg.pop("enabled_tools", None)
else:
    cfg["enabled_tools"] = [] if lst == "none" else lst.split(",")
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2, sort_keys=True); fh.write("\n")
PYEOF
if [ "$TEST" = 1 ]; then
  "$HERE/commit-config.sh" --test "$BASE" "$WORK" "$CFG" "$PY"
else
  "$HERE/commit-config.sh" "$BASE" "$WORK" "$CFG" "$PY"
fi
trap - EXIT
echo "config.json aggiornato (copia precedente: config.json.prev)."
[ "$TEST" = 0 ] || { echo "TEST: nessun segnale."; exit 0; }
if [ "$OS" = "Linux" ]; then
  systemctl reload mailgw.service || { echo "ATTENZIONE: segnale non inviato: riavvia con systemctl restart mailgw.service" >&2; exit 1; }
else
  launchctl kill HUP system/it.mailgw || { echo "ATTENZIONE: segnale non inviato: riavvia con launchctl kickstart -k system/it.mailgw" >&2; exit 1; }
fi
echo "OK: SIGHUP inviato; gli strumenti si aggiornano alla richiesta successiva."
