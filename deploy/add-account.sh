#!/bin/bash
# Aggiunge o aggiorna UN account Gmail/Outlook in config.json e riavvia il servizio.
#   sudo /var/root/mailgw-deploy/add-account.sh gmail   NOME INDIRIZZO
#   sudo /var/root/mailgw-deploy/add-account.sh outlook NOME INDIRIZZO TENANT
# Segreti attesi (prima, con set-secret.sh): NOME-id, NOME-refresh e, per Gmail, NOME-secret
# (per Outlook NOME-secret è facoltativo). Nessun segreto passa di qui: solo i NOMI dei file.
# Prova senza privilegi: MAILGW_TEST_ROOT=/cartella/temporanea (solo se non si è root).
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
OS=$(uname -s)
if [ "$OS" = "Linux" ]; then
  stat_uid() { stat -c '%u' "$1"; }
  stat_owner_mode() { stat -c '%U %a' "$1"; }
  ROOT_GROUP="root"
else
  stat_uid() { stat -f '%u' "$1"; }
  stat_owner_mode() { stat -f '%Su %Lp' "$1"; }
  ROOT_GROUP="wheel"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -n "${MAILGW_TEST_ROOT:-}" ]; then
  [ "$(id -u)" -ne 0 ] || { echo "MAILGW_TEST_ROOT è solo per prove senza root" >&2; exit 1; }
  BASE="$MAILGW_TEST_ROOT"; CFG="$BASE/etc/config.json"; SECRETS="$BASE/secrets"; TEST=1; PY="${MAILGW_TEST_PY:-python3}"
else
  [ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
  [ "$(stat_uid "$0")" = 0 ] && [ "$(stat_uid "$(dirname "$0")")" = 0 ] \
    || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
  [ -f "$HERE/commit-config.sh" ] && [ ! -L "$HERE/commit-config.sh" ] && [ "$(stat_uid "$HERE/commit-config.sh")" = 0 ] \
    || { echo "commit-config.sh mancante o non verificato in $HERE (deploy/README.md)" >&2; exit 1; }
  if [ "$OS" = "Linux" ]; then
    BASE="/opt/mailgw"; CFG="/etc/mailgw/config.json"; SECRETS="$BASE/secrets"; PY="/usr/bin/python3"
  else
    BASE="/Library/Application Support/mailgw"; CFG="$BASE/etc/config.json"; SECRETS="$BASE/secrets"; PY="$BASE/python/bin/python3"
  fi
  TEST=0
fi
KIND="${1:-}"; NAME="${2:-}"; ADDR="${3:-}"; TENANT="${4:-}"
case "$KIND" in
  gmail)   [ $# -eq 3 ] || { echo "uso: add-account.sh gmail NOME INDIRIZZO" >&2; exit 2; } ;;
  outlook) [ $# -eq 4 ] || { echo "uso: add-account.sh outlook NOME INDIRIZZO TENANT" >&2; exit 2; } ;;
  *) echo "tipo: gmail oppure outlook" >&2; exit 2 ;;
esac
[[ "$NAME" =~ ^[a-z0-9_-]{1,28}$ ]] || { echo "NOME non valido (a-z 0-9 _ -, max 28)" >&2; exit 2; }
[[ "$ADDR" =~ ^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}$ ]] \
  || { echo "indirizzo non valido" >&2; exit 2; }
if [ "$KIND" = outlook ]; then
  [[ "$TENANT" =~ ^([A-Za-z0-9.-]{1,64}|[0-9a-fA-F-]{36})$ ]] || { echo "tenant non valido" >&2; exit 2; }
fi
[ -f "$CFG" ] && [ ! -L "$CFG" ] || { echo "config.json mancante o non regolare" >&2; exit 1; }
if [ "$TEST" = 0 ]; then
  [ "$(stat_owner_mode "$CFG")" = "root 644" ] || { echo "config.json non è root 0644" >&2; exit 1; }
  [ "$(stat_owner_mode "$SECRETS")" = "_mailgw 700" ] || { echo "cartella segreti non conforme" >&2; exit 1; }
fi
need() { [ -f "$SECRETS/$1" ] || { echo "manca il segreto $1: usa prima set-secret.sh $1" >&2; exit 1; }; }
need "$NAME-id"; need "$NAME-refresh"
[ "$KIND" = outlook ] || need "$NAME-secret"

# Copia di lavoro: si valida PRIMA di toccare il file vero.
ETC_DIR=$(dirname "$CFG")
WORK=$(mktemp "$ETC_DIR/.config.XXXXXX"); trap 'rm -f "$WORK"' EXIT
"$PY" -I -B - "$CFG" "$WORK" "$KIND" "$NAME" "$ADDR" "$TENANT" "$SECRETS" <<'PYEOF'
import json, os, sys
src, dst, kind, name, addr, tenant, secrets = sys.argv[1:8]
with open(src, encoding="utf-8") as fh:
    cfg = json.load(fh)
accounts = cfg.setdefault("accounts", {})
item = {"type": kind, "address": addr, "client_id_name": f"{name}-id",
        "refresh_token_name": f"{name}-refresh"}
if kind == "gmail" or os.path.exists(os.path.join(secrets, f"{name}-secret")):
    item["client_secret_name"] = f"{name}-secret"
if kind == "outlook":
    item["tenant"] = tenant
item.update({k: v for k, v in accounts.get(name, {}).items() if k in ("description", "default")})
accounts[name] = item
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2, sort_keys=True); fh.write("\n")
PYEOF
if [ "$TEST" = 1 ]; then
  "$HERE/commit-config.sh" --test --verify-account "$NAME" "$BASE" "$WORK" "$CFG" "$PY"
else
  "$HERE/commit-config.sh" --verify-account "$NAME" "$BASE" "$WORK" "$CFG" "$PY"
fi
trap - EXIT
echo "config.json aggiornato (copia precedente: config.json.prev)."
[ "$TEST" = 0 ] || { echo "TEST: nessun riavvio."; exit 0; }

SOCK=$("$PY" -I -B -c 'import json,sys;print(json.load(open(sys.argv[1]))["socket_path"])' "$CFG")
if [ "$OS" = "Linux" ]; then
  service_running() { systemctl is-active --quiet mailgw.service; }
  service_restart() { systemctl restart mailgw.service; }
else
  service_running() { grep -q "state = running" < <(launchctl print system/it.mailgw 2>/dev/null); }
  service_restart() { launchctl kickstart -k system/it.mailgw; }
fi
up() {
  for _ in $(seq 1 20); do
    sleep 0.5
    if [ -S "$SOCK" ] && service_running; then
      return 0
    fi
  done
  return 1
}
if service_restart && up; then
  echo "OK: account $NAME attivo, servizio in esecuzione. Verifica con tools/live_check.py."; exit 0
fi
echo "ERRORE: il servizio non è ripartito: ripristino la configurazione precedente." >&2
BACK=$(mktemp "$ETC_DIR/.config.XXXXXX")
if ! { cp -p "$CFG.prev" "$BACK" && chmod 0644 "$BACK" && chown "root:$ROOT_GROUP" "$BACK" && mv -f "$BACK" "$CFG"; }; then
  rm -f "$BACK"
  echo "RIPRISTINO FALLITO: controlla a mano $CFG e $CFG.prev" >&2
  exit 1
fi
if service_restart && up; then
  echo "Configurazione precedente ripristinata e servizio attivo." >&2
else
  echo "RIPRISTINO FALLITO: servizio non attivo, controlla a mano." >&2
fi
exit 1
