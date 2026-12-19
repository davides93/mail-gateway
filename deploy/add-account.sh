#!/bin/bash
# Aggiunge o aggiorna UN account Gmail/Outlook in config.json e riavvia il servizio.
#   sudo /var/root/mailgw-deploy/add-account.sh gmail   NOME INDIRIZZO
#   sudo /var/root/mailgw-deploy/add-account.sh outlook NOME INDIRIZZO TENANT
# Segreti attesi (prima, con set-secret.sh): NOME-id, NOME-refresh e, per Gmail, NOME-secret
# (per Outlook NOME-secret è facoltativo). Nessun segreto passa di qui: solo i NOMI dei file.
# Prova senza privilegi: MAILGW_TEST_ROOT=/cartella/temporanea (solo se non si è root).
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [ -n "${MAILGW_TEST_ROOT:-}" ]; then
  [ "$(id -u)" -ne 0 ] || { echo "MAILGW_TEST_ROOT è solo per prove senza root" >&2; exit 1; }
  BASE="$MAILGW_TEST_ROOT"; TEST=1; PY="${MAILGW_TEST_PY:-python3}"
else
  [ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
  [ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
    || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
  BASE="/Library/Application Support/mailgw"; TEST=0; PY="$BASE/python/bin/python3"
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
CFG="$BASE/etc/config.json"; SECRETS="$BASE/secrets"
[ -f "$CFG" ] && [ ! -L "$CFG" ] || { echo "config.json mancante o non regolare" >&2; exit 1; }
if [ "$TEST" = 0 ]; then
  [ "$(stat -f '%Su %Lp' "$CFG")" = "root 644" ] || { echo "config.json non è root 0644" >&2; exit 1; }
  [ "$(stat -f '%Su %Lp' "$SECRETS")" = "_mailgw 700" ] || { echo "cartella segreti non conforme" >&2; exit 1; }
fi
need() { [ -f "$SECRETS/$1" ] || { echo "manca il segreto $1: usa prima set-secret.sh $1" >&2; exit 1; }; }
need "$NAME-id"; need "$NAME-refresh"
[ "$KIND" = outlook ] || need "$NAME-secret"

# Copia di lavoro: si valida PRIMA di toccare il file vero.
WORK=$(mktemp "$BASE/etc/.config.XXXXXX"); trap 'rm -f "$WORK"' EXIT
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
accounts[name] = item
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2, sort_keys=True); fh.write("\n")
PYEOF
chmod 0644 "$WORK"
if [ "$TEST" = 0 ]; then
  chown root:wheel "$WORK"
  # Validazione con le stesse regole del servizio, come utente _mailgw (legge davvero i segreti).
  sudo -u _mailgw "$PY" -I -B - "$BASE/app" "$WORK" "$NAME" <<'PYEOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from mailgw import config
cfg = config.load(sys.argv[2])
raw = json.load(open(sys.argv[2], encoding="utf-8"))
item = raw["accounts"][sys.argv[3]]
assert sys.argv[3] in cfg.accounts
for key in ("client_id_name", "client_secret_name", "refresh_token_name"):
    if key in item:
        config.file_secret(raw["secrets_dir"], item[key])()
PYEOF
fi
cp -p "$CFG" "$CFG.prev"
mv -f "$WORK" "$CFG"; trap - EXIT
echo "config.json aggiornato (copia precedente: config.json.prev)."
[ "$TEST" = 0 ] || { echo "TEST: nessun riavvio."; exit 0; }

SOCK=$("$PY" -I -B -c 'import json,sys;print(json.load(open(sys.argv[1]))["socket_path"])' "$CFG")
up() {
  for _ in $(seq 1 20); do
    sleep 0.5
    if [ -S "$SOCK" ] && grep -q "state = running" < <(launchctl print system/it.mailgw 2>/dev/null); then
      return 0
    fi
  done
  return 1
}
if launchctl kickstart -k system/it.mailgw && up; then
  echo "OK: account $NAME attivo, servizio in esecuzione. Verifica con tools/live_check.py."; exit 0
fi
echo "ERRORE: il servizio non è ripartito: ripristino la configurazione precedente." >&2
BACK=$(mktemp "$BASE/etc/.config.XXXXXX")
if ! { cp -p "$CFG.prev" "$BACK" && chmod 0644 "$BACK" && chown root:wheel "$BACK" && mv -f "$BACK" "$CFG"; }; then
  rm -f "$BACK"
  echo "RIPRISTINO FALLITO: controlla a mano $CFG e $CFG.prev" >&2
  exit 1
fi
if launchctl kickstart -k system/it.mailgw && up; then
  echo "Configurazione precedente ripristinata e servizio attivo." >&2
else
  echo "RIPRISTINO FALLITO: servizio non attivo, controlla a mano." >&2
fi
exit 1
