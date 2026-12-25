#!/bin/bash
# Valida e sostituisce atomicamente config.json da un file temporaneo già preparato.
# Uso interno da add-account.sh, set-tools.sh e upgrade.sh:
#   commit-config.sh [--test] [--verify-account NOME] BASE WORK CFG PY
set -euo pipefail
export PATH="${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"

usage() {
  echo "uso: commit-config.sh [--test] [--verify-account NOME] BASE WORK CFG PY" >&2
  exit 2
}

TEST=0
VERIFY_ACCOUNT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --test)
      TEST=1
      shift
      ;;
    --verify-account)
      [ $# -ge 2 ] && [ -n "$2" ] || usage
      VERIFY_ACCOUNT="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "opzione sconosciuta: $1" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

[ $# -eq 4 ] || usage
BASE="$1"; WORK="$2"; CFG="$3"; PY="$4"

[ -f "$WORK" ] && [ ! -L "$WORK" ] || { echo "file temporaneo mancante o non regolare" >&2; exit 1; }
cleanup() { rm -f "$WORK"; }
trap cleanup EXIT

if [ "$TEST" = 1 ]; then
  [ "$(id -u)" -ne 0 ] || { echo "MAILGW_TEST_ROOT è solo per prove senza root" >&2; exit 1; }
else
  [ "$(id -u)" -eq 0 ] || { echo "serve root" >&2; exit 1; }
fi

[ -f "$CFG" ] && [ ! -L "$CFG" ] || { echo "config.json mancante o non regolare" >&2; exit 1; }

chmod 0644 "$WORK"
if [ "$TEST" = 0 ]; then
  if [ "$(uname -s)" = "Linux" ]; then ROOT_GROUP="root"; else ROOT_GROUP="wheel"; fi
  chown "root:$ROOT_GROUP" "$WORK"
  # Validazione con le stesse regole del servizio, come utente _mailgw.
  sudo -u _mailgw "$PY" -I -B - "$BASE/app" "$WORK" "$VERIFY_ACCOUNT" <<'PYEOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from mailgw import config
cfg = config.load(sys.argv[2])
account = sys.argv[3]
if account:
    with open(sys.argv[2], encoding="utf-8") as fh:
        raw = json.load(fh)
    item = raw["accounts"][account]
    assert account in cfg.accounts
    for key in ("client_id_name", "client_secret_name", "refresh_token_name"):
        if key in item:
            config.file_secret(raw["secrets_dir"], item[key])()
PYEOF
fi

cp -p "$CFG" "$CFG.prev"
mv -f "$WORK" "$CFG"
trap - EXIT
