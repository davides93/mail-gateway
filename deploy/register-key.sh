#!/bin/bash
# Registra le chiavi pubbliche dell'app. Copia di root installata in
# /Library/Application Support/mailgw/app/ (verificata dal manifest). Una volta sola:
#   sudo '/Library/Application Support/mailgw/app/register-key.sh' BASE64_APPROVAZIONE BASE64_CANALE
set -euo pipefail
BASE="/Library/Application Support/mailgw"
# `-I` ignora PYTHONPATH e non aggiunge la cartella corrente: il codice si indica qui, per percorso.
exec /usr/bin/env -i "$BASE/python/bin/python3" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
from mailgw import register_key
sys.exit(register_key.main(["register-key", *sys.argv[2:]]))' "$BASE/app" "$@"
