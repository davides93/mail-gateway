#!/bin/bash
# Elenco con hash di tutto ciò che l'installazione copierà. Non richiede privilegi.
# Generarlo dopo la verifica di sicurezza; l'hash dell'elenco va passato a install.sh.
set -euo pipefail
cd -- "${1:-$(dirname "$0")/..}"
[ -z "$(find src/mailgw -name '*[[:space:]]*')" ] || { echo "nome di file non ammesso in src/mailgw" >&2; exit 1; }
{ find src/mailgw -type f ! -path '*/__pycache__/*'   # tutti i file, non solo .py
  printf '%s\n' deploy/launch.py deploy/it.mailgw.plist deploy/setup-ui.sh deploy/setup-app.applescript deploy/register-key.sh
} | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f" || exit 1; done
