#!/bin/bash
# Elenco con hash di tutto ciò che l'installazione copierà. Non richiede privilegi.
# Generato dopo la review; l'hash dell'elenco va passato a install.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
{ find src/mailgw -type f ! -path '*/__pycache__/*'   # tutti i file, non solo .py
  printf '%s\n' deploy/launch.py deploy/it.mailgw.plist
} | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done
