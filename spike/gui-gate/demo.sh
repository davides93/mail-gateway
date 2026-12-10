#!/bin/sh
# Prova completa col Touch ID, senza installare nulla e senza posta.
# Uso: SIGN_ID=... [PYTHON=../../.venv/bin/python] ./demo.sh
set -eu
cd "$(dirname "$0")"
HERE=$PWD
PYTHON=${PYTHON:-$HERE/../../.venv/bin/python}
WORK=$(mktemp -d /tmp/mailgw-demo.XXXXXX)
./build-app.sh demo "$WORK/Demo.app"
PYTHONDONTWRITEBYTECODE=1 "$PYTHON" gate/demo_server.py "$WORK" &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
open -n "$WORK/Demo.app" --args --socket "$WORK/gate.sock"
until [ -f "$WORK/keys.json" ]; do kill -0 $SERVER; sleep 1; done
"$PYTHON" gate/demo_request.py "$WORK"
printf 'Fatto. Chiudi l\047app demo e premi Invio qui. '
read -r _
