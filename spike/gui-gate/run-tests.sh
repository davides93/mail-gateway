#!/bin/sh
# Test del gate (dopo build.sh). Nessuna finestra di autenticazione.
set -eu
cd "$(dirname "$0")"
SIGTOOL="$PWD/build/sigtool" PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-/usr/bin/python3}" -m unittest -v tests/test_gate.py
