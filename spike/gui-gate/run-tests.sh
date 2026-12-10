#!/bin/sh
# Test del gate. Nessuna finestra di autenticazione, nessuna chiave salvata.
# PYTHON >= 3.10 per eseguire anche i test col MailService vero.
set -eu
cd "$(dirname "$0")"
mkdir -p build
xcrun swiftc -parse-as-library -target arm64-apple-macos14.0 \
  app/Approval.swift app/Keys.swift app/Request.swift app/Client.swift tests/sigtool.swift -o build/sigtool
SIGTOOL="$PWD/build/sigtool" PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-/usr/bin/python3}" -m unittest -v tests/test_gate.py
