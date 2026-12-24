#!/bin/sh
# Controlla stile, formattazione e avvisi del compilatore Swift (macOS, solo strumenti Xcode CLT).
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

HERE=$(cd "$(dirname "$0")" && pwd -P)
TOP=$(dirname "$HERE")
CONFIG="$TOP/.swift-format"

SWIFT_FORMAT=$(xcrun -f swift-format 2>/dev/null) || {
  echo "xcrun swift-format non disponibile (richiede macOS con Xcode Command Line Tools)" >&2
  exit 1
}
xcrun -f swiftc >/dev/null 2>&1 || {
  echo "xcrun swiftc non disponibile (richiede macOS con Xcode Command Line Tools)" >&2
  exit 1
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

"$SWIFT_FORMAT" lint --strict --recursive --configuration "$CONFIG" \
  "$HERE/Sources" "$HERE/tests" "$HERE/profile"

FORMAT_FAILED=0
find "$HERE/Sources" "$HERE/tests" "$HERE/profile" -type f -name '*.swift' | LC_ALL=C sort > "$TMP/files.txt"
while IFS= read -r file; do
  "$SWIFT_FORMAT" format --configuration "$CONFIG" "$file" > "$TMP/formatted.swift"
  if ! diff -u -L "$file" -L "$file (swift-format)" "$file" "$TMP/formatted.swift"; then
    FORMAT_FAILED=1
  fi
done < "$TMP/files.txt"
if [ "$FORMAT_FAILED" -ne 0 ]; then
  echo "Formattazione Swift non allineata: esegui xcrun swift-format format --in-place --recursive --configuration .swift-format app/Sources app/tests app/profile" >&2
  exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
  arm64|x86_64) ;;
  *) echo "architettura non supportata: $ARCH" >&2; exit 1 ;;
esac

xcrun swiftc -typecheck -warnings-as-errors -module-cache-path "$TMP/modules" \
  -parse-as-library -target "${ARCH}-apple-macos14.0" "$HERE"/Sources/*.swift

xcrun swiftc -typecheck -warnings-as-errors -module-cache-path "$TMP/modules" \
  -parse-as-library \
  "$HERE/Sources/Messages.swift" \
  "$HERE/Sources/Request.swift" \
  "$HERE/Sources/Client.swift" \
  "$HERE/Sources/Service.swift" \
  "$HERE/Sources/Keys.swift" \
  "$HERE/Sources/Model.swift" \
  "$HERE/Sources/AdaptiveLayout.swift" \
  "$HERE/Sources/Accessibility.swift" \
  "$HERE/Sources/Views.swift" \
  "$HERE/tests/apptool.swift"

xcrun swiftc -typecheck -warnings-as-errors -module-cache-path "$TMP/modules" \
  -parse-as-library \
  "$HERE/Sources/Messages.swift" \
  "$HERE/Sources/Request.swift" \
  "$HERE/Sources/Client.swift" \
  "$HERE/Sources/Service.swift" \
  "$HERE/tests/asynctool.swift"

xcrun swiftc -typecheck -warnings-as-errors -module-cache-path "$TMP/modules" \
  "$HERE/profile/main.swift"
