#!/bin/sh
# .pkg da un commit preciso. Uso: SIGN_ID=... COMMIT=<hash> [PROFILE=...] ./build.sh
set -eu
cd "$(dirname "$0")"
: "${SIGN_ID:?imposta SIGN_ID (security find-identity -v -p codesigning)}"
: "${COMMIT:?imposta COMMIT (hash del commit da costruire)}"
umask 022
HERE=$PWD
REPO=$(git rev-parse --show-toplevel)
FULL=$(git -C "$REPO" rev-parse --verify "$COMMIT^{commit}")
OUT="$HERE/build"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
git -C "$REPO" archive "$FULL" spike/gui-gate src | tar -x -C "$WORK"
SRC="$WORK/spike/gui-gate"
rm -rf "$OUT"
mkdir -p "$OUT" "$WORK/root/Applications" "$WORK/root/Library/LaunchDaemons"
ROOT="$WORK/root"
SUPPORT="$ROOT/Library/Application Support/mailgw-spike"
mkdir -p "$SUPPORT/bin" "$SUPPORT/gate" "$SUPPORT/etc"
"$SRC/build-app.sh" prod "$ROOT/Applications/MailGatewayGateSpike.app"
cp "$SRC/pkg/it.mailgw.spike.gate.plist" "$ROOT/Library/LaunchDaemons/"
cp "$SRC/gate/gate.py" "$SRC/gate/verify.py" "$SRC/gate/register_key.py" "$SUPPORT/gate/"
cp "$SRC/pkg/register-key" "$SRC/pkg/uninstall" "$SRC/pkg/probe.sh" "$SUPPORT/bin/"
chmod -R u=rwX,go=rX "$ROOT"
chmod 755 "$SUPPORT/bin/register-key" "$SUPPORT/bin/uninstall" "$SUPPORT/bin/probe.sh"
# Senza questo, Installer può "rilocare" l'app su una copia con lo stesso identificativo.
pkgbuild --analyze --root "$ROOT" "$WORK/component.plist" >/dev/null
/usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" "$WORK/component.plist"
PKG="$OUT/MailGatewayGateSpike-$(git -C "$REPO" rev-parse --short "$FULL")-unsigned.pkg"
COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --component-plist "$WORK/component.plist" --scripts "$SRC/pkg/scripts" \
  --identifier it.mailgw.spike.gate --version 0.0.2 --install-location / --ownership recommended "$WORK/draft.pkg"
# pkgbuild chiede di riscrivere i permessi delle cartelle esistenti (/Applications è root:admin): lo spegniamo.
pkgutil --expand "$WORK/draft.pkg" "$WORK/flat"
sed -i '' 's/overwrite-permissions="true"/overwrite-permissions="false"/' "$WORK/flat/PackageInfo"
grep -q 'overwrite-permissions="false"' "$WORK/flat/PackageInfo"
pkgutil --flatten "$WORK/flat" "$PKG"
echo "commit: $FULL"
echo "pkg:    $PKG"
echo "sha256: $(shasum -a 256 "$PKG" | cut -d' ' -f1)"
