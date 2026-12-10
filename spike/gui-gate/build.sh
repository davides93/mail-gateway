#!/bin/sh
# .pkg da una sorgente verificata. Due modi:
#   TREE=<hash albero>    la cartella in cui sta questo script è una copia di root (vedi README)
#   COMMIT=<hash commit>  estrae il commit dal repository (sviluppo e test)
# Uso: SIGN_ID=... TREE=<40 hex> [PROFILE=...] ./build.sh
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"
: "${SIGN_ID:?imposta SIGN_ID (security find-identity -v -p codesigning)}"
umask 022
HERE=$(pwd -P)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
if [ -n "${TREE:-}" ]; then
  TOP=$(cd ../.. && pwd -P)
  [ -z "$(find "$TOP" \( ! -user root -o -perm -020 -o -perm -002 \) -print)" ] ||
    { echo "la sorgente non è di root o è scrivibile da altri: segui il README" >&2; exit 1; }
  "$HERE/verify-source.sh" "$TOP" "$TREE"
  LABEL=$(printf '%.7s' "$TREE")
else
  : "${COMMIT:?imposta TREE (copia fidata) o COMMIT}"
  TOP="$WORK/src"
  mkdir "$TOP"
  "$HERE/export-commit.sh" "$(git -C "$HERE" rev-parse --show-toplevel)" "$COMMIT" "$TOP"
  LABEL=$(printf '%.7s' "$COMMIT")
fi
SRC="$TOP/spike/gui-gate"
OUT=$(mktemp -d /tmp/mailgw-out.XXXXXX)
mkdir -p "$WORK/root/Applications" "$WORK/root/Library/LaunchDaemons"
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
PKG="$OUT/MailGatewayGateSpike-$LABEL-unsigned.pkg"
COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --component-plist "$WORK/component.plist" --scripts "$SRC/pkg/scripts" \
  --identifier it.mailgw.spike.gate --version 0.0.2 --install-location / --ownership recommended "$WORK/draft.pkg"
# pkgbuild chiede di riscrivere i permessi delle cartelle esistenti (/Applications è root:admin): lo spegniamo.
pkgutil --expand "$WORK/draft.pkg" "$WORK/flat"
sed -i '' 's/overwrite-permissions="true"/overwrite-permissions="false"/' "$WORK/flat/PackageInfo"
grep -q 'overwrite-permissions="false"' "$WORK/flat/PackageInfo"
pkgutil --flatten "$WORK/flat" "$PKG"
echo "sorgente: ${TREE:+albero $TREE}${COMMIT:+commit $COMMIT}"
echo "pkg:    $PKG"
echo "sha256: $(shasum -a 256 "$PKG" | cut -d' ' -f1)"
