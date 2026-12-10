#!/bin/sh
# .pkg dell'app, SOLO da una sorgente che coincide con l'albero git indicato. Non installa nulla.
#   TREE=<40 hex> BUNDLE_ID=... ACCESS_GROUP=... TEAM_ID=... SIGN_ID=... [PROFILE=...] app/build-pkg.sh
# La verifica dell'albero fatta a mano (README) viene PRIMA di eseguire questo file; quella qui sotto
# è un secondo controllo, non la sostituisce.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
HERE=$(cd "$(dirname "$0")" && pwd -P)
TOP=$(dirname "$HERE")
: "${TREE:?imposta TREE: l'hash dell'albero annotato fuori dal Mac}"
: "${BUNDLE_ID:?imposta BUNDLE_ID}" "${ACCESS_GROUP:?imposta ACCESS_GROUP}" "${TEAM_ID:?imposta TEAM_ID}" "${SIGN_ID:?imposta SIGN_ID}"
fail() { echo "$1" >&2; exit 1; }
[ -z "$(find "$TOP" -iname .git)" ] || fail "nella sorgente c'è .git: rifiuto"
[ -z "$(find "$TOP" \( \( ! -user "$(id -u)" ! -user root \) -o -perm -020 -o -perm -002 \) -print)" ] ||
  fail "la sorgente è di un altro utente o scrivibile da altri"
dir=$TOP
while [ "$dir" != / ]; do
  dir=$(dirname "$dir")
  [ -z "$(find "$dir" -prune \( \( ! -user "$(id -u)" ! -user root \) -o -perm -002 \) -print)" ] ||
    fail "$dir è di un altro utente o scrivibile da tutti: estrai l'archivio nella tua cartella"
done
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
git init -q --template= "$WORK/check"
vgit() {
  git -c core.autocrlf=false -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null \
    --git-dir="$WORK/check/.git" --work-tree="$TOP" "$@"
}
vgit add -A -f
GOT=$(vgit write-tree)
[ "$GOT" = "$TREE" ] || fail "sorgente DIVERSA dall'albero atteso ($GOT)"

ROOT="$WORK/root"
SUPPORT="$ROOT/Library/Application Support/mailgw-app"
mkdir -p "$SUPPORT"
"$HERE/build-app.sh" "$SUPPORT/MailGateway.app"
chmod -R u=rwX,go=rX "$ROOT"
# Senza questo, Installer può "rilocare" l'app su una copia con lo stesso identificativo.
pkgbuild --analyze --root "$ROOT" "$WORK/component.plist" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$WORK/component.plist" 2>/dev/null ||
  /usr/libexec/PlistBuddy -c "Add :0:BundleIsRelocatable bool false" "$WORK/component.plist"
OUT=$(mktemp -d /tmp/mailgw-out.XXXXXX)
PKG="$OUT/MailGateway-$(printf '%.7s' "$TREE")-unsigned.pkg"
COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --component-plist "$WORK/component.plist" \
  --identifier "$BUNDLE_ID.pkg" --version 0.2.0 --install-location / --ownership recommended "$WORK/draft.pkg" >/dev/null
# pkgbuild chiede di riscrivere i permessi delle cartelle esistenti: lo spegniamo.
pkgutil --expand "$WORK/draft.pkg" "$WORK/flat"
sed -i '' 's/overwrite-permissions="true"/overwrite-permissions="false"/' "$WORK/flat/PackageInfo"
grep -q 'overwrite-permissions="false"' "$WORK/flat/PackageInfo" || fail "PackageInfo inatteso"
pkgutil --flatten "$WORK/flat" "$PKG"
echo "sorgente: albero $TREE"
echo "pkg:    $PKG"
echo "sha256: $(shasum -a 256 "$PKG" | cut -d' ' -f1)"
