#!/bin/sh
# Costruisce i file di una release dal commit corrente: è ciò che esegue la CI, e gira uguale in locale.
#   app/release.sh DEST [TAG]
# L'app prodotta NON è firmata: la firma richiede il Personal Team e resta sul Mac (renew.sh).
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "uso: app/release.sh DEST [TAG]" >&2; exit 2; }
mkdir "$1"
DEST=$(cd "$1" && pwd)
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" app/Info.plist)
if [ -n "${2:-}" ] && [ "$2" != "app-v$VERSION" ]; then
  echo "il tag $2 non corrisponde alla versione $VERSION di app/Info.plist" >&2; exit 1
fi
[ -z "$(git status --porcelain -- app deploy src)" ] || { echo "ci sono modifiche non registrate in app/ o deploy/" >&2; exit 1; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
BUNDLE_ID=it.mailgw.console ACCESS_GROUP=it.mailgw.approver TEAM_ID=AAAAAAAAAA SIGN_ID=- \
  app/build-app.sh "$TMP/MailGateway.app"
ditto -c -k --keepParent "$TMP/MailGateway.app" "$DEST/MailGateway-$VERSION-non-firmata.zip"
git archive --format=tar.gz --prefix="mail-gateway-$VERSION/" -o "$DEST/mail-gateway-$VERSION-sorgenti.tar.gz" \
  HEAD app deploy src
{
  echo "versione: $VERSION"
  echo "commit: $(git rev-parse HEAD)"
  echo "impronta-app: $(/bin/bash deploy/one-user.sh impronta-app .)"
} > "$DEST/IMPRONTE.txt"
cd "$DEST"
shasum -a 256 ./*.zip ./*.tar.gz IMPRONTE.txt > SHA256SUMS
cat IMPRONTE.txt SHA256SUMS
