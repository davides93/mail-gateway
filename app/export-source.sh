#!/bin/sh
# Primo utente: mette in /Users/Shared l'archivio del commit, per il secondo utente. Non è una fonte
# fidata (i bot possono cambiarlo): fa fede solo l'albero verificato a mano dall'altra parte.
#   app/export-source.sh <commit di 40 caratteri>
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
printf '%s' "$1" | grep -Eqx '[0-9a-f]{40}' || { echo "serve l'hash completo del commit" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/.." && pwd -P)
DIR=$(mktemp -d /Users/Shared/mailgw-src.XXXXXX)
git -C "$REPO" -c core.attributesFile=/dev/null -c core.autocrlf=false archive --format=tar -o "$DIR/source.tar" "$1"
chmod 755 "$DIR"
chmod 644 "$DIR/source.tar"
echo "archivio: $DIR/source.tar"
