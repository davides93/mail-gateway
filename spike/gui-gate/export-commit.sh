#!/bin/sh
# Estrae in DEST (vuota) esattamente il commit indicato, o fallisce. Uso: export-commit.sh REPO COMMIT DEST
set -eu
HERE=$(cd "$(dirname "$0")" && pwd -P)
REPO=$1
COMMIT=$2
DEST=$3
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
rgit() { /usr/bin/git --no-replace-objects -c core.attributesFile=/dev/null -c core.autocrlf=false -C "$REPO" "$@"; }
printf '%s' "$COMMIT" | /usr/bin/grep -Eqx '[0-9a-f]{40}' || { echo "COMMIT: serve l'hash completo (40 caratteri)" >&2; exit 1; }
COMMON=$(cd "$REPO" && cd "$(rgit rev-parse --git-common-dir)" && pwd -P)
for f in info/attributes info/grafts; do
  [ ! -e "$COMMON/$f" ] && [ ! -L "$COMMON/$f" ] || { echo "rifiuto: nel repository c'è .git/$f" >&2; exit 1; }
done
[ -z "$(rgit for-each-ref refs/replace)" ] || { echo "rifiuto: il repository ha riferimenti refs/replace" >&2; exit 1; }
# Il commit letto deve avere davvero quell'hash: da lui si prende l'albero atteso.
[ "$(rgit cat-file commit "$COMMIT" | rgit hash-object -t commit --stdin)" = "$COMMIT" ] ||
  { echo "rifiuto: l'oggetto commit non corrisponde al suo hash" >&2; exit 1; }
TREE=$(rgit cat-file commit "$COMMIT" | /usr/bin/sed -n '1s/^tree //p')
ARCHIVE=$(/usr/bin/mktemp)
trap '/bin/rm -f "$ARCHIVE"' EXIT
rgit archive --format=tar -o "$ARCHIVE" "$COMMIT"
/usr/bin/tar -x -C "$DEST" -f "$ARCHIVE"
"$HERE/verify-source.sh" "$DEST" "$TREE"
