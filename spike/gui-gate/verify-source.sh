#!/bin/sh
# Vero solo se il contenuto di DIR è esattamente l'albero git TREE. Non guarda il repository di
# origine: ricalcola gli hash dai byte, in un repository vuoto e senza configurazioni altrui.
# Uso: verify-source.sh DIR TREE
set -eu
DIR=$(cd "$1" && pwd -P)
T=$(/usr/bin/mktemp -d)
trap '/bin/rm -rf "$T"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
/usr/bin/git init -q --template= "$T"
vgit() {
  /usr/bin/git -c core.autocrlf=false -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null \
    --git-dir="$T/.git" --work-tree="$DIR" "$@"
}
vgit add -A -f
GOT=$(vgit write-tree)
[ "$GOT" = "$2" ] || { echo "sorgente DIVERSA dall'albero atteso ($GOT)" >&2; exit 1; }
