#!/bin/sh
# Installato di root come "installa.sh", chiamato da Rinnova.command con sudo. Copia l'app appena
# costruita in un'area di root e solo dopo la controlla. I controlli NON distinguono una copia gemella
# firmata con lo stesso certificato (rischio accettato con un solo utente).
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
cd /
fail() { echo "$1" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] && [ $# -eq 1 ] || fail "uso: sudo installa.sh APP"
BASE="/Library/Application Support/mailgw-app"
TEAM_ID=$(sed -n 's/^TEAM_ID=//p' "$BASE/conf")
printf '%s' "$TEAM_ID" | grep -Eqx '[A-Z0-9]{10}' || fail "conf non valido"
! pgrep -f /Applications/OpenMausBot.app/ >/dev/null || fail "chiudi OpenMausBot"
STAGE=$(mktemp -d /var/root/mailgw-app.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT
NEW="$STAGE/MailGateway.app"
cp -R -P "$1" "$NEW"
[ -z "$(find "$NEW" -type l)" ] || fail "link simbolici non ammessi"
codesign --verify --strict \
  -R="anchor apple generic and identifier \"it.mailgw.console\" and certificate leaf[subject.OU] = \"$TEAM_ID\"" "$NEW" ||
  fail "firma inattesa"
codesign -d --verbose=2 "$NEW" 2>&1 | grep -Eq 'flags=0x[0-9a-f]+\([^)]*runtime' || fail "hardened runtime assente"
codesign -d --entitlements - --xml "$NEW" > "$STAGE/rights.xml" 2>/dev/null
! grep -Eq 'get-task-allow|com\.apple\.security\.cs\.' "$STAGE/rights.xml" || fail "entitlement vietato"
chown -R root:wheel "$NEW"
chmod -R u=rwX,go=rX "$NEW"
rm -rf "$BASE/MailGateway.app"
mv "$NEW" "$BASE/MailGateway.app"
echo "App installata."
