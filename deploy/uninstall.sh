#!/bin/bash
# Rimuove l'installazione di mailgw (anche la v1 con Portachiavi). Solo i percorsi elencati.
#   sudo /var/root/mailgw-deploy/uninstall.sh --execute
#   (alias italiano: --esegui)
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
{ [ "${1:-}" = "--execute" ] || [ "${1:-}" = "--esegui" ]; } && [ "$(id -u)" -eq 0 ] || { sed -n '2,4p' "$0"; exit 2; }
[ "$(stat -f '%u' "$0")" = 0 ] && [ "$(stat -f '%u' "$(dirname "$0")")" = 0 ] \
  || { echo "esegui la copia di root verificata (deploy/README.md)" >&2; exit 1; }
launchctl bootout system/it.mailgw 2>/dev/null
rm -f /Library/LaunchDaemons/it.mailgw.plist /var/log/mailgw.log /var/root/mailgw-test.expected
rm -rf "/Library/Application Support/mailgw/Configura Mail Gateway.app" "/Library/Application Support/mailgw" /var/db/mailgw-run
LEGACY_APP="/Applications/Configura Mail Gateway.app"
if [ -d "$LEGACY_APP" ] && [ ! -L "$LEGACY_APP" ]; then
  rm -rf "$LEGACY_APP"
fi
security delete-generic-password -s it.mailgw -a test-finto /Library/Keychains/System.keychain >/dev/null 2>&1
dscl . -read /Users/_mailgw >/dev/null 2>&1 && dscl . -delete /Users/_mailgw
for g in _mailgw mailgwclients; do
  dscl . -read "/Groups/$g" >/dev/null 2>&1 && dseditgroup -o delete "$g"
done
echo "Rimosso. Resta solo /var/root/mailgw-deploy (la tua copia degli script)."
