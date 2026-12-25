#!/bin/bash
# Toglie da un config.json il permesso salvato per read_attachment_text quando il codice in APP non
# conosce il campo read_attachment_text_ceiling: quella versione può aver cambiato gli strumenti senza
# aggiornarlo, e due liste uguali non dicono se è successo. Il codice in APP si legge soltanto, mai
# eseguito; se non si riconosce con certezza il permesso si toglie. Gli altri campi non cambiano.
# La chiamano upgrade.sh (prima dello scambio del codice) e one-user.sh ripristina.
#
#   revoke-stale-permit.sh APP CONFIG PYTHON
#
# Esce con errore se non può garantire il risultato: chi la chiama si ferma. Si prova senza root.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ $# -eq 3 ] || { echo "uso: revoke-stale-permit.sh APP CONFIG PYTHON" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
"$3" -I -B - "$1" "$2" "$HERE/set-tools.sh" <<'PYEOF'
import ast, json, os, re, shlex, stat, sys, tempfile

app, path, set_tools = sys.argv[1:4]
KEY, NAME = "read_attachment_text_ceiling", "read_attachment_text"


def knows_key():
    package = os.path.join(app, "mailgw")
    source = os.path.join(package, "config.py")
    try:
        if not (stat.S_ISDIR(os.lstat(app).st_mode) and stat.S_ISDIR(os.lstat(package).st_mode)
                and stat.S_ISREG(os.lstat(source).st_mode)):
            return False
        with open(source, "rb") as fh:
            tree = ast.parse(fh.read())
    except Exception:  # qualsiasi dubbio chiude
        return False
    # Solo la definizione vera e propria, al livello del modulo: un commento o una stringa non bastano.
    return any(isinstance(node, ast.Assign)
               and [getattr(target, "id", None) for target in node.targets] == ["ATTACHMENT_TEXT_CEILING_KEY"]
               and isinstance(node.value, ast.Constant) and node.value.value == KEY
               for node in tree.body)


if knows_key():
    sys.exit(0)
if not stat.S_ISREG(os.lstat(path).st_mode):
    sys.exit(path + ": non è un file regolare")
with open(path, encoding="utf-8") as fh:
    cfg = json.load(fh)
if not isinstance(cfg, dict):
    sys.exit(path + ": non è un oggetto JSON")
if KEY not in cfg:
    sys.exit(0)
del cfg[KEY]

# File nuovo nella stessa cartella e rinomina: config.json è sempre quello di prima o quello intero nuovo.
folder = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(prefix=".config.", dir=folder)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        if os.geteuid() == 0:
            os.fchown(fh.fileno(), 0, 0)   # root:wheel
        os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
directory = os.open(folder, os.O_RDONLY)
try:
    os.fsync(directory)
finally:
    os.close(directory)

tools = cfg.get("enabled_tools")
print("PERMESSO TOLTO: il permesso salvato per read_attachment_text (lettura del testo degli allegati) "
      "non è affidabile dopo una versione che non lo conosce.")
if tools is None:
    print("config.json non ha enabled_tools: tutti gli strumenti restano attivi, compresa la lettura "
          "degli allegati.")
elif not (isinstance(tools, list)
          and all(isinstance(tool, str) and re.fullmatch("[a-z_]+", tool) for tool in tools)):
    print("config.json: enabled_tools non valido, va corretto a mano prima di riabilitare.")
elif NAME in tools:
    print("La lettura degli allegati resta consentita: enabled_tools la nomina.")
else:
    print("La lettura degli allegati resta spenta. Per riabilitarla, a operazione finita e con la "
          "versione nuova in funzione:")
    print(f"  sudo {shlex.quote(set_tools)} set {','.join([*tools, NAME])}")
PYEOF
