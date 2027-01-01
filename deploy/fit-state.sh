#!/bin/bash
# Rende lo stato del servizio (modes.json, accounts.json) leggibile dal codice appena ripristinato in
# APP. Una versione precedente rifiuta l'intero file per un solo nome o campo che non conosce: tutti
# gli strumenti spenti, o servizio che non parte.
# Lo stato resta quello attuale, non una copia vecchia: ciò che è stato spento dopo l'aggiornamento
# resta spento e le caselle aggiunte dopo restano. Quello che la versione ripristinata non accetta
# finisce in set-aside.json, che il prossimo aggiornamento riprende (mailgw/migrate.py).
# La chiamano upgrade.sh (se l'aggiornamento fallisce) e one-user.sh ripristina. Si può rieseguire.
#
#   fit-state.sh APP CONFIG STATE PYTHON      (percorsi assoluti)
#
# A decidere è il codice in APP, eseguito come _mailgw proprio come farà il servizio. Esce con errore
# se non può garantire il risultato. Si prova senza root.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ $# -eq 4 ] || { echo "uso: fit-state.sh APP CONFIG STATE PYTHON" >&2; exit 2; }
AS=(env)
[ "$(id -u)" -ne 0 ] || AS=(sudo -u _mailgw)
cd /
"${AS[@]}" "$4" -I -B - "$1" "$2" "$3" <<'PYEOF'
import json, os, sys, tempfile

app, config_path, state = sys.argv[1:4]
NAME = "set-aside.json"
STRICTNESS = {"free": 0, "ask": 1}   # tutto il resto vale quanto spento
if not os.path.lexists(state):
    sys.exit(0)
sys.path.insert(0, app)
try:
    from mailgw import config, service
    tools, account_keys = frozenset(service.ALL_TOOLS), config.ACCOUNT_KEYS
    build, load_accounts, read = config.build, config.load_accounts_file, config.read_state_file
except (ImportError, AttributeError, SyntaxError):
    sys.exit("stato non adattato: versione ripristinata non riconosciuta")


def write(folder, name, data):
    # mkstemp crea il file 0600; con la rinomina resta sempre quello di prima o quello intero nuovo.
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(folder, name))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_map(name, *keys):
    """Il file di stato con le sole chiavi attese, ognuna un oggetto. Assente = None."""
    path = os.path.join(state, name)
    present = os.path.lexists(path)
    raw = read(path, name)
    if raw is None and present:   # `null`: le versioni precedenti lo leggono come assente
        raise ValueError(name + ": forma non valida")
    if raw is not None and not (isinstance(raw, dict) and set(raw) <= set(keys)
                                and all(isinstance(value, dict) for value in raw.values())):
        raise ValueError(name + ": forma non valida")
    return raw


def refused(accounts):
    """Il motivo per cui la versione ripristinata non partirebbe con queste caselle, o None."""
    with tempfile.TemporaryDirectory(prefix=".fit-", dir=state) as folder:
        write(folder, "accounts.json", {"accounts": accounts})
        try:
            build(dict(cfg), load_accounts(os.path.join(folder, "accounts.json"), **endpoints))
        except Exception as exc:
            return type(exc).__name__
    return None


def fit_modes():
    raw = read_map("modes.json", "modes")
    modes = (raw or {}).get("modes", {})
    unknown = {tool: mode for tool, mode in modes.items() if tool not in tools}
    if not unknown:
        return
    for tool, mode in unknown.items():   # rieseguendo resta il più chiuso, mai l'ultimo scritto
        aside["modes"][tool] = max(aside["modes"].get(tool, mode), mode, key=lambda m: STRICTNESS.get(m, 2))
    write(state, NAME, aside)   # prima si mette da parte: la versione nuova, se è ancora in funzione, lo legge
    write(state, "modes.json", {"modes": {t: m for t, m in modes.items() if t in tools}})
    print("Modi messi da parte (strumenti che questa versione non ha): " + ", ".join(sorted(unknown)))


def fit_accounts():
    raw = read_map("accounts.json", "accounts")
    accounts = (raw or {}).get("accounts", {})
    if not accounts or refused(accounts) is None:
        return
    if why := refused({}):
        raise ValueError(f"config.json non è accettato dalla versione ripristinata ({why})")
    kept, trimmed, dropped = {}, [], []
    for name, item in accounts.items():
        if refused({name: item}) is None:
            kept[name] = item
            continue
        known = account_keys.get(item.get("type")) if isinstance(item, dict) else None
        fields = {key: value for key, value in item.items() if key not in known[0] | known[1]} if known else {}
        short = {key: value for key, value in item.items() if key not in fields} if known else None
        if fields and refused({name: short}) is None:
            kept[name] = short
            aside["fields"][name] = {"address": item["address"], "fields": fields}
            aside["accounts"].pop(name, None)
            trimmed.append(name)
        else:
            aside["accounts"][name] = item
            aside["fields"].pop(name, None)
            dropped.append(name)
    if why := refused(kept):
        raise ValueError(f"accounts.json non è accettato dalla versione ripristinata ({why})")
    write(state, NAME, aside)
    write(state, "accounts.json", {"accounts": kept})
    if trimmed:
        print("Descrizione o casella predefinita messe da parte: " + ", ".join(sorted(trimmed)))
    if dropped:
        print("Caselle messe da parte, questa versione non le accetta: " + ", ".join(sorted(dropped)))


problems = []
try:
    aside = {"modes": {}, "fields": {}, "accounts": {},
             **(read_map(NAME, "modes", "fields", "accounts") or {})}
    with open(config_path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    endpoints = {}
    if hasattr(config, "parse_allowed_imap_hosts"):
        endpoints = {"allowed_endpoints": config.parse_allowed_imap_hosts(cfg.get("allowed_imap_hosts"))}
except Exception as exc:
    sys.exit(f"stato non adattato ({type(exc).__name__}: {exc})")
for step in (fit_modes, fit_accounts):   # un file illeggibile non impedisce di sistemare l'altro
    try:
        step()
    except Exception as exc:
        problems.append(f"{type(exc).__name__}: {exc}")
if problems:
    sys.exit("stato non adattato del tutto (" + "; ".join(problems) + ")")
PYEOF
