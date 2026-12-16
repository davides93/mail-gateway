"""Aggiorna un config.json della v2 al modello «app per provider + caselle in accounts.json».

Non tocca account né segreti: aggiunge solo i campi nuovi se mancano. Usato da deploy/upgrade.sh.
"""

import json
import sys

DEFAULT_PROVIDERS = {
    "google": {
        "client_id_name": "google-client-id",
        "client_secret_name": "google-client-secret",
    },
    "microsoft": {"client_id_name": "microsoft-client-id", "tenant": "consumers"},
}
# Credenziali OAuth già presenti (v2 con gmail1) riusate come app di Google.
REUSE = (("gmail1-id", "google-client-id"), ("gmail1-secret", "google-client-secret"))


def migrate(cfg: dict, state_dir: str) -> dict:
    out = dict(cfg)
    out.setdefault("accounts_file", f"{state_dir}/accounts.json")
    out.setdefault("providers", json.loads(json.dumps(DEFAULT_PROVIDERS)))
    return out


def main(argv) -> int:
    src, dst, state_dir = argv
    with open(src, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        print("config.json non valido", file=sys.stderr)
        return 1
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(migrate(cfg, state_dir), fh, indent=2, sort_keys=True)
        fh.write("\n")
    return 0
