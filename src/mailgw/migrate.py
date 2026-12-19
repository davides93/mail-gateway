"""Aggiorna un config.json della v2 al modello «app per provider + caselle in accounts.json» e migra
eventuali `state/settings.json` in `state/modes.json`.

Non tocca account né segreti: aggiunge solo i campi nuovi se mancano. Usato da deploy/upgrade.sh.
"""

import json
import os
import sys

from . import config
from .errors import ConfigError
from .gate import DEFAULT_MODES, MODES, MODES_NAME, OFF
from .service import ALL_TOOLS, parse_enabled_tools

DEFAULT_PROVIDERS = {
    "google": {
        "client_id_name": "google-client-id",
        "client_secret_name": "google-client-secret",
    },
    "microsoft": {"client_id_name": "microsoft-client-id", "tenant": "consumers"},
}
# Credenziali OAuth già presenti (v2 con gmail1) riusate come app di Google.
REUSE = (("gmail1-id", "google-client-id"), ("gmail1-secret", "google-client-secret"))
LEGACY_SETTINGS_NAME = "settings.json"


def migrate_settings(state_dir: str) -> bool:
    """Migra un vecchio `state/settings.json` in `state/modes.json` e poi lo rimuove.

    Ogni strumento spento in `settings.json` viene salvato come `off` in `modes.json` PRIMA di
    eliminare `settings.json`, così un guasto a metà lascia lo stato più chiuso.
    Restituisce True se `settings.json` era presente ed è stato migrato/rimosso.
    """
    settings_path = os.path.join(state_dir, LEGACY_SETTINGS_NAME)
    if not os.path.lexists(settings_path):
        return False
    raw = config.read_state_file(settings_path, LEGACY_SETTINGS_NAME)
    if not isinstance(raw, dict) or set(raw) - {"enabled_tools"}:
        raise ConfigError("settings.json: campi non ammessi")
    if "enabled_tools" in raw:
        try:
            enabled = parse_enabled_tools(raw["enabled_tools"])
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
    else:
        enabled = frozenset(ALL_TOOLS)
    disabled = [t for t in ALL_TOOLS if t not in enabled]
    if disabled:
        modes_path = os.path.join(state_dir, MODES_NAME)
        raw_modes = config.read_state_file(modes_path, MODES_NAME)
        if raw_modes is None:
            merged = dict(DEFAULT_MODES)
        else:
            if (
                not isinstance(raw_modes, dict)
                or set(raw_modes) != {"modes"}
                or not isinstance(raw_modes["modes"], dict)
                or set(raw_modes["modes"]) - set(ALL_TOOLS)
                or any(m not in MODES for m in raw_modes["modes"].values())
            ):
                raise ConfigError("modes.json: forma non valida")
            merged = {**DEFAULT_MODES, **raw_modes["modes"]}
        for tool in disabled:
            merged[tool] = OFF
        config.write_json_atomic(modes_path, {"modes": merged})
    os.unlink(settings_path)
    return True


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
