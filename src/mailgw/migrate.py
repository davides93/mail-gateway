"""Aggiorna un config.json della v2 al modello «app per provider + caselle in accounts.json» e migra
eventuali `state/settings.json` in `state/modes.json`.

Non tocca account né segreti: aggiunge solo i campi nuovi se mancano. Usato da deploy/upgrade.sh.
"""

import json
import os
import sys

from . import config
from .errors import ConfigError
from .gate import (
    ATTACHMENT_TEXT_MODE_NAME,
    DEFAULT_MODES,
    LEGACY_MODE_TOOLS,
    MODES_NAME,
    OFF,
    legacy_mode_overrides,
    read_mode_overrides,
    split_attachment_text_mode,
)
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

    Ogni strumento spento in `settings.json` viene salvato come `off` PRIMA di eliminare
    `settings.json`, così un guasto a metà lascia lo stato più chiuso.
    Una versione che non conosce `read_attachment_text` non può elencarlo: la sua assenza da
    `settings.json` vale comunque come spento.
    Restituisce True se `settings.json` era presente ed è stato migrato/rimosso.
    """
    settings_path = os.path.join(state_dir, LEGACY_SETTINGS_NAME)
    if not os.path.lexists(settings_path):
        split_attachment_text_mode(state_dir)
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
    split_attachment_text_mode(state_dir)
    attachment_path = os.path.join(state_dir, ATTACHMENT_TEXT_MODE_NAME)
    # Senza file dedicato lo strumento è già spento per predefinito.
    if "read_attachment_text" not in enabled and os.path.lexists(attachment_path):
        config.write_json_atomic(attachment_path, {"mode": OFF})
    disabled = LEGACY_MODE_TOOLS - enabled
    if disabled:
        modes_path = os.path.join(state_dir, MODES_NAME)
        merged = {**DEFAULT_MODES, **read_mode_overrides(state_dir)}
        for tool in disabled:
            merged[tool] = OFF
        config.write_json_atomic(modes_path, {"modes": legacy_mode_overrides(merged)})
    os.unlink(settings_path)
    return True


def migrate(cfg: dict, state_dir: str) -> dict:
    out = dict(cfg)
    current = config.attachment_text_snapshot_matches(out)
    if (
        isinstance(out.get("enabled_tools"), list)
        and "read_attachment_text" in out["enabled_tools"]
    ):
        parse_enabled_tools(out["enabled_tools"])
        out["enabled_tools"] = [
            tool for tool in out["enabled_tools"] if tool != "read_attachment_text"
        ]
        out[config.ATTACHMENT_TEXT_CEILING_KEY] = list(out["enabled_tools"])
    elif not current:
        # Una fotografia superata va tolta: tornando per caso alla vecchia lista riaprirebbe lo strumento.
        out.pop(config.ATTACHMENT_TEXT_CEILING_KEY, None)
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
