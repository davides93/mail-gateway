"""Aggiorna un config.json della v2 al modello «app per provider + caselle in accounts.json» e migra
eventuali `state/settings.json` in `state/modes.json`.

Non tocca account né segreti: aggiunge solo i campi nuovi se mancano. Usato da deploy/upgrade.sh.
"""

import json
import os
import sys

from . import config
from .errors import ConfigError, GatewayError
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


def _accepted(name: str, item: dict, endpoints: frozenset) -> bool:
    try:
        config.check_account_item(name, item, strict=True)
        if item["type"] == "pec":
            config.validate_pec_item(name, item, allowed_endpoints=endpoints)
    except (ConfigError, GatewayError, TypeError):
        return False
    return True


def restore_set_aside(
    state_dir: str, accounts_file: str, config_path: str
) -> list[str]:
    """Riprende ciò che `deploy/fit-state.sh` aveva messo da parte per una versione precedente.

    Le scelte fatte nel frattempo prevalgono: un modo può solo restare uguale o chiudersi; i campi
    tornano solo sulla stessa casella (nome e indirizzo); una casella torna solo se nome e indirizzo
    sono ancora liberi. Ciò che neppure questa versione accetta resta da parte.
    Lo stato si scrive prima di aggiornare `set-aside.json`: dopo un'interruzione si può rieseguire.
    Restituisce i messaggi per chi aggiorna.
    """
    aside = config.read_set_aside(state_dir)
    if aside is None:
        return []
    with open(config_path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    endpoints = config.parse_allowed_imap_hosts(cfg.get("allowed_imap_hosts"))
    config.write_json_atomic(
        os.path.join(state_dir, MODES_NAME),
        {"modes": legacy_mode_overrides(read_mode_overrides(state_dir))},
    )

    fixed = cfg.get("accounts", {})  # caselle di config.json: stessi nomi, altro file
    accounts = dict(config.load_accounts_file(accounts_file, endpoints))
    left: dict[str, dict] = {"fields": {}, "accounts": {}}

    def without_second_default(item: dict) -> dict:
        others = [*fixed.values(), *accounts.values()]
        if any(other.get("default") is True for other in others):
            return {key: value for key, value in item.items() if key != "default"}
        return item

    for name, saved in aside["fields"].items():
        item = accounts.get(name)
        if item is None or item["address"] != saved["address"]:
            continue
        candidate = {**without_second_default(saved["fields"]), **item}
        if _accepted(name, candidate, endpoints):
            accounts[name] = candidate
        else:
            left["fields"][name] = saved
    back = []
    for name, item in aside["accounts"].items():
        taken = {other["address"] for other in [*fixed.values(), *accounts.values()]}
        if name in fixed or name in accounts or item.get("address") in taken:
            continue
        candidate = without_second_default(item)
        if _accepted(name, candidate, endpoints):
            accounts[name] = candidate
            back.append(name)
        else:
            left["accounts"][name] = item
    config.write_json_atomic(accounts_file, {"accounts": accounts})

    left["modes"] = {t: m for t, m in aside["modes"].items() if t not in ALL_TOOLS}
    path = os.path.join(state_dir, config.SET_ASIDE_NAME)
    if any(left.values()):
        config.write_json_atomic(path, left)
    else:
        os.unlink(path)
    messages = ["Ripresi i modi e le caselle messi da parte dal ripristino"]
    if back:
        messages.append("Caselle di nuovo attive: " + ", ".join(sorted(back)))
    if left["accounts"]:
        messages.append(
            "Caselle ancora da parte, server o cartella non ammessi: "
            + ", ".join(sorted(left["accounts"]))
        )
    return messages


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
