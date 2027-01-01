"""Gate davanti a `MailService` (CONTRACT.md §9).

Ogni strumento è Spento, Libero o Chiedi. In Chiedi la richiesta si valida, si mostra all'app e si
esegue UNA volta sola dopo la firma dell'approvatore, per la richiesta identica (stesso richiedente
dichiarato, operazione e parametri). Preparazione ed esecuzione girano in un thread a parte: la
chiamata del bot torna entro `wait` secondi anche se il provider è lento, e il risultato si ritira
ripetendo la stessa richiesta. L'esito resta disponibile fino alla scadenza: chi si era scollegato lo
ritrova, senza nuova approvazione né nuova esecuzione.
"""

import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from typing import Any

from . import config
from .errors import ConfigError, GatewayError
from .history import DECISION, REQUEST, ROUTINE
from .limits import Window
from .service import (
    ALL_TOOLS,
    SCHEMA,
    TOOL_OF_OP,
    UNSET_ACCOUNT,
    MailService,
    check_keys,
)
from .verify import KeyError_, verify

APPROVAL_PREFIX = (
    "mailgw-approval-v2"  # firma dell'approvatore su una richiesta di un bot
)
CHANNEL_PREFIX = "mailgw-app-v1"  # chiave di canale (silenziosa): leggere e rifiutare
ADMIN_PREFIX = "mailgw-admin-v1"  # approvatore (Touch ID): modi e caselle

OFF, FREE, ASK = "off", "free", "ask"
MODES = (OFF, FREE, ASK)
_STRICTNESS = {FREE: 0, ASK: 1, OFF: 2}
_READING_TOOLS = (
    "read_message",
    "read_messages",
)  # read_thread non è mai più libero di questi
DEFAULT_MODES = {
    t: OFF
    if t == "read_attachment_text"
    else (ASK if t in ("create_draft", "save_attachment") else FREE)
    for t in ALL_TOOLS
}
MODES_NAME = "modes.json"
ATTACHMENT_TEXT_MODE_NAME = "read-attachment-text-mode.json"
LEGACY_MODE_TOOLS = frozenset(ALL_TOOLS) - {"read_attachment_text"}


def legacy_mode_overrides(modes: dict) -> dict:
    """Keep the shared file readable by versions without the attachment text tool."""
    return {
        tool: mode
        for tool, mode in modes.items()
        if tool in LEGACY_MODE_TOOLS and mode != DEFAULT_MODES[tool]
    }


def read_mode_overrides(state_dir: str) -> dict:
    """I modi salvati, compresi quelli messi da parte da un ripristino e non ancora ripresi.

    Tra i due vale il più chiuso, così uno strumento spento non si riapre né mentre il ripristino è
    in corso né se l'aggiornamento successivo non li riprende.
    """
    raw = config.read_state_file(os.path.join(state_dir, MODES_NAME), MODES_NAME)
    if raw is None:
        raw = {"modes": {}}
    if (
        not isinstance(raw, dict)
        or set(raw) != {"modes"}
        or not isinstance(raw["modes"], dict)
        or set(raw["modes"]) - set(ALL_TOOLS)
        or any(mode not in MODES for mode in raw["modes"].values())
    ):
        raise ConfigError("modes.json: forma non valida")
    modes = raw["modes"]
    aside = (config.read_set_aside(state_dir) or {"modes": {}})["modes"]
    for tool in set(aside) & set(ALL_TOOLS):
        if aside[tool] not in MODES:
            raise ConfigError(f"{config.SET_ASIDE_NAME}: modo non valido")
        modes[tool] = max(
            modes.get(tool, DEFAULT_MODES[tool]),
            aside[tool],
            key=_STRICTNESS.__getitem__,
        )
    return modes


def split_attachment_text_mode(state_dir: str) -> None:
    """Rewrite modes.json so that earlier versions can read it.

    It may hold the attachment text mode, or default values naming tools an earlier version rejects.
    """
    modes = read_mode_overrides(state_dir)
    if "read_attachment_text" in modes:
        path = os.path.join(state_dir, ATTACHMENT_TEXT_MODE_NAME)
        # Write the extension first so a partial migration still reads the same mode.
        if not os.path.lexists(path):
            config.write_json_atomic(path, {"mode": modes["read_attachment_text"]})
    normalized = legacy_mode_overrides(modes)
    if normalized != modes:
        config.write_json_atomic(
            os.path.join(state_dir, MODES_NAME), {"modes": normalized}
        )


WAIT_SECONDS = 50  # sotto i 60 s del client
TTL_SECONDS = 300
MAX_EXTENSIONS = 10
CHANNEL_SKEW_SECONDS = 30
CHALLENGE_SECONDS = 120
MAX_CHALLENGES = 8
MAX_PARAMS_BYTES = 128 * 1024
MAX_PENDING = 2  # richieste aperte per richiedente
MAX_PENDING_TOTAL = 6  # e in tutto: il nome è dichiarato, non provato
MAX_WAITERS = 2
MAX_WAITERS_TOTAL = 8
OPEN_LIMIT = (10, 600)
OPEN_LIMIT_TOTAL = (20, 600)
CALL_LIMIT = (30, 60)  # per richiedente (MailService ne ammette 60 in tutto)
CALL_LIMIT_TOTAL = (120, 60)  # in tutto: ruotare il nome non aggira il limite
FETCH_LIMIT = (60, 60)  # messaggi letti al minuto per richiedente
FETCH_LIMIT_TOTAL = (120, 60)  # messaggi letti al minuto in tutto
CHANNEL_AUTH_LIMIT = (120, 60)  # chiamate canale al minuto (burst legittimi dell'app)
CHANNEL_AUTH_FAIL_LIMIT = (20, 60)  # verifiche canale fallite al minuto
MAX_WINDOW_KEYS = 256  # tetto di chiavi attive in `_Windows`

REQUESTER = re.compile(r"[a-z0-9_-]{1,32}")
UNKNOWN_REQUESTER = "sconosciuto"
APP_REQUESTER = (
    "app"  # riservato alle righe di cronologia dell'app: un bot non può usarlo
)
MAX_EXPIRED = 20
_HEX32 = re.compile(r"[0-9a-f]{32}")

log = logging.getLogger("mailgw")


def validate_requester(requester: object) -> str:
    """Valida il nome del richiedente secondo CONTRACT.md §9.2."""
    if not isinstance(requester, str) or not REQUESTER.fullmatch(requester):
        raise ValueError(
            f"richiedente non valido: deve corrispondere a {REQUESTER.pattern} "
            f"(minuscole, cifre, _ o -; '{APP_REQUESTER}' è riservato)"
        )
    if requester == APP_REQUESTER:
        raise ValueError(
            f"richiedente non valido: '{APP_REQUESTER}' è riservato "
            f"(usa un nome nel formato {REQUESTER.pattern})"
        )
    return requester


def canonical(value) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def approval_message(
    requester: str, op: str, details: bytes, nonce: str, expires: int
) -> bytes:
    """Righe fisse: `requester` e `op` sono da insiemi chiusi, il resto esadecimale o intero."""
    if not REQUESTER.fullmatch(requester) or op not in TOOL_OF_OP:
        raise GatewayError("INVALID_ARGUMENT")
    digest = hashlib.sha256(details).hexdigest()
    return (
        f"{APPROVAL_PREFIX}\n{requester}\n{op}\n{digest}\n{nonce}\n{expires}\n".encode()
    )


def channel_message(op: str, args: bytes, ts: int, salt: str) -> bytes:
    return f"{CHANNEL_PREFIX}\n{op}\n{hashlib.sha256(args).hexdigest()}\n{ts}\n{salt}\n".encode()


def admin_message(op: str, args: bytes, challenge: str) -> bytes:
    return f"{ADMIN_PREFIX}\n{op}\n{hashlib.sha256(args).hexdigest()}\n{challenge}\n".encode()


class _Windows:
    """Al massimo `count` eventi ogni `seconds` per chiave."""

    def __init__(self, limit, monotonic, max_keys: int = MAX_WINDOW_KEYS):
        (self._count, self._seconds), self._monotonic = limit, monotonic
        self._max_keys = max_keys
        self._times: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        # le chiavi sono ordinate per ultimo evento: basta scartare in testa finché scadute
        while self._times:
            _, times = next(iter(self._times.items()))
            if now - times[-1] < self._seconds:
                break
            self._times.popitem(last=False)

    def _recent(self, key, now: float) -> deque | None:
        times = self._times.get(key)
        if times is None:
            return None
        while times and now - times[0] >= self._seconds:
            times.popleft()
        if not times:
            del self._times[key]
            return None
        return times

    def full(self, key, cost: int = 1) -> bool:
        now = self._monotonic()
        self._evict_expired(now)
        times = self._recent(key, now)
        used = len(times) if times is not None else 0
        return self._count <= 0 or used + cost > self._count

    def take(self, key, cost: int = 1) -> None:
        if cost <= 0:
            return
        now = self._monotonic()
        self._evict_expired(now)
        times = self._recent(key, now)
        used = len(times) if times is not None else 0
        if self._count <= 0 or used + cost > self._count:
            raise GatewayError("RATE_LIMITED")
        if times is None:
            while len(self._times) >= self._max_keys and self._times:
                self._times.popitem(last=False)
            times = deque()
            self._times[key] = times
        else:
            self._times.move_to_end(key)
        times.extend([now] * cost)


def _require_no_pending_restore(state_dir: str) -> None:
    """Con modi ancora da parte (ripristino in corso) o non leggibili, riscrivere `modes.json`
    rimetterebbe nomi che la versione ripristinata rifiuta o perderebbe i modi salvati."""
    try:
        aside = config.read_set_aside(state_dir) or {"modes": {}}
    except (ConfigError, OSError):
        raise GatewayError(
            "INTERNAL", f"{config.SET_ASIDE_NAME} non leggibile: modo non cambiato"
        ) from None
    if set(aside["modes"]) & set(ALL_TOOLS):
        raise GatewayError(
            "INTERNAL",
            "ripristino di una versione precedente in corso: modo non cambiato",
        )


class Gate:
    def __init__(
        self,
        service,
        load_keys,
        history,
        *,
        state_dir: str | None,
        ceiling=None,
        wait=WAIT_SECONDS,
        ttl=TTL_SECONDS,
        clock=time.time,
        monotonic=time.monotonic,
    ):
        """load_keys() -> (PEM approvazione, PEM canale), o KeyError_ se non registrate.
        ceiling() -> strumenti che il file di root permette. state_dir = cartella di _mailgw."""
        self.service, self.history = service, history
        self._load_keys, self._state_dir = load_keys, state_dir
        self._ceiling = ceiling or (lambda: frozenset(ALL_TOOLS))
        self._wait, self._ttl = wait, ttl
        self._clock, self._monotonic = clock, monotonic
        self._calls = _Windows(CALL_LIMIT, monotonic)
        self._all_calls = _Windows(CALL_LIMIT_TOTAL, monotonic)
        self._fetches = _Windows(FETCH_LIMIT, monotonic)
        self._all_fetches = _Windows(FETCH_LIMIT_TOTAL, monotonic)
        self._opens = _Windows(OPEN_LIMIT, monotonic)
        self._all_opens = _Windows(OPEN_LIMIT_TOTAL, monotonic)
        self._channel_auth = Window(*CHANNEL_AUTH_LIMIT, clock=monotonic)
        self._channel_auth_fails = Window(*CHANNEL_AUTH_FAIL_LIMIT, clock=monotonic)
        self._jobs: dict[
            tuple, dict[str, Any]
        ] = {}  # (richiedente, op, parametri) -> record
        self._waiters: dict = {}
        self._salts: dict = {}  # sale già usato -> scadenza
        self._challenges: dict = {}  # sfida monouso -> scadenza (monotonic)
        self._version = 0
        self._expired: deque = deque(
            maxlen=MAX_EXPIRED
        )  # per l'app: scadute di recente
        self._modes_cache_lock = threading.Lock()
        self._modes_write_lock = threading.Lock()
        self._modes_cache_fp: tuple | None = None
        self._modes_cache: dict | None = None
        self._modes_cache_gen = 0
        self.changed = threading.Condition(threading.RLock())

    # ---- modi -------------------------------------------------------------------------------

    def _modes_fingerprint(self, path: str) -> tuple:
        """Cartella e file da cui dipendono i modi: un cambio a uno qualsiasi annulla la cache."""
        folder = os.path.dirname(path)
        files: list[tuple | None] = []
        for name in (MODES_NAME, ATTACHMENT_TEXT_MODE_NAME, config.SET_ASIDE_NAME):
            try:
                files.append(_stat_tuple(os.lstat(os.path.join(folder, name))))
            except FileNotFoundError:
                files.append(None)
        return (_stat_tuple(os.lstat(folder)), *files)

    def _invalidate_modes_cache(self) -> None:
        with self._modes_cache_lock:
            self._modes_cache_gen += 1
            self._modes_cache_fp = None
            self._modes_cache = None

    def _stored_modes(self) -> dict:
        """Assente = predefiniti. Illeggibile o non valida = tutto spento, mai Libero."""
        if not self._state_dir:
            return dict(DEFAULT_MODES)
        path = os.path.join(self._state_dir, MODES_NAME)
        try:
            fp = self._modes_fingerprint(path)
        except OSError as exc:
            self._invalidate_modes_cache()
            log.error("modi non leggibili (%s): tutto spento", type(exc).__name__)
            return {t: OFF for t in ALL_TOOLS}
        with self._modes_cache_lock:
            if self._modes_cache is not None and self._modes_cache_fp == fp:
                return dict(self._modes_cache)
            gen = self._modes_cache_gen
        try:
            if not os.path.isdir(self._state_dir):
                raise ConfigError("cartella di stato assente")
            modes = {**DEFAULT_MODES, **read_mode_overrides(self._state_dir)}
        except (ConfigError, OSError) as exc:
            self._invalidate_modes_cache()
            log.error("modi non leggibili (%s): tutto spento", type(exc).__name__)
            return {t: OFF for t in ALL_TOOLS}
        try:
            extension = config.read_state_file(
                os.path.join(self._state_dir, ATTACHMENT_TEXT_MODE_NAME),
                ATTACHMENT_TEXT_MODE_NAME,
            )
            if extension is not None:
                if (
                    not isinstance(extension, dict)
                    or set(extension) != {"mode"}
                    or extension["mode"] not in MODES
                ):
                    raise ConfigError("forma non valida")
                modes["read_attachment_text"] = extension["mode"]
        except (ConfigError, OSError) as exc:
            log.error(
                "modo lettura allegati non leggibile (%s): strumento spento",
                type(exc).__name__,
            )
            modes["read_attachment_text"] = OFF
            self._invalidate_modes_cache()  # la generazione cambia: questo risultato non va in cache
        try:
            after = self._modes_fingerprint(path)
        except OSError:
            after = None
        with self._modes_cache_lock:
            if self._modes_cache_gen == gen and after == fp:
                self._modes_cache_fp = after
                self._modes_cache = dict(modes)
        return modes

    def modes(self) -> dict:
        """Modi effettivi: ciò che è escluso dal tetto di root (`tools_ceiling`) resta spento,
        e read_thread prende il più restrittivo tra il proprio modo e quelli della lettura."""
        stored, ceiling = self._stored_modes(), self._ceiling()
        modes = {t: stored[t] if t in ceiling else OFF for t in ALL_TOOLS}
        modes["read_thread"] = max(
            (modes[t] for t in ("read_thread", *_READING_TOOLS)),
            key=_STRICTNESS.__getitem__,
        )
        return modes

    def locked(self) -> list:
        ceiling = self._ceiling()
        return [t for t in ALL_TOOLS if t not in ceiling]

    def set_mode(self, tool, mode) -> None:
        """Solo da AppApi, dopo la firma dell'approvatore."""
        if tool not in ALL_TOOLS or mode not in MODES:
            raise GatewayError("INVALID_ARGUMENT")
        ceiling = self._ceiling()
        if mode != OFF and tool not in ceiling:
            raise GatewayError("TOOL_LOCKED")
        if not self._state_dir:
            raise GatewayError(
                "INTERNAL", "nessuna cartella di stato: i modi non si possono salvare"
            )
        with self._modes_write_lock:
            _require_no_pending_restore(self._state_dir)
            try:
                try:
                    split_attachment_text_mode(self._state_dir)
                except ConfigError:
                    # A deliberate mode edit can still recover an unreadable modes file.
                    pass
                if tool == "read_attachment_text":
                    config.write_json_atomic(
                        os.path.join(self._state_dir, ATTACHMENT_TEXT_MODE_NAME),
                        {"mode": mode},
                    )
                else:
                    modes = {**self._stored_modes(), tool: mode}
                    config.write_json_atomic(
                        os.path.join(self._state_dir, MODES_NAME),
                        {"modes": legacy_mode_overrides(modes)},
                    )
            except OSError:
                self._invalidate_modes_cache()
                raise GatewayError("INTERNAL", "modo non salvato") from None
            # Rilegge da disco: i file dei modi sono due e la cache deve riflettere entrambi.
            self._invalidate_modes_cache()
            self._stored_modes()
        with self.changed:
            # cambiare la lettura vale anche per le conversazioni in attesa di approvazione
            dropped = (tool, "read_thread") if tool in _READING_TOOLS else (tool,)
            self._drop(lambda r: r["tool"] in dropped)
            self.bump()
        self.history.add("-", tool, APP_REQUESTER, "MODE_" + mode.upper(), DECISION)

    # ---- lato bot ---------------------------------------------------------------------------

    def dispatch(self, op, params, requester=None) -> dict:
        requester = UNKNOWN_REQUESTER if requester is None else requester
        try:
            requester = validate_requester(requester)
        except ValueError:
            raise GatewayError("INVALID_ARGUMENT", "richiedente non valido") from None
        if not isinstance(op, str) or op not in SCHEMA:
            raise GatewayError("INVALID_ARGUMENT", "operazione non supportata")
        if op == "get_capabilities":
            check_keys(SCHEMA[op], params)
            has_keys = self._has_keys()
            return {
                "enabled_tools": [
                    t
                    for t, m in self.modes().items()
                    if m == FREE or (m == ASK and has_keys)
                ]
            }
        try:
            frozen = canonical(params)  # copia: ciò che si approva è ciò che si esegue
        except (TypeError, ValueError, RecursionError):  # include surrogati isolati
            frozen = None
        with self.changed:
            # Ritirare una richiesta già aperta non consuma il limite: nessuno può far scadere
            # un'approvazione riempiendolo con lo stesso nome dichiarato.
            if (requester, op, frozen) not in self._jobs:
                if self._all_calls.full("*"):
                    raise GatewayError("RATE_LIMITED")
                self._calls.take(requester)
                self._all_calls.take("*")
        check_keys(SCHEMA[op], params)
        if frozen is None:
            raise GatewayError("INVALID_ARGUMENT")
        if len(frozen) > MAX_PARAMS_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        tool = TOOL_OF_OP[op]
        if op == "list_accounts":
            account = "-"
        else:
            try:
                account, _ = self._resolve_account(params)
            except GatewayError:
                account = "-"
        mode = self.modes()[tool]
        if op == "read_messages" and mode != OFF:
            ids, _, _ = MailService._batch_of(params)
            with self.changed:
                if (requester, op, frozen) not in self._jobs:
                    cost = len(ids)
                    if self._all_fetches.full("*", cost):
                        raise GatewayError("RATE_LIMITED")
                    self._fetches.take(requester, cost)
                    self._all_fetches.take("*", cost)
        elif (
            op in ("read_message", "read_attachment_text", "read_thread")
            and mode != OFF
        ):
            cost = MailService._thread_cost(params) if op == "read_thread" else 1
            with self.changed:
                if (requester, op, frozen) not in self._jobs:
                    if self._all_fetches.full("*", cost):
                        raise GatewayError("RATE_LIMITED")
                    self._fetches.take(requester, cost)
                    self._all_fetches.take("*", cost)
        with (
            self.changed
        ):  # già approvata ed eseguita, o in corso: si ritira, non si rifà
            started = self._jobs.get((requester, op, frozen), {}).get("state") in (
                "running",
                "done",
            )
        if mode == ASK or (mode != OFF and started):
            return self._ask((requester, op, frozen), tool, account)
        outcome = "INTERNAL"
        try:
            if mode == OFF:
                raise GatewayError("TOOL_DISABLED")
            result = self.service.dispatch(op, json.loads(frozen))
            outcome = "ok"
            return result
        except GatewayError as exc:
            outcome = exc.code
            raise
        finally:
            # Solo la bozza creata (o forse creata) è una scrittura: ha il suo limite orario. Il resto,
            # rifiuti compresi, non deve poter spingere fuori le decisioni.
            written = tool == "create_draft" and outcome in (
                "ok",
                "DRAFT_STATE_UNKNOWN",
            )
            self.history.add(
                account, tool, requester, outcome, DECISION if written else ROUTINE
            )

    def _ask(self, identity, tool, account) -> dict:
        requester = identity[0]
        until = self._monotonic() + self._wait
        checked_keys = False
        while True:
            expired = []
            try:
                with self.changed:
                    expired.extend(self._purge())
                    record = self._jobs.get(identity)
                    if record is None:
                        if not checked_keys:
                            pass  # verifica le chiavi fuori dal lock
                        else:
                            record = self._open(identity, tool, account)
                    if record is not None:
                        waiting = (
                            self._waiters.get(requester, 0) < MAX_WAITERS
                            and sum(self._waiters.values()) < MAX_WAITERS_TOTAL
                        )
                        if waiting:
                            self._waiters[requester] = (
                                self._waiters.get(requester, 0) + 1
                            )
                        else:
                            until = self._monotonic()
                        try:
                            while True:
                                expired.extend(self._purge())
                                if (
                                    self._jobs.get(identity) is not record
                                ):  # scaduta, annullata o ritirata
                                    raise GatewayError("APPROVAL_EXPIRED")
                                state = record["state"]
                                if state == "approved":
                                    if self.modes()[tool] == OFF:
                                        del self._jobs[identity]
                                        raise GatewayError("TOOL_DISABLED")
                                    record["state"] = "running"  # una sola esecuzione
                                    threading.Thread(
                                        target=self._run,
                                        args=(identity, record),
                                        daemon=True,
                                    ).start()
                                elif state in ("done", "failed"):
                                    # resta fino alla scadenza: una risposta persa non rifà la bozza
                                    # conta la casella usata: se poi cambia la predefinita, l'esito resta
                                    context = record.get("context", {})
                                    if (
                                        "account_address" in context
                                        and self.service.address_of(record["account"])
                                        != context["account_address"]
                                    ):
                                        del self._jobs[identity]
                                        raise GatewayError("CONTENT_CHANGED")
                                    if state == "failed":
                                        raise record["error"]
                                    return record["result"]
                                elif state == "denied":
                                    raise GatewayError("APPROVAL_DENIED")
                                left = until - self._monotonic()
                                if left <= 0:
                                    remaining_mono = (
                                        record["deadline"] - self._monotonic()
                                    )
                                    if (
                                        remaining_mono <= 0
                                        or self._clock() >= record["expires"]
                                    ):
                                        expired.extend(self._purge())
                                        if self._jobs.get(identity) is not record:
                                            raise GatewayError("APPROVAL_EXPIRED")
                                    remaining = max(1, int(remaining_mono))
                                    retry_after = min(5, remaining)
                                    raise GatewayError(
                                        "APPROVAL_PENDING",
                                        retry_after=retry_after,
                                        expires_at=int(record["expires"]),
                                    )
                                self.changed.wait(min(left, 0.2))
                        finally:
                            if waiting:
                                self._waiters[requester] -= 1
                                if not self._waiters[requester]:
                                    del self._waiters[requester]
            finally:
                self._flush_history(expired)
            self._keys()  # fuori dal lock: senza chiavi registrate nessuno può approvare
            checked_keys = True

    def _open(self, identity, tool, account) -> dict:
        """Con il lock preso (chiavi già verificate fuori dal lock)."""
        requester = identity[0]
        open_jobs = [
            r
            for r in self._jobs.values()
            if r["state"] not in ("denied", "done", "failed")
        ]
        if (
            len(open_jobs) >= MAX_PENDING_TOTAL
            or sum(r["requester"] == requester for r in open_jobs) >= MAX_PENDING
            or self._all_opens.full("*")
        ):
            raise GatewayError("RATE_LIMITED")
        self._opens.take(requester)
        self._all_opens.take("*")
        record = {
            "requester": requester,
            "op": identity[1],
            "tool": tool,
            "account": account,
            "state": "preparing",
            "nonce": secrets.token_hex(16),
            "extensions": 0,
        }
        self._renew(record)
        self._jobs[identity] = record
        threading.Thread(
            target=self._prepare, args=(identity, record), daemon=True
        ).start()
        return record

    def _renew(self, record) -> None:
        # Due orologi: spostare l'ora di sistema indietro non allunga la validità.
        record["expires"] = int(self._clock()) + self._ttl
        record["deadline"] = self._monotonic() + self._ttl

    def _resolve_account(self, params: dict) -> tuple[str, str | None]:
        if hasattr(self.service, "resolve_account"):
            account, provider = self.service.resolve_account(
                params["account_id"] if "account_id" in params else UNSET_ACCOUNT
            )
            return account, provider.address
        requested: Any = params.get("account_id")
        if self.service.has_account(requested):
            return requested, self.service.address_of(requested)
        raise GatewayError("UNKNOWN_ACCOUNT")

    def _account_binding_valid(self, op: str, frozen: bytes, record: dict) -> bool:
        context = record.get("context", {})
        if "account_address" not in context or op == "list_accounts":
            return True
        raw_params = json.loads(frozen)
        try:
            current_account, current_address = self._resolve_account(raw_params)
        except GatewayError:
            return False
        return (
            current_account == record["account"]
            and current_address == context["account_address"]
        )

    def _prepare(self, identity, record: dict[str, Any]) -> None:
        """Valida PRIMA di chiedere, con le regole del servizio. Può parlare col provider."""
        _, op, frozen = identity
        try:
            raw_params = json.loads(frozen)
            resolved_account = "-"
            if op != "list_accounts":
                resolved_account, _ = self._resolve_account(raw_params)
                check_params = {**raw_params, "account_id": resolved_account}
            else:
                check_params = raw_params
            context = self.service.precheck(op, check_params)
            details = canonical({"context": context, "params": check_params})
        except Exception as exc:  # noqa: BLE001
            return self._finish(identity, record, "preparing", error=_safe(exc, op))
        with self.changed:
            if self._jobs.get(identity) is not record:
                return
            record.update(
                state="pending",
                account=resolved_account,
                context=context,
                details=details,
            )
            self._renew(record)
            entry = (
                record["account"],
                record["tool"],
                record["requester"],
                "APPROVAL_PENDING",
                REQUEST,
            )
            self.bump()
        self.history.add(*entry)

    def _run(self, identity, record: dict[str, Any]) -> None:
        _, op, frozen = identity
        try:
            context = record["context"]
            if not self._account_binding_valid(op, frozen, record):
                raise GatewayError(
                    "CONTENT_CHANGED"
                )  # il nome o il default ora indica un'altra casella
            raw_params = json.loads(frozen)
            if op != "list_accounts" and record["account"] != "-":
                raw_params = {**raw_params, "account_id": record["account"]}
            # approvata dall'utente: il limite al minuto, riempibile da altri, non la può bruciare
            result = self.service.dispatch(op, raw_params, approved=True)
            if op == "fetch_attachment" and result.get("sha256") != context.get(
                "sha256"
            ):
                raise GatewayError("CONTENT_CHANGED")
            if op == "read_attachment_text" and MailService.attachment_text_digest(
                result
            ) != context.get("representation_sha256"):
                raise GatewayError("CONTENT_CHANGED")
        except Exception as exc:  # noqa: BLE001
            return self._finish(identity, record, "running", error=_safe(exc, op))
        self._finish(identity, record, "running", result=result)

    def _finish(
        self, identity, record: dict[str, Any], expected, result=None, error=None
    ) -> None:
        # "preparing" = mai arrivata all'utente (richiesta non valida): riga ordinaria
        self.history.add(
            record["account"],
            record["tool"],
            record["requester"],
            error.code if error else "ok",
            DECISION if expected == "running" else ROUTINE,
        )
        with self.changed:
            if self._jobs.get(identity) is record and record["state"] == expected:
                record.update(
                    state="failed" if error else "done", result=result, error=error
                )
                self._renew(record)
                self.bump()

    def _flush_history(self, entries: list[tuple]) -> None:
        for entry in entries:
            self.history.add(*entry)

    def _purge(self) -> list[tuple]:
        entries = []
        for identity, record in list(self._jobs.items()):
            if record["state"] == "running":
                continue
            if (
                self._clock() >= record["expires"]
                or self._monotonic() >= record["deadline"]
            ):
                approved = record["state"] == "approved"
                if approved or record["state"] == "pending":
                    entries.append(
                        (
                            record["account"],
                            record["tool"],
                            record["requester"],
                            "APPROVAL_UNUSED" if approved else "APPROVAL_EXPIRED",
                            DECISION if approved else REQUEST,
                        )
                    )
                    self._expired.append({**_summary(record), "approved": approved})
                del self._jobs[identity]
                self.bump()
        return entries

    def _drop(self, matches) -> None:
        """Annulla le richieste non ancora eseguite. Quelle in corso o concluse restano: scordarle
        farebbe rifare (per esempio) la stessa bozza."""
        for identity, record in list(self._jobs.items()):
            if record["state"] not in ("running", "done") and matches(record):
                del self._jobs[identity]

    def drop_account(self, name: str) -> None:
        with self.changed:
            self._drop(lambda r: r["account"] == name)
            self.bump()

    # ---- lato app ---------------------------------------------------------------------------

    def bump(self) -> None:
        with self.changed:
            self._version += 1
            self.changed.notify_all()

    def wait_version(self, since: int, timeout: float) -> int:
        """Long-poll: torna appena la versione è diversa da `since`, o allo scadere."""
        until = self._monotonic() + timeout
        expired = []
        with self.changed:
            while self._version == since:
                expired.extend(self._purge())
                if self._version != since:
                    break
                left = until - self._monotonic()
                if left <= 0:
                    break
                self.changed.wait(min(left, 0.5))
            version = self._version
        self._flush_history(expired)
        return version

    def pending(self) -> list:
        with self.changed:
            expired = self._purge()
            items = [
                {
                    "nonce": r["nonce"],
                    "op": r["op"],
                    "requester": r["requester"],
                    "expires": r["expires"],
                    "extensions_left": MAX_EXTENSIONS - r["extensions"],
                    "details": r["details"].decode("utf-8"),
                }
                for r in self._jobs.values()
                if r["state"] == "pending"
            ]
        self._flush_history(expired)
        return items

    def approved(self) -> list:
        """Approvate e non ancora ripetute dal bot: si eseguono solo quando lo fa, entro `expires`."""
        with self.changed:
            expired = self._purge()
            items = [
                _summary(r) for r in self._jobs.values() if r["state"] == "approved"
            ]
        self._flush_history(expired)
        return items

    def expired(self) -> list:
        with self.changed:
            expired = self._purge()
            items = list(self._expired)
        self._flush_history(expired)
        return items

    def _find(self, nonce) -> dict:
        for record in self._jobs.values():
            if record["nonce"] == nonce:
                if record["state"] != "pending":
                    raise GatewayError("ALREADY_DECIDED")
                return record
        raise GatewayError("UNKNOWN_REQUEST")

    def approve(self, nonce, signature: bytes) -> None:
        expired = []
        try:
            with self.changed:
                expired.extend(self._purge())
                record = self._find(nonce)
                message = approval_message(
                    record["requester"],
                    record["op"],
                    record["details"],
                    record["nonce"],
                    record["expires"],
                )
        finally:
            self._flush_history(expired)
        valid = verify(self._keys()[0], message, signature)  # fuori dal lock
        expired = []
        try:
            with self.changed:
                if not valid:
                    raise GatewayError("BAD_SIGNATURE")
                expired.extend(self._purge())
                if self._find(nonce) is not record:
                    raise GatewayError("UNKNOWN_REQUEST")
                record["state"] = "approved"
                self.bump()
        finally:
            self._flush_history(expired)

    def deny(self, nonce) -> None:
        """Solo da AppApi, dopo la prova della chiave di canale."""
        if not isinstance(nonce, str) or not _HEX32.fullmatch(nonce):
            raise GatewayError("INVALID_ARGUMENT")
        entries = []
        try:
            with self.changed:
                entries.extend(self._purge())
                record = self._find(nonce)
                record["state"] = "denied"
                entries.append(
                    (
                        record["account"],
                        record["tool"],
                        record["requester"],
                        "APPROVAL_DENIED",
                        DECISION,
                    )
                )
                self.bump()
        finally:
            self._flush_history(entries)

    def extend(self, nonce) -> dict:
        """Solo da AppApi, dopo la prova della chiave di canale."""
        if not isinstance(nonce, str) or not _HEX32.fullmatch(nonce):
            raise GatewayError("INVALID_ARGUMENT")
        expired = []
        try:
            with self.changed:
                expired.extend(self._purge())
                record = self._find(nonce)
                if record["extensions"] >= MAX_EXTENSIONS:
                    raise GatewayError("LIMIT_EXCEEDED")
                record["extensions"] += 1
                self._renew(record)
                self.bump()
                return {
                    "expires": record["expires"],
                    "extensions_left": MAX_EXTENSIONS - record["extensions"],
                }
        finally:
            self._flush_history(expired)

    def _has_keys(self) -> bool:
        try:
            self._load_keys()
            return True
        except (KeyError_, OSError):
            return False

    def _keys(self):
        try:
            return self._load_keys()
        except (KeyError_, OSError):
            raise GatewayError("APPROVAL_UNAVAILABLE") from None

    def auth_channel(self, op, args: bytes, ts, salt, signature: bytes) -> None:
        if self._channel_auth_fails.full():
            raise GatewayError("RATE_LIMITED")
        self._channel_auth.take()
        if (
            type(ts) is not int
            or not isinstance(salt, str)
            or not _HEX32.fullmatch(salt)
            or abs(self._clock() - ts) > CHANNEL_SKEW_SECONDS
        ):
            self._channel_auth_fails.record()
            raise GatewayError("UNAUTHORIZED")
        with self.changed:
            now = self._clock()
            self._salts = {s: until for s, until in self._salts.items() if until > now}
            if salt in self._salts:
                self._channel_auth_fails.record()
                raise GatewayError("UNAUTHORIZED")
        if not verify(self._keys()[1], channel_message(op, args, ts, salt), signature):
            self._channel_auth_fails.record()
            raise GatewayError("UNAUTHORIZED")
        with self.changed:
            now = self._clock()
            self._salts = {s: until for s, until in self._salts.items() if until > now}
            if salt in self._salts:
                self._channel_auth_fails.record()
                raise GatewayError("UNAUTHORIZED")
            self._salts[salt] = ts + 2 * CHANNEL_SKEW_SECONDS

    def new_challenge(self) -> str:
        with self.changed:
            now = self._monotonic()
            self._challenges = {c: u for c, u in self._challenges.items() if u > now}
            while len(self._challenges) >= MAX_CHALLENGES:
                del self._challenges[next(iter(self._challenges))]
            challenge = secrets.token_hex(16)
            self._challenges[challenge] = now + CHALLENGE_SECONDS
            return challenge

    def auth_admin(self, op, args: bytes, challenge, signature: bytes) -> None:
        """La sfida è del servizio e vale una volta: dopo un riavvio nessuna firma vecchia passa."""
        with self.changed:
            if (
                not isinstance(challenge, str)
                or self._challenges.get(challenge, 0) <= self._monotonic()
            ):
                raise GatewayError("UNAUTHORIZED")
        if not verify(self._keys()[0], admin_message(op, args, challenge), signature):
            raise GatewayError("BAD_SIGNATURE")
        with self.changed:
            if self._challenges.pop(challenge, None) is None:
                raise GatewayError("UNAUTHORIZED")


def _stat_tuple(info: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_size,
        info.st_mode,
        info.st_uid,
    )


def _summary(record) -> dict:
    return {k: record[k] for k in ("nonce", "op", "requester", "expires")}


def _safe(exc: Exception, op: str) -> GatewayError:
    if isinstance(exc, GatewayError):
        return exc
    # solo il tipo: il testo dell'eccezione può contenere posta o credenziali
    log.error("errore interno op=%s tipo=%s", op, type(exc).__name__)
    return GatewayError("DRAFT_STATE_UNKNOWN" if op == "create_draft" else "INTERNAL")
