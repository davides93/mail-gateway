"""Cronologia degli ultimi 90 giorni: ora, casella, strumento, richiedente dichiarato, esito.

Nient'altro entra qui: mai oggetto, destinatari, testo, nomi di allegati o token. Un guasto del
database non ferma il servizio: si perde la riga e nel log resta il tipo di errore.
"""

import logging
import os
import sqlite3
import threading
import time

KEEP_SECONDS = 90 * 24 * 3600
# Tre classi con tetti separati: una raffica in una classe non espelle le righe delle altre.
ROUTINE, REQUEST, DECISION = 0, 1, 2
MAX_ROWS = {
    ROUTINE: 30_000,  # letture libere, rifiuti per limite o per richiesta non valida
    REQUEST: 10_000,  # richieste arrivate all'app, o scadute senza risposta
    DECISION: 50_000,  # approvate, rifiutate, scritture, cambi di configurazione
}
MAX_PAGE = 200
AGE_PURGE_INTERVAL = 60

log = logging.getLogger("mailgw")


class History:
    def __init__(
        self,
        path: str | None,
        clock=time.time,
        age_purge_interval: float = AGE_PURGE_INTERVAL,
    ):
        """`path` None = solo in memoria (nessuna cartella di stato)."""
        self._clock = clock
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        self._counts: dict[int, int] = {}
        self._age_purge_interval = age_purge_interval
        self._last_age_purge: float | None = None
        try:
            if path:  # creato qui con modo 0600; un link al suo posto è un errore
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
            self._db = sqlite3.connect(
                path or ":memory:", check_same_thread=False, timeout=2
            )
            self._db.execute("PRAGMA busy_timeout=2000")
            if path:
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=NORMAL")
            now = self._clock()
            with self._db:
                self._db.execute(
                    "CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY "
                    "AUTOINCREMENT, ts INTEGER, account TEXT, tool TEXT, "
                    "requester TEXT, outcome TEXT, class INTEGER NOT NULL)"
                )
                self._db.execute(
                    "CREATE INDEX IF NOT EXISTS history_ts ON history (ts)"
                )
                self._db.execute(
                    "CREATE INDEX IF NOT EXISTS history_class ON history (class, id)"
                )
                self._db.execute(
                    "DELETE FROM history WHERE ts < ?", (int(now) - KEEP_SECONDS,)
                )
                counts = self._load_counts()
                for kind in MAX_ROWS:
                    counts[kind] = self._prune_class(kind, counts.get(kind, 0))
            self._counts = counts
            self._last_age_purge = now
        except (OSError, sqlite3.Error) as exc:
            log.error("cronologia non disponibile (%s)", type(exc).__name__)
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
            self._db = None

    def _load_counts(self) -> dict[int, int]:
        db = self._db
        if db is None:
            return {}
        rows = db.execute(
            "SELECT class, COUNT(*) FROM history GROUP BY class"
        ).fetchall()
        return {kind: count for kind, count in rows}

    def _prune_class(self, kind: int, count: int) -> int:
        db = self._db
        if db is None:
            return count
        cap = MAX_ROWS.get(kind)
        if cap is not None and count > cap:
            cur = db.execute(
                "DELETE FROM history WHERE id IN "
                "(SELECT id FROM history WHERE class = ? ORDER BY id ASC LIMIT ?)",
                (kind, count - cap),
            )
            return max(0, count - cur.rowcount)
        return count

    def add(
        self, account: str, tool: str, requester: str, outcome: str, kind: int = ROUTINE
    ) -> None:
        with self._lock:
            if self._db is None:
                return
            try:
                now = self._clock()
                now_ts = int(now)
                counts = dict(self._counts)
                last_age_purge = self._last_age_purge
                with self._db:
                    self._db.execute(
                        "INSERT INTO history (ts, account, tool, requester, outcome, "
                        "class) VALUES (?, ?, ?, ?, ?, ?)",
                        (now_ts, account, tool, requester, outcome, kind),
                    )
                    counts[kind] = counts.get(kind, 0) + 1
                    if (
                        last_age_purge is None
                        or now - last_age_purge >= self._age_purge_interval
                    ):
                        cur = self._db.execute(
                            "DELETE FROM history WHERE ts < ?", (now_ts - KEEP_SECONDS,)
                        )
                        last_age_purge = now
                        if cur.rowcount > 0:
                            counts = self._load_counts()
                    counts[kind] = self._prune_class(kind, counts.get(kind, 0))
                self._counts = counts
                self._last_age_purge = last_age_purge
            except sqlite3.Error as exc:
                log.error("cronologia non scritta (%s)", type(exc).__name__)

    def page(self, limit: int = 50, before_id: int | None = None) -> list[dict] | None:
        """Dalla più recente. None = cronologia non leggibile."""
        with self._lock:
            if self._db is None:
                return None
            try:
                cutoff = int(self._clock()) - KEEP_SECONDS
                capped = max(1, min(limit, MAX_PAGE))
                if before_id is None:
                    rows = self._db.execute(
                        "SELECT id, ts, account, tool, requester, outcome FROM history "
                        "WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                        (cutoff, capped),
                    ).fetchall()
                else:
                    rows = self._db.execute(
                        "SELECT id, ts, account, tool, requester, outcome FROM history "
                        "WHERE id < ? AND ts >= ? ORDER BY id DESC LIMIT ?",
                        (before_id, cutoff, capped),
                    ).fetchall()
            except sqlite3.Error:
                return None
        return [
            dict(
                zip(
                    ("id", "ts", "account", "tool", "requester", "outcome"),
                    r,
                    strict=True,
                )
            )
            for r in rows
        ]
