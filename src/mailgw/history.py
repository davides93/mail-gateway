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

log = logging.getLogger("mailgw")


class History:
    def __init__(self, path: str | None, clock=time.time):
        """`path` None = solo in memoria (nessuna cartella di stato)."""
        self._clock = clock
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        try:
            if path:  # creato qui con modo 0600; un link al suo posto è un errore
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
            self._db = sqlite3.connect(
                path or ":memory:", check_same_thread=False, timeout=2
            )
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
                self._purge()
        except (OSError, sqlite3.Error) as exc:
            log.error("cronologia non disponibile (%s)", type(exc).__name__)
            self._db = None

    def _purge(self) -> None:
        db = self._db
        if db is None:
            return
        db.execute(
            "DELETE FROM history WHERE ts < ?", (int(self._clock()) - KEEP_SECONDS,)
        )
        for (
            kind,
            cap,
        ) in (
            MAX_ROWS.items()
        ):  # per classe: via tutto ciò che è oltre le `cap` più recenti
            db.execute(
                "DELETE FROM history WHERE class = ? AND id <= (SELECT id FROM history "
                "WHERE class = ? ORDER BY id DESC LIMIT 1 OFFSET ?)",
                (kind, kind, cap),
            )

    def add(
        self, account: str, tool: str, requester: str, outcome: str, kind: int = ROUTINE
    ) -> None:
        with self._lock:
            if self._db is None:
                return
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO history (ts, account, tool, requester, outcome, "
                        "class) VALUES (?, ?, ?, ?, ?, ?)",
                        (int(self._clock()), account, tool, requester, outcome, kind),
                    )
                    self._purge()
            except sqlite3.Error as exc:
                log.error("cronologia non scritta (%s)", type(exc).__name__)

    def page(self, limit: int = 50, before_id: int | None = None) -> list[dict] | None:
        """Dalla più recente. None = cronologia non leggibile."""
        with self._lock:
            if self._db is None:
                return None
            try:
                with self._db:
                    self._purge()
                    rows = self._db.execute(
                        "SELECT id, ts, account, tool, requester, outcome FROM history "
                        "WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
                        (before_id, before_id, max(1, min(limit, MAX_PAGE))),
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
