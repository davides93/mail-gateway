"""Server su socket Unix. Una richiesta per connessione (CONTRACT.md §2)."""

import json
import logging
import os
import socket
import stat
import threading

from . import frames
from .appapi import OPS as APP_OPS
from .errors import ConfigError, GatewayError
from .peercred import peer_uid
from .service import SCHEMA, MailService

log = logging.getLogger("mailgw")

REQUEST_DEADLINE = 10.0
CONTROL_PLANE_READ_DEADLINE = 2.0
RESPONSE_DEADLINE = 10.0
MAX_CONCURRENT = 4
MAX_CONCURRENT_GATE = (
    32  # col gate le chiamate restano aperte in attesa (i limiti veri sono lì)
)
MAX_CONCURRENT_APP = 8  # slot riservati al piano di controllo (MailGateway.app)


class UnixServer:
    def __init__(
        self,
        path: str,
        service: MailService,
        allowed_uids,
        gid: int | None = None,
        peer_uid_of=peer_uid,
        app_api=None,
        app_uid: int | None = None,
    ):
        """Con `app_api` ogni richiesta passa dal gate; senza, va diritta al servizio (solo test)."""
        if not allowed_uids:
            raise ConfigError("allowed_uids vuoto")
        self.path = path
        self._service = service
        self._app = app_api
        self._allowed = frozenset(allowed_uids)
        self._app_uid = app_uid
        self._gid = gid
        self._peer_uid_of = peer_uid_of
        self._bot_limit = MAX_CONCURRENT_GATE if app_api else MAX_CONCURRENT
        self._app_limit = MAX_CONCURRENT_APP if app_api else 0
        self._slot_lock = threading.Lock()
        self._bot_active = 0
        self._app_active = 0
        self._uid_active: dict[int, int] = {}
        self._stop = threading.Event()
        self._sock: socket.socket | None = None

    def bind(self) -> None:
        parent = os.stat(os.path.dirname(self.path))
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ConfigError(
                "la cartella del socket deve essere del servizio "
                "e non scrivibile da altri"
            )
        try:
            existing = os.lstat(self.path)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(existing.st_mode):
                raise ConfigError("il percorso del socket esiste e non è un socket")
            os.unlink(self.path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o117)
        try:
            sock.bind(self.path)
        finally:
            os.umask(old_umask)
        if self._gid is not None:
            os.chown(self.path, -1, self._gid)
        os.chmod(self.path, 0o660)
        sock.listen(max(64, self._bot_limit + self._app_limit))
        sock.settimeout(0.2)
        self._sock = sock

    def _acquire_slot(self, uid: int) -> tuple[str, bool] | None:
        """Alloca uno slot. Ritorna `(pool, control_plane_only)` oppure `None` se saturo."""
        with self._slot_lock:
            if self._app is None:
                if self._bot_active < self._bot_limit:
                    self._bot_active += 1
                    self._uid_active[uid] = self._uid_active.get(uid, 0) + 1
                    return "bot", False
                return None

            if self._app_uid is not None:
                if uid == self._app_uid:
                    if self._app_active < self._app_limit:
                        self._app_active += 1
                        self._uid_active[uid] = self._uid_active.get(uid, 0) + 1
                        return "app", False
                    return None
                if self._bot_active < self._bot_limit:
                    self._bot_active += 1
                    self._uid_active[uid] = self._uid_active.get(uid, 0) + 1
                    return "bot", False
                return None

            if self._bot_active < self._bot_limit:
                self._bot_active += 1
                self._uid_active[uid] = self._uid_active.get(uid, 0) + 1
                return "bot", False
            if (
                len(self._allowed) > 1
                and self._uid_active.get(uid, 0) >= self._bot_limit
            ):
                return None
            if self._app_active < self._app_limit:
                self._app_active += 1
                self._uid_active[uid] = self._uid_active.get(uid, 0) + 1
                return "app", True
            return None

    def _release_slot(self, pool: str, uid: int) -> None:
        with self._slot_lock:
            if pool == "app":
                self._app_active -= 1
            else:
                self._bot_active -= 1
            remaining = self._uid_active.get(uid, 1) - 1
            if remaining <= 0:
                self._uid_active.pop(uid, None)
            else:
                self._uid_active[uid] = remaining

    def serve_forever(self) -> None:
        assert self._sock is not None, "bind() prima di serve_forever()"
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except TimeoutError:
                    continue
                try:
                    uid = self._peer_uid_of(conn)
                except OSError:
                    log.warning("rifiutato: peer non verificabile")
                    conn.close()
                    continue
                if uid not in self._allowed:
                    log.warning("rifiutato: uid=%s non autorizzato", uid)
                    conn.close()
                    continue
                slot = self._acquire_slot(uid)
                if slot is None:
                    log.warning("connessione rifiutata: troppe richieste contemporanee")
                    conn.close()
                    continue
                pool, control_plane_only = slot
                try:
                    threading.Thread(
                        target=self._handle,
                        args=(conn, uid, pool, control_plane_only),
                        daemon=True,
                    ).start()
                except BaseException:
                    self._release_slot(pool, uid)
                    conn.close()
                    raise
        finally:
            self._sock.close()
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass

    def stop(self) -> None:
        self._stop.set()

    def _handle(
        self, conn: socket.socket, uid: int, pool: str, control_plane_only: bool
    ) -> None:
        try:
            with conn:
                read_deadline = (
                    CONTROL_PLANE_READ_DEADLINE
                    if control_plane_only
                    else REQUEST_DEADLINE
                )
                conn.settimeout(read_deadline)
                self._respond(
                    conn,
                    uid,
                    read_deadline=read_deadline,
                    control_plane_only=control_plane_only,
                )
        except OSError as exc:
            log.info("connessione interrotta (%s)", type(exc).__name__)
        finally:
            self._release_slot(pool, uid)

    def _respond(
        self,
        conn: socket.socket,
        uid: int,
        *,
        read_deadline: float = REQUEST_DEADLINE,
        control_plane_only: bool = False,
    ) -> None:
        operation, account, request_id = "?", "-", None
        try:
            request = self._read_request(conn, read_deadline)
            request_id = (
                request.get("id") if isinstance(request.get("id"), str) else None
            )
            request_id = request_id[:64] if request_id else None
            if request.get("v") != 1:
                raise GatewayError("UNSUPPORTED_VERSION")
            if set(request) - {"v", "id", "op", "params", "requester"}:
                raise GatewayError("INVALID_ARGUMENT", "campi non ammessi")
            op, params = request.get("op"), request.get("params", {})
            if isinstance(op, str) and (op in SCHEMA or op in APP_OPS):
                operation = op
            # Nel log entrano solo nomi di account configurati.
            if isinstance(params, dict) and self._service.has_account(
                params.get("account_id")
            ):
                account = params["account_id"]
            if control_plane_only and not (isinstance(op, str) and op in APP_OPS):
                raise GatewayError("RATE_LIMITED")
            if self._app is None:
                result = self._service.dispatch(op, params)
            elif isinstance(op, str) and op.startswith("app_"):
                result = self._app.handle(op, params)
            else:
                result = self._app.gate.dispatch(op, params, request.get("requester"))
            response = {"ok": True, "result": result}
            outcome = "ok"
        except GatewayError as exc:
            response, outcome = {"ok": False, "error": exc.as_dict()}, exc.code
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            LookupError,
            RuntimeError,
        ) as exc:
            # Solo il tipo: il testo dell'eccezione può contenere posta o credenziali.
            log.error("errore interno op=%s tipo=%s", operation, type(exc).__name__)
            response, outcome = (
                {"ok": False, "error": GatewayError("INTERNAL").as_dict()},
                "INTERNAL",
            )
        payload = json.dumps({"v": 1, "id": request_id, **response}).encode()
        if len(payload) > frames.MAX_RESPONSE_BYTES:
            outcome = "LIMIT_EXCEEDED"
            payload = json.dumps(
                {
                    "v": 1,
                    "id": request_id,
                    "ok": False,
                    "error": GatewayError(outcome).as_dict(),
                }
            ).encode()
        conn.settimeout(RESPONSE_DEADLINE)
        frames.send(conn, payload)
        log.info(
            "uid=%s op=%s account=%s esito=%s byte=%d",
            uid,
            operation,
            account,
            outcome,
            len(payload),
        )

    @staticmethod
    def _read_request(conn: socket.socket, deadline: float = REQUEST_DEADLINE) -> dict:
        try:
            data = frames.receive(conn, frames.MAX_REQUEST_BYTES, deadline)
        except ValueError:
            raise GatewayError("LIMIT_EXCEEDED") from None
        try:
            request = json.loads(data)
        except (ValueError, RecursionError):
            raise GatewayError("INVALID_ARGUMENT", "JSON non valido") from None
        if not isinstance(request, dict):
            raise GatewayError("INVALID_ARGUMENT", "richiesta non valida")
        return request
