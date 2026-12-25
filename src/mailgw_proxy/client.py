import json
import socket
import uuid

from mailgw import frames
from mailgw.errors import GatewayError
from mailgw.peercred import peer_uid


class GatewayClient:
    def __init__(
        self, socket_path: str, server_uid: int | None, requester: str | None = None
    ):
        self._path = socket_path
        self._server_uid = (
            server_uid  # None = utente di servizio assente: si rifiuta tutto
        )
        self._requester = requester  # nome dichiarato: etichetta, non prova di identità

    def call(self, operation: str, params: dict) -> dict:
        request_id = str(uuid.uuid4())
        request = {"v": 1, "id": request_id, "op": operation, "params": params}
        if self._requester:
            request["requester"] = self._requester
        payload = json.dumps(request).encode()
        if len(payload) > frames.MAX_REQUEST_BYTES:
            raise GatewayError("LIMIT_EXCEEDED")
        if self._server_uid is None:
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "utente di servizio _mailgw non trovato: esegui prima install.sh",
            )
        sent = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(60)
                sock.connect(self._path)
                # Contro un socket finto: dall'altra parte deve esserci il servizio.
                if peer_uid(sock) != self._server_uid:
                    raise GatewayError(
                        "SERVICE_UNAVAILABLE", "il servizio non ha l'identità attesa"
                    )
                frames.send(sock, payload)
                sent = True
                response = json.loads(
                    frames.receive(sock, frames.MAX_RESPONSE_BYTES, 60)
                )
        except FileNotFoundError:
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "socket del servizio assente: verifica che il servizio mailgw sia avviato",
            ) from None
        except ConnectionRefusedError:
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "connessione rifiutata dal servizio di posta: riavvia il servizio mailgw",
            ) from None
        except PermissionError:
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "accesso al socket negato: aggiungi l'utente al gruppo mailgwclients e riavvia la sessione",
            ) from None
        except TimeoutError:
            if sent and operation == "create_draft":
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "tempo scaduto (60s) in attesa del servizio di posta: riprova",
            ) from None
        except ValueError:
            if sent and operation == "create_draft":
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None
            raise GatewayError(
                "SERVICE_UNAVAILABLE",
                "risposta non valida dal servizio di posta: controlla il log del servizio",
            ) from None
        except OSError:
            if sent and operation == "create_draft":
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None
            raise GatewayError("SERVICE_UNAVAILABLE") from None
        if not response.get("ok"):
            error = response.get("error", {})
            retry_after = error.get("retry_after")
            expires_at = error.get("expires_at")
            raise GatewayError(
                error.get("code", "INTERNAL"),
                error.get("message", "errore"),
                retry_after=retry_after if type(retry_after) is int else None,
                expires_at=expires_at if type(expires_at) is int else None,
            )
        return response["result"]
