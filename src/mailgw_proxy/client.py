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
        except (OSError, ValueError):
            if sent and operation == "create_draft":
                raise GatewayError("DRAFT_STATE_UNKNOWN") from None
            raise GatewayError("SERVICE_UNAVAILABLE") from None
        if not response.get("ok"):
            error = response.get("error", {})
            raise GatewayError(
                error.get("code", "INTERNAL"), error.get("message", "errore")
            )
        return response["result"]
