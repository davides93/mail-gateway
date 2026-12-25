"""Codici di CONTRACT.md §5. I messaggi sono frasi fisse: mai testo del provider,
percorsi, indirizzi o segreti."""

MESSAGES = {
    "INVALID_ARGUMENT": "argomento non valido",
    "UNKNOWN_ACCOUNT": "account non configurato",
    "NOT_FOUND": "messaggio o allegato non trovato",
    "CURSOR_EXPIRED": "cursore scaduto: ripetere la ricerca",
    "LIMIT_EXCEEDED": "dimensione o lunghezza oltre il limite",
    "RATE_LIMITED": "troppe richieste: riprovare più tardi",
    "AUTH_REQUIRED": "l'account va ricollegato dall'amministratore",
    "PROVIDER_UNAVAILABLE": "provider non raggiungibile o richiesta rifiutata",
    "ATTACHMENTS_DISABLED": "cartella allegati non fissata o non sicura",
    "FILE_EXISTS": "il file di destinazione esiste già",
    "DRAFT_STATE_UNKNOWN": "la bozza potrebbe essere stata creata: controllare le Bozze",
    "SERVICE_UNAVAILABLE": "servizio di posta non disponibile o accesso negato",
    "UNSUPPORTED_VERSION": "versione del protocollo non supportata",
    "TOOL_DISABLED": "strumento disattivato dall'amministratore",
    "APPROVAL_PENDING": "in attesa di approvazione: ripetere la stessa identica richiesta",
    "APPROVAL_EXPIRED": "richiesta di approvazione scaduta o annullata: ripeti l'operazione se ancora necessaria",
    "APPROVAL_DENIED": "richiesta rifiutata dall'utente",
    "APPROVAL_UNAVAILABLE": "approvazione non disponibile: app non registrata",
    "CONTENT_CHANGED": "il contenuto è cambiato dopo l'approvazione: nulla consegnato",
    "UNAUTHORIZED": "app non autenticata",
    "BAD_SIGNATURE": "firma non valida",
    "UNKNOWN_REQUEST": "richiesta di approvazione inesistente o scaduta",
    "ALREADY_DECIDED": "richiesta già decisa",
    "TOOL_LOCKED": "strumento bloccato dalla configurazione di amministratore",
    "INTERNAL": "errore interno",
}
RETRYABLE = frozenset(
    {"RATE_LIMITED", "PROVIDER_UNAVAILABLE", "SERVICE_UNAVAILABLE", "APPROVAL_PENDING"}
)


class GatewayError(Exception):
    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        retry_after: int | None = None,
        expires_at: int | None = None,
    ):
        self.code = code
        self.message = message or MESSAGES[code]
        self.retry_after = retry_after
        self.expires_at = expires_at
        super().__init__(self.message)

    def as_dict(self) -> dict:
        data = {
            "code": self.code,
            "message": self.message,
            "retryable": self.code in RETRYABLE,
        }
        if self.retry_after is not None:
            data["retry_after"] = int(self.retry_after)
        if self.expires_at is not None:
            data["expires_at"] = int(self.expires_at)
        return data


class ConfigError(Exception):
    """Solo all'avvio: finisce nel log, mai al chiamante."""
