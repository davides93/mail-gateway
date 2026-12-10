"""Codici di CONTRACT.md §5. I messaggi sono frasi fisse: mai testo del provider,
percorsi, indirizzi o segreti."""

MESSAGES = {
    "INVALID_ARGUMENT": "argomento non valido",
    "UNKNOWN_ACCOUNT": "account non configurato",
    "NOT_FOUND": "messaggio o allegato non trovato",
    "CURSOR_EXPIRED": "cursore scaduto: ripetere la ricerca",
    "LIMIT_EXCEEDED": "dimensione o lunghezza oltre il limite",
    "RATE_LIMITED": "troppe richieste: riprovare più tardi",
    "AUTH_REQUIRED": "l'account va ricollegato da Davide",
    "PROVIDER_UNAVAILABLE": "provider non raggiungibile o richiesta rifiutata",
    "ATTACHMENTS_DISABLED": "cartella allegati non fissata o non sicura",
    "FILE_EXISTS": "il file di destinazione esiste già",
    "DRAFT_STATE_UNKNOWN": "la bozza potrebbe essere stata creata: controllare le Bozze",
    "SERVICE_UNAVAILABLE": "servizio di posta non disponibile o accesso negato",
    "UNSUPPORTED_VERSION": "versione del protocollo non supportata",
    "TOOL_DISABLED": "strumento disattivato da Davide",
    "INTERNAL": "errore interno",
}
RETRYABLE = frozenset({"RATE_LIMITED", "PROVIDER_UNAVAILABLE", "SERVICE_UNAVAILABLE"})


class GatewayError(Exception):
    def __init__(self, code: str, message: str | None = None):
        self.code = code
        self.message = message or MESSAGES[code]
        super().__init__(self.message)

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "retryable": self.code in RETRYABLE}


class ConfigError(Exception):
    """Solo all'avvio: finisce nel log, mai al chiamante."""
