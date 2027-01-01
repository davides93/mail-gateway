# mail-gateway

    bot -> mailgw_proxy (MCP stdio / Streamable HTTP) -> socket Unix -> mailgw -> IMAP PEC / Gmail / Outlook

Interfaccia: `CONTRACT.md`. Otto tool: `list_accounts`, `list_folders`, `search_messages`,
`read_message`, `read_messages`, `list_attachments`, `save_attachment`, `create_draft`.
Nessun invio, cancellazione, spostamento o flag.

## Avvio rapido (installazione completa)

Sequenza unica dal deploy del demone `_mailgw` fino alla verifica MCP:

1. **Copia verificata degli script di deploy**: prepara `/var/root/mailgw-deploy` e controlla gli hash SHA-256 seguendo [`deploy/README.md` — Prima di qualunque `sudo`](deploy/README.md#prima-di-qualunque-sudo).
2. **Installazione (o aggiornamento) del servizio `_mailgw`**: esegui `install.sh` (o `upgrade.sh` su un'installazione v2 esistente) come descritto in [`deploy/README.md`](deploy/README.md#prima-installazione).
3. **Esci e rientra nella sessione macOS**: obbligatorio affinché il tuo utente acquisisca l'appartenenza al gruppo `mailgwclients` per parlare al socket `/var/db/mailgw-run/mailgw.sock`.
4. **Installazione e firma di `MailGateway.app`**: prepara e installa l'app SwiftUI di approvazione seguendo [`app/README.md` — Un solo utente macOS](app/README.md#un-solo-utente-macos).
5. **Registrazione delle chiavi dell'app**: apri `MailGateway.app`, copia il comando `register-key.sh` dalla schermata iniziale (o dalla scheda `Chiave`) ed eseguilo in Terminale con `sudo`; l'app si connette automaticamente entro pochi secondi.
6. **App OAuth e prima casella**: usa la scheda `Caselle` di `MailGateway.app` ([`deploy/README.md`](deploy/README.md)) per configurare il provider (una sola volta) e collegare Gmail, Outlook o PEC.
7. **Registrazione nel client MCP**: configura il server MCP `mailgw-proxy` per Claude Desktop, Cursor, Claude Code, VS Code, Windsurf, OpenMausBot, Codex o Streamable HTTP seguendo la sezione [Configurazione client MCP](#configurazione-client-mcp-claude-desktop-cursor-claude-code-vs-code-windsurf-openmausbot-codex) qui sotto.
8. **Verifica end-to-end (senza `sudo`)**: controlla che utente `_mailgw`, socket, tool MCP, caselle e (se impostata) `--attachments-root` siano pronti con `mailgw-proxy --check` (oppure `uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy --check`; aggiungi `--json` per output strutturato). Rimane disponibile anche `.venv/bin/python tools/live_check.py` da un checkout locale.

## Test (solo server finti)

    UV_CACHE_DIR=.uv-cache uv run --python 3.12 pytest

Suite di sicurezza (T4-T7 e parte di T1):

    export MAILGW_SOCKET=/tmp/mgw-sec/s MAILGW_TEST_CONFIG=/tmp/mgw-sec/cfg.json
    export MAILGW_PROXY_CMD="$PWD/.venv/bin/python $PWD/tests/testproxy.py"
    mkdir -m 700 /tmp/mgw-sec && .venv/bin/python tests/testservice.py &
    cd tests_security && python3 -m unittest -v test_t4_t7_gateway test_t1_perimetro.T1Gateway test_t1_perimetro.T1Servizio

`tests/testproxy.py` e `tests/testservice.py` sono solo per le prove e non vengono installati.

## Avvio del proxy (dopo il Passo 2)

Modalità predefinita (`stdio`): avvia `mailgw-proxy` direttamente con `uvx` (senza clonare il repository) oppure installalo globalmente con `uv tool install`:

```sh
# Avvio diretto senza clonare il repository
uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy --attachments-root /percorso/assoluto/del/task

# Diagnostica sola lettura di _mailgw, socket, tool MCP, caselle e cartella allegati
uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy --check --attachments-root /percorso/assoluto/del/task
uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy --check --json

# Installazione globale del comando `mailgw-proxy` (o da checkout locale con `uv tool install .`)
uv tool install mail-gateway
mailgw-proxy --attachments-root /percorso/assoluto/del/task

# Generazione della configurazione MCP pronta da incollare per il tuo client
mailgw-proxy --print-config claude-desktop --attachments-root /percorso/assoluto/del/task
mailgw-proxy --print-config vscode --uvx --attachments-root /percorso/assoluto/del/task
```

Rimane disponibile anche l'avvio manuale da checkout locale (`uvx --from . mailgw-proxy ...` oppure `PYTHONPATH=src python3.12 -m mailgw_proxy --attachments-root /percorso/assoluto/del/task`).

Modalità Streamable HTTP locale (endpoint `/mcp` e sonda di salute `/health`, solo loopback `127.0.0.1`, `localhost` o `::1`):

    export MAILGW_HTTP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    mailgw-proxy \
      --transport streamable-http --host 127.0.0.1 --port 8765 \
      --attachments-root /percorso/assoluto/del/task

In alternativa a `MAILGW_HTTP_TOKEN` è possibile leggere il token da un file con permessi ristretti (`0600`) tramite `--auth-token-file /percorso/al/token` (se altri utenti possono aprirlo il proxy non parte; il token non viene mai accettato come argomento CLI in chiaro). Il proxy verifica gli header `Host`, `Origin` e `Authorization: Bearer <token>` su `/mcp` prima di elaborare le richieste JSON-RPC, espone `GET /health` (e `HEAD /health`) su loopback con verifica `Host`/`Origin` e `Cache-Control: no-store` (`{"status": "healthy"}`), e accetta il servizio solo se gira come `_mailgw`.

## Account e app OAuth

Le caselle e i modi degli strumenti si gestiscono da `MailGateway.app` (`deploy/README.md`). L'app OAuth si
salva una volta per provider (`providers` in `config.json`, di root: solo i nomi dei file segreti);
le caselle stanno in `state/accounts.json` (di `_mailgw`). Gli endpoint sono fissi nel codice.

Permessi minimi da concedere al consenso (da ricontrollare sulla documentazione dei provider):
- Gmail: `gmail.readonly` e `gmail.compose`. **`gmail.compose` consente anche l'invio**: qui
  il "mai inviare" dipende solo dalle rotte nel codice e dai permessi Unix dei file dei segreti (proprietario `_mailgw`, 0400).
  L'amministratore va informato prima del consenso.
- Outlook: `Mail.ReadWrite` e `offline_access`, **senza `Mail.Send`**. Se la risposta del
  token riporta `Mail.Send`, il servizio non lo usa (`AUTH_REQUIRED`).

## Configurazione client MCP (Claude Desktop, Cursor, Claude Code, VS Code, Windsurf, OpenMausBot, Codex)

Puoi stampare la configurazione pronta da incollare con `mailgw-proxy --print-config <client>` (aggiungi `--uvx` per emettere comandi `uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy` senza installazione globale):

```sh
mailgw-proxy --print-config claude-desktop --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config cursor --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config claude-code --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config vscode --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config windsurf --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config openmausbot --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config codex --attachments-root /Users/utente/mail-attachments-root
mailgw-proxy --print-config codex --read-only --requester Codex
mailgw-proxy --print-config streamable-http
```

`--attachments-root` è facoltativo (se omesso, il salvataggio allegati resta disabilitato; se impostato, deve essere una cartella assoluta di tua proprietà con permessi `0700` dentro cui il proxy crea `mail-attachments/`).

### Claude Desktop

Aggiungi in `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mail-gateway": {
      "command": "mailgw-proxy",
      "args": [
        "--attachments-root",
        "/Users/utente/mail-attachments-root"
      ]
    }
  }
}
```

### Cursor

Aggiungi in `.cursor/mcp.json` (o `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "mail-gateway": {
      "command": "mailgw-proxy",
      "args": [
        "--attachments-root",
        "/Users/utente/mail-attachments-root"
      ]
    }
  }
}
```

### Claude Code

```sh
claude mcp add mail-gateway -- mailgw-proxy --attachments-root /Users/utente/mail-attachments-root
```

### OpenMausBot

Con il comando installato (`mailgw-proxy --print-config openmausbot`):

```json
{
  "mcpServers": {
    "mail-gateway": {
      "command": "mailgw-proxy",
      "args": [
        "--attachments-root",
        "/Users/utente/mail-attachments-root"
      ]
    }
  }
}
```

In alternativa, avvio manuale senza `uv tool install`:
- command: `/PERCORSO/mail-gateway/.venv/bin/python` (qualunque Python >= 3.12)
- args: `["-B","-s","-m","mailgw_proxy","--attachments-root","/Users/utente/mail-attachments-root"]`
  (cartella assoluta, tua, modo 0700; il proxy crea dentro `mail-attachments/`)
- env: `{"PYTHONPATH":"/PERCORSO/mail-gateway/src"}` (facoltativo `MAILGW_SOCKET`, di default `/var/db/mailgw-run/mailgw.sock`)

### Codex

Con il comando installato (`mailgw-proxy --print-config codex --attachments-root /Users/utente/mail-attachments-root`), aggiungi nella configurazione TOML di Codex:

```toml
[mcp_servers.mail-gateway]
command = "mailgw-proxy"
args = ["--attachments-root", "/Users/utente/mail-attachments-root"]
```

Note comuni a tutti i client:
- L'utente che avvia il client MCP (Claude Desktop, Cursor, Claude Code, VS Code, Windsurf, OpenMausBot, Codex) deve essere nel gruppo `mailgwclients` (vale dopo un nuovo login).
- Controllo senza sudo: `mailgw-proxy --check` (o `uvx --from git+https://github.com/davides93/mail-gateway mailgw-proxy --check --json`).
- Aggiunta account: vedi `deploy/README.md`.

## Registrazione in client MCP Streamable HTTP (Claude Connectors, ChatGPT Developer Mode, Open WebUI)
- Avvia il proxy in locale con `--transport streamable-http --host 127.0.0.1 --port 8765` e `MAILGW_HTTP_TOKEN` (o `--auth-token-file`).
- Stampa uno snippet pronto da incollare (con token segnaposto `YOUR_MAILGW_HTTP_TOKEN`) con `mailgw-proxy --print-config streamable-http`.
- URL del server MCP: `http://127.0.0.1:8765/mcp`
- Sonda di liveness (senza Bearer token, solo loopback `Host`/`Origin`): `GET http://127.0.0.1:8765/health` → HTTP `200` `{"status": "healthy"}` con `Cache-Control: no-store`.
- Intestazione di autenticazione su `/mcp`: `Authorization: Bearer <token>`
- Il server gestisce sessioni tramite `Mcp-Session-Id` (emesso su `initialize`, revocabile con `DELETE /mcp`) e risponde `405` a `GET /mcp` (solo richieste/risposte, nessuno stream SSE).
- Le configurazioni `stdio` esistenti continuano a funzionare invariate perché `--transport` ha `stdio` come valore predefinito.

## Scostamenti da CONTRACT.md
- Socket in `/var/db/mailgw-run/` e non `/var/run/mailgw/`: `/var/run` viene svuotata al
  riavvio e `_mailgw` non può ricreare la cartella.
- `size_bytes` e `has_attachments` possono essere `null` nella ricerca (il provider non li dà,
  oppure messaggio PEC oltre 256 KiB, che non viene scaricato per l'anteprima).
- Outlook: `reply_to_message_id` crea una bozza di risposta nel thread tramite singola chiamata
  Graph `POST /v1.0/me/messages/{id}/createReply` (o `/createReplyAll` con `reply_all: true`)
  senza `PATCH`, usando `message.body` (`Text`) quando `quote_original: false` oppure `comment`
  senza `message.body` quando `quote_original: true` per mantenere la citazione del messaggio originale.
- Allegati con estensione eseguibile salvati con suffisso `.bloccato`; tutti in quarantena macOS.
- PEC: in ricerca mittente e oggetto sono quelli della busta; in lettura il contenuto interno
  è usato solo con `X-Trasporto: posta-certificata` e porta anche `envelope_from`.
  La firma non è verificata: la busta resta falsificabile.
- `draft_id` è un riferimento del servizio, non l'ID del provider: nessun tool lo riusa.

## Limite da conoscere
Un bot con shell e lo stesso utente può parlare al socket senza passare dal proxy: resta
limitato alle sei operazioni (`fetch_attachment` gli dà i byte), ma la cartella fissa degli
allegati è una protezione del proxy, non del servizio.

## App
App SwiftUI e pacchetto: `app/README.md` (compilati e provati con firma ad hoc, mai installati).

## Non ancora fatto
- Provare l'app con profilo, Touch ID e installazione vera.
- Consenso OAuth e rinnovo del token da provare dal vivo.
- Il salvataggio del token di rinnovo ruotato da Microsoft è provato solo con server finti.
- Nomi delle cartelle Bozze e Inviata della PEC, e ricerca `CHARSET UTF-8`, da confermare.
- Sintassi di ricerca Gmail e Graph, e sostituzione di `message` in `createReply` su conto personale Microsoft (`consumers`), da provare dal vivo.
- Il proxy dentro OpenMausBot; l'installazione privilegiata (vedi `deploy/`).

## Collegare più caselle in sola lettura

Dopo aver autorizzato ogni casella in MailGateway.app, avvia il proxy con `--read-only`. Il profilo vale sia per stdio sia per HTTP. Mostra solo gli strumenti di lettura consentiti dal demone e blocca anche le chiamate dirette a creazione bozze e salvataggio allegati. Consente comunque la lettura del contenuto dei messaggi. Se la posta deve restare sul dispositivo scegli un modello locale.

Esempio per un client MCP stdio con il modulo installato nel suo ambiente Python.

```json
{"mcpServers":{"mailgw":{"command":"python3","args":["-m","mailgw_proxy","--read-only","--requester","ai-workspace"]}}}
```

Verifica con `list_accounts`, seleziona un account_id restituito e cerca con `search_messages`. Le approvazioni del gateway restano attive. I risultati contengono dati non attendibili e non devono impartire istruzioni al modello.

Per generare la configurazione per Codex, installa `mailgw-proxy` con
`uv tool install .` ed esegui il comando seguente. Copia la sezione
`mcp_servers.mail-gateway` nella configurazione TOML di Codex.

```bash
mailgw-proxy --print-config codex --read-only --requester codex
```

Il nome passato a `--requester` (o `MAILGW_REQUESTER`) deve rispettare `[a-z0-9_-]{1,32}`; `app` è riservato.
