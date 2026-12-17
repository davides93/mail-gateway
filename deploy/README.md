# Installazione e uso (macOS)

I segreti sono file in `/Library/Application Support/mailgw/secrets/` (di `_mailgw`, 0400, cartella
0700). Il tuo utente (e quindi i bot) non li legge.

## Prima di qualunque `sudo`
Mai `sudo` su un file dentro il progetto: si copia in un'area di root e si verifica lì.

    sudo install -d -o root -g wheel -m 0700 /var/root/mailgw-deploy
    sudo install -o root -g wheel -m 0700 deploy/install.sh deploy/upgrade.sh deploy/manifest.sh deploy/uninstall.sh deploy/set-tools.sh /var/root/mailgw-deploy/
    sudo sh -c 'shasum -a 256 /var/root/mailgw-deploy/*.sh'   # devono coincidere con la review

Il codice installato è coperto dal manifest: `bash deploy/manifest.sh | shasum -a 256`
(servizio, plist, launcher e sorgente della mini-app). Va annotato alla review.

## Aggiornare un'installazione v2 esistente
    sudo /var/root/mailgw-deploy/upgrade.sh --execute /PERCORSO/mail-gateway MANIFEST_SHA256

Alias italiano compatibile: `--esegui`.

Aggiorna il codice, crea `state/`, aggiunge `accounts_file` e `providers` a `config.json`, copia
`gmail1-id` / `gmail1-secret` (se ci sono) in `google-client-id` / `google-client-secret`, riavvia e
installa la mini-app. Se il servizio non riparte, ripristina codice e configurazione precedenti.
Gli originali dei segreti restano.

## Prima installazione
    sudo /var/root/mailgw-deploy/install.sh --execute PROJECT MANIFEST_SHA256 PYTHON_TAR_GZ PYTHON_SHA256 CLIENT_UID

Alias italiano compatibile: `--esegui`.

`PYTHON_TAR_GZ` è una build "install_only" di python-build-standalone (>= 3.12), con l'hash
pubblicato dall'editore. Poi esci e rientra nella sessione (gruppo `mailgwclients`).

## Collegare le caselle (senza terminale)
Apri **/Library/Application Support/mailgw/Configura Mail Gateway.app**, autorizza con la password di amministratore e usa la
pagina che si apre nel browser.

- **App OAuth, una sola volta per provider.** Google: client OAuth "App desktop" con Gmail API;
  stato **In production** (in "Test" i token scadono dopo 7 giorni). Microsoft: app registrata come
  client pubblico con redirect `http://localhost/oauth/callback`, permessi `Mail.ReadWrite` e `offline_access`,
  **senza `Mail.Send`**.
- **Caselle:** nome breve, "Accedi con Google / Microsoft", consenso. Dopo un aggiornamento anche
  `gmail1` va collegata così (un login).
- **PEC:** server, cartella bozze e password; il login è provato prima di salvare.
- **Strumenti attivi:** i 6 interruttori; vale dalla richiesta successiva.
- Il login Google / Microsoft si apre in una nuova scheda: finito, torna a quella di prima e premi
  "Aggiorna".
- La pagina si chiude dopo 5 minuti di inattività o con "Chiudi". Riaprendo l'app se ne crea una nuova.

## Tetto agli strumenti (facoltativo)
`sudo /var/root/mailgw-deploy/set-tools.sh show|all|set ELENCO|set none` scrive `enabled_tools` in
`config.json` (di root). È il limite massimo: la pagina può solo spegnere dentro quel limite.
Spegnere `create_draft` e `save_attachment` dà sola lettura; il servizio risponde `TOOL_DISABLED`
anche a chi parla direttamente al socket.

## Rimozione
`sudo /var/root/mailgw-deploy/uninstall.sh --execute` (alias italiano: `--esegui`).

## Installazione con un solo utente (`one-user.sh`)
Comandi canonici in inglese: `app-hash`, `prepare`, `upgrade`, `restore`, `remove-app`
(alias italiani compatibili: `impronta-app`, `prepara`, `aggiorna`, `ripristina`, `rimuovi-app`).

## Limiti noti
- `gmail.compose` consente tecnicamente anche l'invio: "mai inviare" lo garantisce il codice.
- La richiesta di amministratore protegge l'apertura della pagina. `Configura Mail Gateway.app` è
  installata in `/Library/Application Support/mailgw/Configura Mail Gateway.app` (di `root:wheel`,
  non scrivibile dagli amministratori), ma un programma del tuo utente può comunque mostrare una
  finestra simile: autorizza solo quando l'hai aperta tu.
- Mentre la pagina è aperta, il browser che la usa ha accesso a configurazione e strumenti: non
  usare un browser controllato dai bot.
- Nessuna cifratura a riposo oltre FileVault; chi ha `sudo` legge tutto. Escludi `secrets/` da
  Time Machine e sincronizzazioni.
- Il token di rinnovo ruotato da Microsoft è salvato dal servizio al posto del precedente
  (`secrets/<casella>-refresh`, 0400). Se la scrittura fallisce resta valido solo in memoria e il
  log lo segnala; se Microsoft lo revoca o scade, ricollega la casella.

## Strumenti da terminale (alternativa, non necessari)
`add-account.sh`, `set-secret.sh`, `test-secrets.sh` e `tools/google_consent.py` restano per il
vecchio modello "un'app per casella" e per le prove. `google_consent.py` passa il token dagli
appunti: usalo solo a bot fermi.
