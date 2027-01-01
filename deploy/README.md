# Installazione e uso (macOS)

> Per installazioni headless su Linux con `systemd`, vedi [`deploy/README-linux.md`](README-linux.md).

I segreti sono file in `/Library/Application Support/mailgw/secrets/` (di `_mailgw`, 0400, cartella
0700). Il tuo utente (e quindi i bot) non li legge. Tutte le operazioni quotidiane — richieste di
approvazione, modi degli strumenti (`Spento` / `Libero` / `Chiedi`), caselle e cronologia — passano
da **`MailGateway.app`**.

## 1. Prima di qualunque `sudo`
Mai `sudo` su un file dentro il progetto: si copia in un'area di root e si verifica lì.

    sudo install -d -o root -g wheel -m 0700 /var/root/mailgw-deploy
    sudo install -o root -g wheel -m 0700 deploy/install.sh deploy/upgrade.sh deploy/manifest.sh deploy/commit-config.sh deploy/uninstall.sh deploy/set-tools.sh deploy/one-user.sh deploy/revoke-stale-permit.sh deploy/fit-state.sh /var/root/mailgw-deploy/
    sudo sh -c 'shasum -a 256 /var/root/mailgw-deploy/*.sh'   # devono coincidere con la review

Le impronte da annotare alla review (non dal progetto non verificato):
- Servizio (codice, plist, launcher e `register-key.sh`): `bash deploy/manifest.sh | shasum -a 256`
- Sorgente di `MailGateway.app`: `bash deploy/one-user.sh app-hash .` (alias italiano: `impronta-app`)

## 2. Prima installazione del servizio
    sudo /var/root/mailgw-deploy/install.sh --execute PROJECT MANIFEST_SHA256 PYTHON_TAR_GZ PYTHON_SHA256 CLIENT_UID

Alias italiano compatibile: `--esegui`.

`PYTHON_TAR_GZ` è una build "install_only" di python-build-standalone (>= 3.12), con l'hash
pubblicato dall'editore. Poi esci e rientra nella sessione (gruppo `mailgwclients`).

Prima della registrazione delle chiavi di `MailGateway.app`, il servizio lascia attivi solo gli
strumenti in modo `Libero` e non espone quelli in modo `Chiedi` (`create_draft`, `save_attachment`)
in `get_capabilities`; eventuali chiamate dirette ricevono `APPROVAL_UNAVAILABLE`.

## 3. Preparare e installare `MailGateway.app`
Serve un certificato Apple Development (anche Personal Team gratuito) nel portachiavi dell'utente.

1. **Una volta** (e ogni volta che cambia il sorgente dell'app):
   ```
   sudo /var/root/mailgw-deploy/one-user.sh prepare PROJECT APP_HASH TEAM_ID CERT_SHA1
   ```
   (Alias italiano: `prepara`.)
2. **Installare o rinnovare:** doppio clic su `/Library/Application Support/mailgw-app/Rinnova.command`
   (o il pulsante «Rinnova la firma» nell'app finché non è scaduta). Chiede la password di
   amministratore. Il profilo gratuito dura 7 giorni.

## 4. Registrare le chiavi dell'app
1. Apri `/Library/Application Support/mailgw-app/MailGateway.app` e vai nella scheda **Chiave**.
2. Copia il comando proposto dall'app ed eseguilo nel terminale come amministratore:
   ```
   sudo '/Library/Application Support/mailgw/app/register-key.sh' BASE64_APPROVAZIONE BASE64_CANALE
   ```
3. Quando richiesto, ricopia i primi 16 caratteri dell'impronta mostrati nella finestra dell'app.
   Le chiavi vengono salvate in `/Library/Application Support/mailgw/etc/keys.json` (root, 0644).

## 5. Collegare le caselle e gestire gli strumenti in `MailGateway.app`
Apri `MailGateway.app`: ogni modifica a caselle o modi richiede **Touch ID**.

- **App OAuth, una sola volta per provider** (scheda **Caselle**):
  - **Google:** client OAuth "App desktop" con Gmail API; stato **In production** (in "Test" i token
    scadono dopo 7 giorni).
  - **Microsoft:** app registrata come client pubblico con redirect `http://localhost/oauth/callback`,
    permessi `Mail.ReadWrite` e `offline_access`, **senza `Mail.Send`** (solo conti personali).
- **Caselle Gmail / Outlook:** inserisci nome breve e indirizzo, conferma con Touch ID e completa
  il login nel browser (il servizio ascolta su `127.0.0.1` solo finché l'accesso è in sospeso).
- **PEC (IMAP):** nome breve, indirizzo, server, cartella bozze e password; il login in sola lettura
  è provato prima di salvare.
- **Strumenti** (scheda **Strumenti**): imposta `Spento`, `Libero` o `Chiedi` per ciascuno dei 10
  strumenti (salvato nella cartella `state`, file con modo 0600).
- **Richieste e Cronologia:** approva o rifiuta le chiamate in modo `Chiedi` e consulta lo storico.

## 6. Aggiornare un'installazione esistente
Prima ricopia e verifica gli script di root come al §1, anche dopo un ritorno a una versione
precedente: quelli vecchi non fanno tutti i controlli di quelli nuovi.

    sudo /var/root/mailgw-deploy/one-user.sh upgrade /PERCORSO/mail-gateway MANIFEST_SHA256

Salva il servizio attuale in `/var/root/mailgw-backup` ed esegue `upgrade.sh --execute` (alias italiani: `aggiorna`, `--esegui`):
- se il codice installato non conosce il permesso per `read_attachment_text`, lo toglie da
  `config.json` prima di sostituire il codice e stampa il comando per ridarlo;
- aggiorna codice e configurazione (`accounts_file`, `providers`), riusa eventuali `gmail1-id` /
  `gmail1-secret` in `google-client-id` / `google-client-secret`;
- migra eventuali strumenti spenti da `state/settings.json` in `state/modes.json` prima di
  rimuovere `settings.json`;
- rimuove eventuali copie residue della vecchia `Configura Mail Gateway.app`;
- riprende da `state/set-aside.json` ciò che un ripristino aveva messo da parte (vedi sotto);
- riavvia il servizio; se non parte ripristina codice e configurazione precedenti e adatta lo stato.

Per tornare al salvataggio precedente: `sudo /var/root/mailgw-deploy/one-user.sh restore` (alias italiano: `ripristina`).
Il permesso per `read_attachment_text` torna solo se lo conoscono sia la versione installata sia quella
salvata (vedi `CONTRACT.md`, «Strumenti attivi»).

Caselle e modi non tornano indietro: restano quelli attuali, resi leggibili dalla versione
ripristinata. Ciò che quella versione non accetta (modi di strumenti che non ha, descrizione e
casella predefinita, caselle su server che non ammette) finisce in `state/set-aside.json`; lo script
elenca i nomi e il prossimo aggiornamento li riprende. Se compare `ATTENZIONE`, lo stato non è stato
adattato del tutto: il servizio può restare fermo o con gli strumenti spenti finché non si riaggiorna.

## 7. Tetto agli strumenti (solo root, emergenza)
`sudo /var/root/mailgw-deploy/set-tools.sh show|all|set ELENCO|set none` scrive `enabled_tools`
(il tetto massimo `tools_ceiling`) in `config.json` (di root) e invia `SIGHUP` al servizio.
`MailGateway.app` mostra subito gli strumenti esclusi come bloccati, senza modificare `state/modes.json`.
Usa sempre il `set-tools.sh` della versione installata. Se hai ricopiato gli script di una versione
precedente, anche per un ritorno non riuscito, quello vecchio non conosce `read_attachment_text` e può
lasciarlo attivo perfino con `set none`: ricopia gli script nuovi (§1), ripeti il comando e controlla
con `show` (vedi `CONTRACT.md`, «Limiti»).
Spegnere `create_draft` e `save_attachment` impone sola lettura; il servizio risponde `TOOL_DISABLED`
anche a chi parla direttamente al socket.

## 8. Rimozione
- Servizio: `sudo /var/root/mailgw-deploy/uninstall.sh --execute` (alias italiano: `--esegui`)
- App e chiavi: `sudo /var/root/mailgw-deploy/one-user.sh remove-app` (alias italiano: `rimuovi-app`)

Comandi canonici di `one-user.sh`: `app-hash`, `prepare`, `upgrade`, `restore`, `remove-app`
(alias italiani compatibili: `impronta-app`, `prepara`, `aggiorna`, `ripristina`, `rimuovi-app`).

## Limiti noti
- **Un solo utente macOS:** un bot dello stesso utente può firmare un'app gemella e ingannare
  l'utente sul Touch ID (dettagli: `CONTRACT.md` §12). Rischio accettato; restano il gate nel
  servizio, le impronte verificate prima di `sudo` e app/sorgente in cartelle di root.
- `gmail.compose` consente tecnicamente anche l'invio: "mai inviare" lo garantisce il codice.
- Nessuna cifratura a riposo oltre FileVault; chi ha `sudo` legge tutto. Escludi `secrets/` da
  Time Machine e sincronizzazioni.
- Il token di rinnovo ruotato da Microsoft è salvato dal servizio al posto del precedente
  (`secrets/<casella>-refresh`, 0400). Se la scrittura fallisce resta valido solo in memoria e il
  log lo segnala; se Microsoft lo revoca o scade, ricollega la casella da `MailGateway.app`.
