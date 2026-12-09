# Installazione privilegiata su macOS (segreti in file isolati)

I segreti vengono salvati come file individuali in `/Library/Application Support/mailgw/secrets/NOME`, di proprietà di `_mailgw`, con permessi `0400` in una cartella `0700`.

1. Verificare `install.sh`, `uninstall.sh`, `set-secret.sh`, `test-secrets.sh`, il file plist e il codice.
2. Annotare `bash deploy/manifest.sh | shasum -a 256` e `shasum -a 256` degli script in `deploy/`.
3. Scaricare la build Python `install_only` di `python-build-standalone` e verificarne lo SHA-256.
4. Copiare gli script in una cartella protetta di root **prima di eseguire qualsiasi comando `sudo`**:

       sudo install -d -o root -g wheel -m 0700 /var/root/mailgw-deploy
       sudo install -o root -g wheel -m 0700 deploy/install.sh deploy/uninstall.sh deploy/set-secret.sh deploy/test-secrets.sh /var/root/mailgw-deploy/
       sudo shasum -a 256 /var/root/mailgw-deploy/*.sh    # devono coincidere col punto 2

5. In caso di aggiornamento da una versione precedente, eseguire prima `sudo /var/root/mailgw-deploy/uninstall.sh --esegui`, poi `sudo /var/root/mailgw-deploy/install.sh --esegui ...` con il manifest calcolato.
6. Prova con valore finto: `sudo /var/root/mailgw-deploy/test-secrets.sh setup`; dopo un riavvio
   `verify`; infine `cleanup`. Positivo: `_mailgw` legge. Negativi: il tuo utente non legge né elenca.
7. Le password vere si inseriscono solo con `sudo /var/root/mailgw-deploy/set-secret.sh NOME`
   (prompt nascosto), mai come argomento né in chat.

## Aggiunta di un account Gmail

Prerequisito: servizio installato. Il codice di `add-account.sh` non entra nel manifest.
1. Copia gli script nell'area di root (`0700`) e verifica gli hash:
   `sudo install -o root -g wheel -m 0700 /PERCORSO/mail-gateway/deploy/add-account.sh /PERCORSO/mail-gateway/deploy/set-secret.sh /var/root/mailgw-deploy/`
   `sudo shasum -a 256 /var/root/mailgw-deploy/add-account.sh /var/root/mailgw-deploy/set-secret.sh`
2. Nella console Google Cloud crea un client OAuth di tipo **App desktop** e abilita Gmail API.
   Stato consigliato: **In production** (per uso personale, leggendo a schermo l'avviso "app non verificata"); in **"Test"** i token di rinnovo scadono dopo 7 giorni (`AUTH_REQUIRED`, da ripetere punti 3-4).
   Verifica gli strumenti Python prima di usarli:
   `shasum -a 256 /PERCORSO/mail-gateway/tools/google_consent.py /PERCORSO/mail-gateway/tools/live_check.py`
3. Chiudi gestori di appunti e disattiva Appunti universali durante il passo. Dal terminale (senza sudo), usa il Python e il codice di root già installati (non `.venv`/`src/`):
   `PYTHONPATH="/Library/Application Support/mailgw/app" "/Library/Application Support/mailgw/python/bin/python3" -B -s /PERCORSO/mail-gateway/tools/google_consent.py`
   Incolla client id e secret ai prompt nascosti, apri l'indirizzo stampato, consenti.
   Il token di rinnovo va negli appunti (mai a schermo né su disco).
4. Salva i tre valori, ciascuno con prompt nascosto:
   `sudo /var/root/mailgw-deploy/set-secret.sh gmail1-refresh` (incolla dagli appunti)
   `sudo /var/root/mailgw-deploy/set-secret.sh gmail1-id` e `... gmail1-secret` (dalla console Google).
   Poi torna al terminale del punto 3 e premi Invio: gli appunti vengono svuotati.
5. Esegui (da `/` se `_mailgw` non accede alla cartella corrente):
   `sudo /var/root/mailgw-deploy/add-account.sh gmail gmail1 TUO@gmail.com`
   Valida la nuova configurazione come `_mailgw`, tiene `config.json.prev`, riavvia il servizio
   e, se non riparte, ripristina da solo la configurazione precedente. Poi verifica con:
   `/PERCORSO/mail-gateway/.venv/bin/python /PERCORSO/mail-gateway/tools/live_check.py`
   controllando che `gmail1` compaia nell'elenco.
- Gli appunti si svuotano da soli dopo 60 secondi; se interrompi il flusso (terminale chiuso, processo ucciso)
  controlla comunque gli appunti e copia qualcosa di innocuo.
- Avviso: `gmail.compose` consente tecnicamente anche l'invio; "mai inviare" è garantito dal codice
  del servizio (solo 6 strumenti) e dalla protezione dei segreti, non dal permesso Google.

## Limiti noti
- Nessuna cifratura a riposo oltre FileVault. Chi ha `sudo` (amministratore) legge tutto.
- Escludere `/Library/Application Support/mailgw/secrets` da Time Machine e da sincronizzazioni.
- Il token di rinnovo ruotato da Microsoft resta in memoria: se cambia, va riaggiornato con `set-secret.sh`.
- Da verificare dal vivo: avvio come servizio di sistema e lettura dei file da `_mailgw` dopo riavvio.
