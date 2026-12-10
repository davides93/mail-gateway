# Spike: gate approvativo (app firmata, .pkg, Secure Enclave)

Prova tecnica, non l'app. Non tocca il codice esistente né il servizio `it.mailgw`.

    ./run-tests.sh                                   # nessuna finestra, nessuna chiave salvata
    PYTHON=../../.venv/bin/python ./run-tests.sh     # anche col MailService vero
    SIGN_ID=<identità> ./demo.sh                     # prova col Touch ID, senza installare, senza posta
    SIGN_ID=<identità> COMMIT=<hash> [PROFILE=<profilo>] ./build.sh   # .pkg da un commit

## Flusso (`gate/`)
- Ogni richiesta porta il token del bot. Letture libere; create_draft e fetch_attachment chiedono;
  qualunque altra operazione è rifiutata.
- Prima di chiedere: stesse regole del servizio (`precheck.py`), massimo 64 KiB, niente separatori
  di riga Unicode.
- Per richiedente: 2 approvazioni aperte, 10 nuove ogni 10 minuti, 30 chiamate al minuto, 2 attese.
- Firmato: `mailgw-approval-v2 / richiedente / op / sha256(dettagli) / nonce / scadenza`. La firma si
  verifica fuori dal lock. Una sola esecuzione, entro 5 minuti.
- Elenco e rifiuto: solo con la firma della chiave di canale (silenziosa), con orario e sale monouso.
- L'app controlla che sul socket risponda l'utente del servizio (`_mailgw`), prima di inviare.

## La chiave
Build prodotto: Secure Enclave, portachiavi data-protection, access group, `.biometryCurrentSet`.
Nessun file e nessun ripiego. La build demo usa chiavi effimere e ha un identificativo diverso.

Provato su questo Mac: senza entitlement la chiave permanente dà `-34018`; con l'entitlement ma senza
provisioning profile AMFI uccide il processo. Quindi il profilo è obbligatorio.
**Non provato:** che il team personale gratuito rilasci un profilo con Keychain Sharing per macOS, e
che l'app così firmata crei e usi la chiave. Con un team gratuito il profilo scade dopo 7 giorni
(documentazione Apple): ogni settimana l'app va ricostruita e reinstallata. Per un uso vero serve
l'iscrizione a pagamento all'Apple Developer Program: è una scelta di costo.

## Passi interattivi, in ordine
Ogni passo con password o Touch ID lo fa il proprietario del Mac, a OpenMausBot chiuso dal passo 3.

**0. Prova subito** (nessun profilo): `SIGN_ID=... ./demo.sh`. Controllare che la finestra mostri
bot, destinatari e oggetto sopra il corpo; che Invio non approvi; che il Touch ID nomini bot e primo
destinatario; che non compaia «Usa password». Poi chiudere l'app e premere Invio nel terminale.

**1. Profilo.** In Xcode: nuovo progetto macOS «App», bundle identifier `it.mailgw.spike.gate.app`,
Team «Personal Team»; in Signing & Capabilities aggiungere «Keychain Sharing» con gruppo
`it.mailgw.spike.approver`; compilare una volta. Se Xcode rifiuta la capability, fermarsi: con
l'account gratuito non si può. Il profilo è in
`~/Library/Developer/Xcode/UserData/Provisioning Profiles/` (controllo:
`security cms -D -i <file>`: application-identifier e ExpirationDate).

**2. Proteggere il certificato** (oggi `codesign` lo usa senza chiedere nulla):
1. Accesso Portachiavi: nuovo portachiavi `mailgw-signing` con una password nuova, non salvata in
   1Password né altrove dove arrivino i bot.
2. In «login», «I miei certificati»: esportare l'identità Apple Development personale in `.p12`
   (password), importarla in `mailgw-signing`, **eliminare certificato e chiave privata da login**,
   cancellare il `.p12`.
3. `security set-keychain-settings -l -u -t 300 ~/Library/Keychains/mailgw-signing.keychain-db`
4. Controllo: `security find-identity -v -p codesigning` a portachiavi bloccato; poi una firma di
   prova deve chiedere la password. Alla richiesta scegliere «Consenti», mai «Consenti sempre»; non
   eseguire `set-key-partition-list`. (Comportamento non provato qui.)

**3. Build**: chiudere OpenMausBot; controllare `git log` e `git status`; poi
`security unlock-keychain ~/Library/Keychains/mailgw-signing.keychain-db` (senza `-p`);
`SIGN_ID=... COMMIT=<hash controllato> PROFILE="<profilo>" ./build.sh`;
`security lock-keychain ~/Library/Keychains/mailgw-signing.keychain-db`. Annotare lo SHA-256.

**4. Installazione**, subito dopo, sempre a OpenMausBot chiuso. Incollare così com'è, sostituendo
percorso e SHA-256 (copia in una cartella solo di root, controlla lì, installa):

    sudo /bin/sh -c 'set -eu; umask 077
    if /usr/bin/pgrep -f /Applications/OpenMausBot.app/ >/dev/null; then echo "chiudi OpenMausBot"; exit 1; fi
    d=$(/usr/bin/mktemp -d /var/root/mailgw.XXXXXX); trap "/bin/rm -rf $d" EXIT
    /bin/cp "$1" "$d/p.pkg"
    [ "$(/usr/bin/shasum -a 256 "$d/p.pkg" | /usr/bin/cut -d" " -f1)" = "$2" ] || { echo "SHA-256 diverso"; exit 1; }
    /usr/sbin/installer -pkg "$d/p.pkg" -target /' sh "<percorso.pkg>" <sha256>

**5. Chiave**: aprire l'app da /Applications, «Chiave e registrazione», «Prova la chiave» (Touch ID),
«Copia comando di registrazione», incollare in Terminale, scrivere i primi 16 caratteri
dell'impronta letta **nella finestra**. Nello spike l'app installata non ha un servizio a cui
collegarsi (il demone è solo un segnaposto): dirà «servizio non raggiungibile».

**6. Chiudere la porta**: Xcode › Settings › Accounts: rimuovere l'Apple ID personale. Altrimenti un
bot può provare `xcodebuild -allowProvisioningUpdates` per farsi emettere certificato e profilo
nuovi con lo stesso access group (documentato in `man xcodebuild`; non provato). La password
dell'Apple ID non deve stare dove i bot possono leggerla.

**Disinstallazione**: nell'app «Elimina le chiavi», poi
`sudo "/Library/Application Support/mailgw-spike/bin/uninstall"`. Se il profilo è scaduto l'app non
parte: ricostruirla prima, oppure le chiavi restano (inutilizzabili senza un'app con quel gruppo).

## Cosa resta scoperto
- **Certificato**: mentre il portachiavi è sbloccato (build) o l'Apple ID è in Xcode, un processo
  dello stesso utente può firmare un'app gemella. Va rifatto a ogni ricostruzione.
- **Pkg non firmato e non riproducibile**: lo SHA-256 prova solo che si installa il file appena
  stampato, non che sia stato costruito da quel codice. Repository, script, terminale e profilo di
  shell sono scrivibili dai bot: un processo rimasto attivo può alterare la build o lo SHA mostrato.
  Anche il comando del passo 4 va preso da una copia controllata.
- **Token**: i bot girano con lo stesso utente macOS e possono leggere i token altrui (file,
  ambiente, memoria). Servono a distinguere e limitare bot corretti, non a isolarli: il nome in
  finestra non è una prova d'identità. L'approvazione umana resta l'unica barriera.
- **Disponibilità**: uno stesso utente può occupare le 32 connessioni o consumare le 60 chiamate al
  minuto del MailService con più token. Il gate resta chiuso, ma l'app può non rispondere.
- **Registrazione**: il comando copiato passa dagli appunti; l'impronta protegge solo se letta nella
  finestra dell'app vera (da /Applications) e non in una finestra imitata.
- Attesa di 50 s più chiamata al provider può superare i 60 s del proxy (`DRAFT_STATE_UNKNOWN`).
- Il servizio vero va ancora collegato al gate e installato col Python di root di `mailgw`; qui solo
  `register-key` lo usa, e il gate col servizio vero gira nella demo e nei test.
