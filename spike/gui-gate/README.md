# Spike: gate approvativo (app firmata, .pkg, Secure Enclave)

Prova tecnica, non l'app. Non tocca il codice esistente né il servizio `it.mailgw`.

    ./run-tests.sh                                   # nessuna finestra, nessuna chiave salvata
    PYTHON=../../.venv/bin/python ./run-tests.sh     # anche col MailService vero
    SIGN_ID=<identità> ./demo.sh                     # prova col Touch ID, senza installare, senza posta
    SIGN_ID=<identità> COMMIT=<hash> ./build.sh      # .pkg da un commit (sviluppo; per l'uso vero: passo 3)

## Flusso (`gate/`)
- Ogni richiesta porta il token del bot. Letture libere; create_draft e fetch_attachment chiedono;
  qualunque altra operazione è rifiutata.
- Prima di chiedere: stesse regole del servizio (`precheck.py`), massimo 64 KiB, niente separatori
  di riga Unicode.
- Per richiedente: 2 approvazioni aperte, 10 nuove ogni 10 minuti, 30 chiamate al minuto, 2 attese.
- Firmato: `mailgw-approval-v2 / richiedente / op / sha256(dettagli) / nonce / scadenza`. La firma si
  verifica fuori dal lock. Una sola esecuzione, entro 5 minuti.
- Allegati: se dopo l'approvazione lo SHA-256 è diverso, non si consegna nulla (`CONTENT_CHANGED`).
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
Ogni passo con password o Touch ID lo fa il proprietario del Mac.

**Questo README è scrivibile dai bot.** I comandi dei passi 3 e 4 e gli hash `COMMIT` e `TREE` vanno
presi dal resoconto in chat (o da quello di Rigel), non da questo file; se differiscono, fermarsi.

**Prima di tutto (dal passo 1 in poi):** riavviare il Mac e non aprire OpenMausBot (se parte da solo,
chiuderlo). In Terminale usare «Shell › Nuovo comando…» con `/bin/zsh -f`, poi:

    exec /usr/bin/env -i HOME="$HOME" USER="$USER" TERM="$TERM" PATH=/usr/bin:/bin:/usr/sbin:/sbin xcrun_nocache=1 /bin/zsh -f
    /usr/bin/pgrep -fl /Applications/OpenMausBot.app/

L'ultimo comando non deve stampare nulla.

Usare sempre i percorsi completi `/usr/bin/sudo` e `/usr/bin/security`.

**0. Prova subito** (nessun profilo): `SIGN_ID=<SHA-1> ./demo.sh`. Controllare che la finestra mostri
bot, destinatari e oggetto sopra il corpo; che Invio non approvi; che il Touch ID nomini bot e primo
destinatario; che non compaia «Usa password». Poi chiudere l'app e premere Invio nel terminale.

**1. Profilo.** In Xcode: nuovo progetto macOS «App», bundle identifier `it.mailgw.spike.gate.app`,
Team «Personal Team»; in Signing & Capabilities aggiungere «Keychain Sharing» con gruppo
`it.mailgw.spike.approver`; compilare una volta. Se Xcode rifiuta la capability, fermarsi: con
l'account gratuito non si può. Il profilo è in
`~/Library/Developer/Xcode/UserData/Provisioning Profiles/` (controllo:
`/usr/bin/security cms -D -i <file>`: application-identifier e ExpirationDate).

**2. Proteggere il certificato** (oggi `codesign` lo usa senza chiedere nulla). Si tocca **solo
l'identità Apple Development personale**; mai i certificati aziendali.
1. `/usr/bin/security find-identity -v -p codesigning`: annotare lo **SHA-1** dell'identità personale
   (nei comandi sotto `<SHA1>`). Nel dubbio su quale sia, fermarsi.
2. Accesso Portachiavi: «File › Nuovo portachiavi» `mailgw-signing`, con una password nuova, non
   salvata in 1Password né altrove dove arrivino i bot.
3. In «login», «I miei certificati»: aprire il certificato, controllare che l'impronta SHA-1 sia
   `<SHA1>`, esportarlo in `.p12` con password, importarlo in `mailgw-signing`.
4. **Prima di cancellare**, verificare che sia nel nuovo portachiavi:

       /usr/bin/security find-identity -v -p codesigning ~/Library/Keychains/mailgw-signing.keychain-db

   Deve comparire `<SHA1>`. Se non compare, **fermarsi: non cancellare nulla.**
5. Solo allora, cancellare quella sola identità da login e il file `.p12`:

       /usr/bin/security delete-identity -Z <SHA1> ~/Library/Keychains/login.keychain-db
       /bin/rm <file.p12>

6. Controllo: `/usr/bin/security find-identity -v -p codesigning ~/Library/Keychains/login.keychain-db`
   non deve più mostrare `<SHA1>` e deve mostrare ancora le identità aziendali.
7. `/usr/bin/security set-keychain-settings -l -u -t 300 ~/Library/Keychains/mailgw-signing.keychain-db`
   e `/usr/bin/security lock-keychain` sullo stesso file. La firma successiva deve chiedere la
   password: scegliere «Consenti», mai «Consenti sempre»; non eseguire `set-key-partition-list`.
   (Comportamento non provato qui.)

**3. Copia fidata e build.** La cartella del progetto è scrivibile dai bot: non eseguire `build.sh`
da lì. Si fa una copia di root e si controlla che coincida con l'albero approvato.

    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
    REPO='<percorso di mail-gateway>'; COMMIT=<commit dal resoconto>; TREE=<tree dal resoconto>
    SRC=$(/usr/bin/sudo /usr/bin/mktemp -d /private/var/mailgw-src.XXXXXX)
    /usr/bin/git -C "$REPO" archive $COMMIT | /usr/bin/sudo /usr/bin/tar -x --no-same-owner --no-same-permissions -C "$SRC"
    /usr/bin/sudo /bin/chmod -R u=rwX,go=rX "$SRC"
    T=$(/usr/bin/mktemp -d); /usr/bin/git init -q --template= "$T"
    G=(/usr/bin/git -c core.autocrlf=false -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null --git-dir="$T/.git" --work-tree="$SRC")
    $G add -A -f; [[ $($G write-tree) == $TREE ]] && echo "COPIA FIDATA $SRC" || echo "DIVERSA: FERMARSI"

Solo se stampa «COPIA FIDATA»:

    /usr/bin/security unlock-keychain ~/Library/Keychains/mailgw-signing.keychain-db
    SIGN_ID=<SHA1> TREE=$TREE PROFILE="<profilo>" "$SRC/spike/gui-gate/build.sh"
    /usr/bin/security lock-keychain ~/Library/Keychains/mailgw-signing.keychain-db
    /usr/bin/sudo /bin/rm -rf "$SRC"

(`-p` mai: la password si digita alla richiesta.) Annotare percorso del pkg e SHA-256 stampati.

**4. Installazione**, subito dopo, nella stessa finestra. Sostituire percorso e SHA-256 (copia in una
cartella solo di root, controlla lì, installa):

    /usr/bin/sudo /bin/sh -c 'set -eu; umask 077
    if /usr/bin/pgrep -f /Applications/OpenMausBot.app/ >/dev/null; then echo "chiudi OpenMausBot"; exit 1; fi
    d=$(/usr/bin/mktemp -d /var/root/mailgw.XXXXXX); trap "/bin/rm -rf $d" EXIT
    /bin/cp "$1" "$d/p.pkg"
    [ "$(/usr/bin/shasum -a 256 "$d/p.pkg" | /usr/bin/cut -d" " -f1)" = "$2" ] || { echo "SHA-256 diverso"; exit 1; }
    /usr/sbin/installer -pkg "$d/p.pkg" -target /' sh "<percorso.pkg>" <sha256>

**5. Chiave**: aprire l'app da /Applications, «Chiave e registrazione», «Prova la chiave» (Touch ID),
«Copia comando di registrazione», incollare in Terminale **senza premere Invio** e controllare che la
riga sia soltanto:

    /usr/bin/sudo '/Library/Application Support/mailgw-spike/bin/register-key' <blocco1> <blocco2>

Due blocchi di 124 caratteri (lettere, cifre, `+ / =`) che iniziano con `MFkwEwYHKoZIzj0`. Se c'è
altro (`;` `|` `&` `$`, altri percorsi, più righe), cancellare e fermarsi. Poi Invio e scrivere i primi
16 caratteri dell'impronta letta **nella finestra**. Nello spike l'app installata non ha un servizio a
cui collegarsi (il demone è un segnaposto): dirà «servizio non raggiungibile».

**6. Chiudere la porta**: Xcode › Settings › Accounts: rimuovere l'Apple ID personale. Altrimenti un
bot può provare `xcodebuild -allowProvisioningUpdates` per farsi emettere certificato e profilo
nuovi con lo stesso access group (documentato in `man xcodebuild`; non provato). La password
dell'Apple ID non deve stare dove i bot possono leggerla.

## Rinnovo settimanale (profilo gratuito: 7 giorni)
Il rischio: Xcode, non trovando il certificato, ne crea uno nuovo in «login», usabile senza password.
1. Riavvio, OpenMausBot chiuso, finestra pulita (come sopra).
2. Annotare le identità attuali: `/usr/bin/security find-identity -v -p codesigning`.
3. Sbloccare `mailgw-signing` (così Xcode vede il certificato esistente) e renderlo predefinito, perché
   un'eventuale chiave nuova finisca lì e non in login:
   `/usr/bin/security default-keychain -s ~/Library/Keychains/mailgw-signing.keychain-db`
4. Rimettere l'Apple ID in Xcode, riaprire il progetto del passo 1, compilare. A qualunque richiesta di
   creare o revocare un certificato: **Annulla**. Non usare «Manage Certificates».
5. Ripristinare subito: `/usr/bin/security default-keychain -s ~/Library/Keychains/login.keychain-db`
6. `/usr/bin/security find-identity -v -p codesigning ~/Library/Keychains/login.keychain-db`: se c'è
   un'identità Apple Development personale non presente al punto 2, cancellarla con
   `delete-identity -Z <suo SHA-1>` su login e revocarla su developer.apple.com o da Xcode. Se ne è
   comparsa una nel portachiavi `mailgw-signing`, revocarla allo stesso modo.
7. Rimuovere l'Apple ID da Xcode, poi passi 3 e 4 con il profilo nuovo.

Che Xcode riusi il certificato e rispetti il portachiavi predefinito **non è provato**: il controllo al
punto 6 va fatto sempre.

**Disinstallazione**: nell'app «Elimina le chiavi», poi
`/usr/bin/sudo "/Library/Application Support/mailgw-spike/bin/uninstall"`. Se il profilo è scaduto
l'app non parte: rinnovarlo prima, oppure le chiavi restano (inutilizzabili senza un'app con quel gruppo).

## Cosa resta scoperto
- **Certificato**: mentre il portachiavi è sbloccato (build) o l'Apple ID è in Xcode, un processo
  dello stesso utente può firmare un'app gemella. Va rifatto a ogni ricostruzione.
- **Pkg non firmato e non riproducibile**: lo SHA-256 prova solo che si installa il file appena
  stampato. La copia di root fissa la sorgente, ma Terminale, profilo di shell, profilo di
  provisioning e il pkg appena creato in `/tmp` sono scrivibili dallo stesso utente: un processo
  rimasto attivo può interferire. Per questo si riavvia e non si apre OpenMausBot.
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
