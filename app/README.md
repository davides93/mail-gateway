# App di approvazione (SwiftUI)

Richieste in attesa, Spento/Libero/Chiedi per strumento, caselle, cronologia, chiave. Parla solo col
servizio `_mailgw`. I test (`tests/test_app.py`) la provano contro il servizio finto con chiavi
software e costruiscono app e pacchetto con firma ad hoc (`SIGN_ID=-`): niente installazione,
portachiavi o Touch ID. **Non è ancora stata aperta né installata.**

    app/build-app.sh DEST.app      # BUNDLE_ID ACCESS_GROUP TEAM_ID SIGN_ID [PROFILE]
    app/build-pkg.sh               # gli stessi più TREE
    app/export-source.sh <commit>  # archivio per il secondo utente

# Passi di Davide, in ordine

**Questo file è scrivibile dai bot.** Commit, albero (`TREE`) e hash del manifest si prendono dal
resoconto in chat dopo la review di Rigel, non da qui, e l'albero si annota **fuori dal Mac** (carta o
telefono). Se qualcosa differisce, fermarsi.

## Una volta sola

**1. Secondo utente macOS**, di tipo **Standard** (non amministratore). Password nuova, non in 1Password
né nel portachiavi di Davide, né altrove dove arrivino i bot.

**2. Secondo Apple ID**, creato apposta. Email e recupero fuori dalla portata dei bot (non una casella
collegata a loro o a questo utente); per il numero di telefono, gli SMS **non** devono arrivare in
Messaggi su questo Mac (niente inoltro SMS). Nessun programma a pagamento. Si accede solo in Xcode,
nel secondo utente.

**3. Profilo** (nel secondo utente). In Xcode: aggiungere l'Apple ID; nuovo progetto macOS «App»
creato lì (mai preso da `/Users/Shared`), Team «Personal Team», bundle identifier nuovo e unico (per
esempio `it.mailgw.app2`); Signing & Capabilities › «Keychain Sharing» con gruppo
`it.mailgw.approver`; compilare una volta. Se Xcode rifiuta la capability, fermarsi. Poi:

    /usr/bin/security find-identity -v -p codesigning     # SHA-1 dell'identità: SIGN_ID
    ls ~/Library/Developer/Xcode/UserData/Provisioning\ Profiles/
    /usr/bin/security cms -D -i "<profilo>"               # TeamIdentifier (TEAM_ID), identificativo, scadenza

## Costruzione (anche a ogni rinnovo)

**4. Utente di Davide**, nella copia del progetto:

    app/export-source.sh <commit>

Stampa il percorso di `source.tar` in `/Users/Shared`. L'archivio non è fidato finché non è verificato.

**5. Secondo utente**: estrarre in una cartella vuota propria e verificare **prima di eseguire
qualunque file estratto**. In Terminale, «Shell › Nuovo comando…» `/bin/zsh -f`:

    export PATH=/usr/bin:/bin:/usr/sbin:/sbin
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
    TAR=<percorso di source.tar>
    umask 077
    SRC=$(mktemp -d ~/mailgw-src.XXXXXX); CHECK=$(mktemp -d ~/mailgw-check.XXXXXX)
    tar -tf "$TAR" | grep -iE '(^|/)\.git(/|$)|^/|(^|/)\.\.(/|$)' && echo "FERMARSI"

Se stampa qualcosa, fermarsi. Altrimenti:

    tar -xf "$TAR" -C "$SRC"
    find "$SRC" -iname .git
    git init -q --template= "$CHECK"
    G=(git -c core.autocrlf=false -c core.excludesFile=/dev/null -c core.attributesFile=/dev/null --git-dir="$CHECK/.git" --work-tree="$SRC")
    $G add -A -f; $G write-tree

`find` non deve stampare nulla e l'ultima riga deve essere **identica** all'albero annotato fuori dal
Mac. Se differisce, fermarsi.

**6. Secondo utente**, solo dopo:

    cd "$SRC"
    TREE=<albero> BUNDLE_ID=<identificativo del passo 3> ACCESS_GROUP=it.mailgw.approver \
      TEAM_ID=<team> SIGN_ID=<SHA-1> PROFILE="<profilo>" app/build-pkg.sh

`codesign` chiede la password del portachiavi del secondo utente: «Consenti», non «Consenti sempre».
Poi copiare il pacchetto in una cartella che l'altro utente può leggere ma non cambiare, e **annotare
lo SHA-256 stampato**:

    P=$(mktemp -d /Users/Shared/mailgw-pkg.XXXXXX); cp "<pkg stampato>" "$P/"; chmod 755 "$P"; chmod 644 "$P"/*.pkg; ls "$P"

## Installazione (utente di Davide)

**7.** Riavviare il Mac e non aprire OpenMausBot (se parte da solo, chiuderlo).

**8. Prima il servizio**: `upgrade.sh` dalla copia di root verificata, con l'hash del manifest del
resoconto (`deploy/README.md`, «Prima di qualunque sudo» e «Aggiornare»). La copia di root degli
script va rifatta e ricontrollata, perché `upgrade.sh` è cambiato.

**9. Poi l'app** (sostituire percorso e SHA-256 con quelli del passo 6):

    /usr/bin/sudo /bin/sh -c 'set -eu; umask 077
    if /usr/bin/pgrep -f /Applications/OpenMausBot.app/ >/dev/null; then echo "chiudi OpenMausBot"; exit 1; fi
    d=$(/usr/bin/mktemp -d /var/root/mailgw.XXXXXX); trap "/bin/rm -rf $d" EXIT
    /bin/cp "$1" "$d/p.pkg"
    [ "$(/usr/bin/shasum -a 256 "$d/p.pkg" | /usr/bin/cut -d" " -f1)" = "$2" ] || { echo "SHA-256 diverso"; exit 1; }
    /usr/sbin/installer -pkg "$d/p.pkg" -target /' sh "<percorso.pkg>" <sha256>

**10. Chiave**:

    open "/Library/Application Support/mailgw-app/MailGateway.app"

Scheda «Chiave»: «Prova la chiave» (Touch ID), «Copia comando di registrazione», incollare in
Terminale **senza premere Invio** e controllare che la riga sia solo:

    /usr/bin/sudo '/Library/Application Support/mailgw/app/register-key.sh' <blocco1> <blocco2>

Due blocchi di lettere, cifre e `+ / =` che iniziano con `MFkwEwYHKoZIzj0`. Se c'è altro, cancellare.
Poi Invio e annotare l'impronta mostrata nella finestra.

**11. Prova senza caselle vere**: «Strumenti» deve mostrare i modi (ogni cambio chiede il Touch ID);
«Cronologia» deve elencare il cambio. Solo dopo si collegano le caselle.

## Rinnovo (profilo gratuito: ogni 7 giorni)
Nel secondo utente aprire il progetto del passo 3 e ricompilare (nuovo profilo, controllare la
scadenza), poi rifare i passi 4–7 e 9: sorgente esportata **e verificata di nuovo**, mai riusata dalla
volta prima senza controllo. Il passo 8 solo se il servizio è cambiato. La chiave dovrebbe restare
(stesso team e access group); se l'app dice che manca, rifare il passo 10.

## Disinstallazione
Nell'app «Chiave» › «Elimina le chiavi», poi
`/usr/bin/sudo /bin/rm -rf "/Library/Application Support/mailgw-app"` e
`/usr/bin/sudo /usr/sbin/pkgutil --forget <identificativo>.pkg`.
