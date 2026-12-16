# App di approvazione (SwiftUI)

Richieste in attesa, Spento/Libero/Chiedi per strumento, caselle, cronologia, chiave. Parla solo col
servizio `_mailgw`. I test (`tests/test_app.py`) la provano contro il servizio finto con chiavi
software e costruiscono app e pacchetto con firma ad hoc (`SIGN_ID=-`).

    app/build-app.sh DEST.app   # BUNDLE_ID ACCESS_GROUP TEAM_ID SIGN_ID [PROFILE]
    app/build-pkg.sh            # gli stessi più TREE (non usato dalla procedura qui sotto)

## Un solo utente macOS

Certificato Apple Development di un Personal Team gratuito, nel portachiavi dell'utente.

**Che cosa non protegge.** Un bot dello stesso utente può firmare un'app gemella e ingannare l'utente
sul Touch ID (dettagli: `CONTRACT.md` §12). Rischio accettato. Le altre protezioni restano: gate nel
servizio, sorgente verificato per impronta prima di `sudo`, app e sorgente in cartelle di root.

1. **Una volta:** copia di root verificata di `deploy/one-user.sh`, `upgrade.sh`, `uninstall.sh`
   (`deploy/README.md`, «Prima di qualunque sudo»), poi `one-user.sh prepara`.
2. **Installare o rinnovare:** doppio clic su `/Library/Application Support/mailgw-app/Rinnova.command`
   (o il pulsante «Rinnova la firma» nell'app finché non è scaduta). Chiede la password di
   amministratore. Il profilo gratuito dura 7 giorni.
3. **Servizio:** `one-user.sh aggiorna` (salva e aggiorna), poi registrare la chiave dal comando che
   l'app copia. `one-user.sh ripristina` torna indietro.

Se il sorgente dell'app cambia, serve di nuovo `prepara` con l'impronta rivista
(`deploy/one-user.sh impronta-app .`). Commit, impronte e hash si prendono dal resoconto in chat dopo
la review, non dai file del progetto.

## Release
La versione è `CFBundleShortVersionString` in `app/Info.plist` (visibile in alto nell'app). Per rilasciare:
aggiorna il numero, registra il commit, crea il tag `app-vX.Y.Z` e invialo: `.github/workflows/release.yml`
esegue i test, costruisce l'app **non firmata**, genera le attestazioni di provenienza GitHub per entrambi
gli archivi e pubblica zip, sorgenti, `IMPRONTE.txt` e `SHA256SUMS`.
La firma resta sul Mac. L'`impronta-app` della release è quella da passare a `one-user.sh prepara`.

Prima di firmare in locale o eseguire `one-user.sh prepara`, verifica le attestazioni degli archivi scaricati
(richiede GitHub CLI `gh` con supporto `attestation`):

    gh attestation verify MailGateway-X.Y.Z-non-firmata.zip --repo davides93/mail-gateway
    gh attestation verify mail-gateway-X.Y.Z-sorgenti.tar.gz --repo davides93/mail-gateway
    sha256sum -c SHA256SUMS
