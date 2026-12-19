# App di approvazione (`MailGateway.app`, SwiftUI)

Unico pannello quotidiano per richieste in attesa, modi `Spento` / `Libero` / `Chiedi` per strumento,
caselle, cronologia e registrazione chiavi. Parla solo col servizio `_mailgw`.

Per installazione, preparazione con `deploy/one-user.sh`, rinnovo del profilo, registrazione delle
chiavi e collegamento delle caselle vedi la guida unica in **`deploy/README.md`**.

## Sviluppo e test
I test (`tests/test_app.py`) la provano contro il servizio finto con chiavi software e costruiscono
app e pacchetto con firma ad hoc (`SIGN_ID=-`).

    app/build-app.sh DEST.app   # BUNDLE_ID ACCESS_GROUP TEAM_ID SIGN_ID [PROFILE]
    app/build-pkg.sh            # gli stessi più TREE (non usato dalla procedura one-user.sh)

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
