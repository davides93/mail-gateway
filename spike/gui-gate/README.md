# Spike: gate approvativo (app firmata, .pkg, Secure Enclave)

Prova tecnica, non l'app. Non tocca il codice esistente né il servizio `it.mailgw`.

    SIGN_ID=<SHA-1 di un'identità "Apple Development" personale> ./build.sh   # app + sigtool + .pkg in build/
    ./run-tests.sh                                                            # nessuna finestra
    PYTHON=../../.venv/bin/python ./run-tests.sh                              # anche col MailService vero
    open build/MailGatewayGateSpike.app                                       # demo: Touch ID o password

## Flusso del gate (`gate/gate.py`)
- Libere: list_accounts, search_messages, read_message, list_attachments, get_capabilities.
- Chiedi: create_draft, fetch_attachment e qualunque operazione non in elenco.
- Richiesta -> attesa 50 s -> `APPROVAL_PENDING` (ritentabile). L'approvazione vale una volta, per stesso
  UID, operazione e parametri, entro 5 minuti. Rifiuto -> `APPROVAL_DENIED`. Massimo 5 in attesa.
- Firmato: `mailgw-approval-v1\n op \n sha256(dettagli) \n nonce \n scadenza`. I dettagli (contesto +
  parametri) sono i byte che l'app mostra.
- Lato app il servizio dovrà aggiungere sul socket `approval_list` e `approval_decide`.

## Verifica della firma
`/usr/bin/openssl` (LibreSSL di sistema, volume di sola lettura): nessuna dipendenza e nessuna
crittografia scritta da noi. Un verificatore Swift sarebbe altro binario da firmare e aggiornare.

## Registrazione della chiave (progetto)
1. Il .pkg installa `register-key` e la cartella `etc/`, di root.
2. L'app crea la chiave e chiede l'autorizzazione amministratore per `register-key <base64>`: la chiave è
   nel comando, non in un file sostituibile.
3. `register-key` scrive `etc/approver.pem` (root, 0644) una sola volta; per cambiarla serve rimuoverla
   con sudo. L'app confronta il file registrato con la propria chiave e segnala differenze.
4. Il servizio accetta il file solo se di root, senza symlink e non scrivibile da altri.

Rischio residuo: una finestra di amministratore falsa lanciata da un bot sembra uguale. Preferire la
registrazione subito dopo l'installazione e controllare l'impronta.

## Limiti noti, da risolvere prima del prodotto
- Il riferimento alla chiave dell'Enclave, se salvato in un file leggibile, permette a un altro processo
  dello stesso utente di far comparire la richiesta Touch ID con un testo suo. Non firma senza il
  consenso, ma può ingannare. Da provare: elemento di portachiavi con access group (serve un profilo).
- `.userPresence` accetta anche la password di accesso. Con solo Touch ID: `.biometryCurrentSet`.
- Il gate chiede l'approvazione prima che il servizio validi i parametri: invertire l'ordine.
- 50 s di attesa + chiamata al provider possono superare i 60 s del proxy (`DRAFT_STATE_UNKNOWN`):
  abbassare l'attesa o alzare il timeout. Ogni attesa occupa anche uno slot del server.
- `check_trusted` non guarda le ACL di macOS.
- .pkg non firmato (serve "Developer ID Installer" personale) e app non notarizzata: Gatekeeper la
  rifiuterebbe se arrivasse da un download.
- Il .pkg non ha disinstallazione.
