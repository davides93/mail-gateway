# Installazione e uso headless (Linux / systemd)

Questa guida descrive l'installazione headless di `mail-gateway` su Linux (Debian/Ubuntu o distribuzioni con `systemd` e Python >= 3.12) mantenendo il confine di sicurezza definito in `CONTRACT.md`:

- Servizio privilegiato eseguito come utente di sistema isolato `_mailgw` (`systemd`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `UMask=0077`).
- Socket Unix in `/run/mailgw/mailgw.sock` (cartella gestita da `RuntimeDirectory=mailgw`, `_mailgw:mailgwclients`, `0750`; socket `0660`; verifica peer via `SO_PEERCRED`).
- Configurazione di root in `/etc/mailgw/config.json` (`root:root`, `0644`); chiavi opzionali in `/etc/mailgw/keys.json`.
- Codice di root in `/opt/mailgw/app`; segreti e stato in `/opt/mailgw/secrets` e `/opt/mailgw/state` (`_mailgw:_mailgw`, `0700`; file segreti `0400`).

## 1. Prima di qualunque `sudo`

Non eseguire mai `sudo` su script presenti dentro il workspace del progetto: copia gli script in una cartella di root e verifica gli SHA-256 prima di eseguirli.

```bash
sudo install -d -o root -g root -m 0700 /root/mailgw-deploy
sudo install -o root -g root -m 0700 \
  deploy/install-linux.sh \
  deploy/manifest.sh \
  deploy/set-secret.sh \
  deploy/add-account.sh \
  deploy/commit-config.sh \
  deploy/set-tools.sh \
  /root/mailgw-deploy/
sudo sha256sum /root/mailgw-deploy/*.sh
```

Annota l'impronta SHA-256 del manifest del servizio revisionato:

```bash
bash deploy/manifest.sh | sha256sum
```

## 2. Prima installazione del servizio (`systemd`)

Passa il percorso del progetto, lo SHA-256 del manifest verificato e l'UID dell'utente che eseguirà il proxy MCP / l'agente AI (`id -u`):

```bash
sudo /root/mailgw-deploy/install-linux.sh --esegui /PERCORSO/mail-gateway MANIFEST_SHA256 "$(id -u)"
```

Lo script:
1. Verifica che lo script, la cartella e `manifest.sh` appartengano a `root`, rifiuta di sovrascrivere installazioni esistenti o di riusare utenti/gruppi `_mailgw` o `mailgwclients` preesistenti.
2. Copia `src/mailgw` e `deploy/` in una staging directory sotto `/root`, rifiuta symlink, calcola e verifica lo SHA-256 del manifest.
3. Crea i gruppi di sistema `_mailgw` e `mailgwclients`, crea l'utente di sistema `_mailgw` senza login, e aggiunge `_mailgw` e l'utente client a `mailgwclients`.
4. Installa il codice in `/opt/mailgw/app`, crea `/opt/mailgw/secrets` e `/opt/mailgw/state` (`0700`), scrive `/etc/mailgw/config.json` (`0644`), installa `/etc/systemd/system/mailgw.service` e avvia il servizio con `systemctl enable --now mailgw.service`.

Esci e rientra nella sessione (o apri una nuova login shell) affinché l'appartenenza al gruppo `mailgwclients` diventi effettiva.

Verifica lo stato del servizio:

```bash
systemctl status mailgw.service
ls -la /run/mailgw/mailgw.sock
```

## 3. Provisioning headless di segreti e account

### Inserire i segreti (0400, proprietà `_mailgw`)

Ogni segreto si digita a terminale nascosto (mai come argomento da riga di comando):

```bash
# Esempio Gmail (account "gmail1"):
sudo /root/mailgw-deploy/set-secret.sh gmail1-id
sudo /root/mailgw-deploy/set-secret.sh gmail1-secret
sudo /root/mailgw-deploy/set-secret.sh gmail1-refresh

# Esempio Outlook (account "outlook1"; outlook1-secret facoltativo per client pubblici):
sudo /root/mailgw-deploy/set-secret.sh outlook1-id
sudo /root/mailgw-deploy/set-secret.sh outlook1-refresh
```

### Registrare l'account in `/etc/mailgw/config.json`

`add-account.sh` valida la configurazione come `_mailgw` tramite `commit-config.sh`, aggiorna `/etc/mailgw/config.json` atomicamente e riavvia `mailgw.service` via `systemctl` (con rollback automatico in caso di errore):

```bash
sudo /root/mailgw-deploy/add-account.sh gmail gmail1 nome@gmail.com
sudo /root/mailgw-deploy/add-account.sh outlook outlook1 nome@outlook.com consumers
```

## 4. Gestire il tetto degli strumenti (`set-tools.sh`)

Per ispezionare o limitare gli strumenti abilitati (invia `SIGHUP` via `systemctl reload mailgw.service` senza riavviare):

```bash
sudo /root/mailgw-deploy/set-tools.sh show
sudo /root/mailgw-deploy/set-tools.sh set list_accounts,list_folders,search_messages,read_message,read_messages,list_attachments
sudo /root/mailgw-deploy/set-tools.sh all
sudo /root/mailgw-deploy/set-tools.sh set none
```

Nota: senza `keys.json` registrato, gli strumenti in modalità `ask` (`create_draft`, `save_attachment`) non sono esposti finché non vengono configurate le chiavi di approvazione o non si modificano i modi.

## 5. Configurare il proxy MCP (`mailgw-proxy`)

Su Linux `mailgw-proxy` usa `/run/mailgw/mailgw.sock` come socket predefinito. Genera la configurazione per il tuo client MCP:

```bash
mailgw-proxy --print-config claude-code --attachments-root "$HOME/mail-attachments-root"
mailgw-proxy --print-config codex --attachments-root "$HOME/mail-attachments-root"
```

Assicurati che la cartella `--attachments-root` esista, appartenga al tuo utente e abbia permessi `0700` (`mkdir -m 0700 "$HOME/mail-attachments-root"`).

Gli allegati salvati su Linux ricevono permessi `0600` (non eseguibili), l'attributo esteso `user.xdg.origin.url` se supportato dal filesystem (con fallback sicuro su filesystem senza xattr) e il suffisso `.bloccato` per estensioni eseguibili/installabili (incluse `.desktop`, `.AppImage`, `.deb`, `.rpm`, `.run`).

## 6. Rimozione

```bash
sudo systemctl disable --now mailgw.service
sudo rm -f /etc/systemd/system/mailgw.service
sudo systemctl daemon-reload
sudo rm -rf /opt/mailgw /etc/mailgw /run/mailgw
sudo userdel _mailgw
sudo groupdel mailgwclients
sudo groupdel _mailgw 2>/dev/null || true
```
