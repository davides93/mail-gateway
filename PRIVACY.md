# Privacy Policy — mail-gateway (`mailgw`)

_Last updated: December 9, 2026_

## Overview

**mail-gateway** (`mailgw`) is an open-source, self-hosted, local-first email gateway and Model Context Protocol (MCP) server. It runs entirely on the user's own computer.

## Data Collection and Sharing

- **No central servers or telemetry:** `mailgw` does not operate any remote servers, analytics, tracking, or telemetry.
- **No third-party sharing:** Your email messages, attachments, metadata, and OAuth tokens are never transmitted to, stored by, or shared with the project maintainers or any third party.
- **Direct provider communication:** All requests happen strictly between your local machine and the email provider you explicitly configure (Google Gmail API, Microsoft Graph, or your IMAP server).

## Google User Data (Gmail API)

When you connect a Gmail account via OAuth 2.0, `mailgw` requests only the following scopes:

- `https://www.googleapis.com/auth/gmail.readonly` — used solely to search and read messages and download attachments locally at your request.
- `https://www.googleapis.com/auth/gmail.compose` — used solely to create email drafts locally at your request (`mailgw` does not implement or expose any email sending endpoint).

### Storage and Retention

- OAuth credentials and refresh tokens are stored exclusively on your local machine in a restricted directory (`/Library/Application Support/mailgw/secrets/`) accessible only to the dedicated local service user (`_mailgw`).
- Email content is processed in memory and returned only to your local MCP client; attachments are saved only to the local folder you specify when explicitly requested.

### Revocation and Deletion

You can revoke access at any time from your Google Account permissions page ([https://myaccount.google.com/permissions](https://myaccount.google.com/permissions)) and delete all locally stored credentials by removing the files in `/Library/Application Support/mailgw/secrets/` or running the uninstall script.

## Contact

For questions or issues regarding this open-source project, please open an issue on the GitHub repository: [https://github.com/davides93/mail-gateway/issues](https://github.com/davides93/mail-gateway/issues).

---

## Informativa sulla Privacy (Italiano)

**mail-gateway** (`mailgw`) è un gateway email e server MCP open source, auto-ospitato ed eseguito esclusivamente in locale sul computer dell'utente. Non raccoglie telemetria, non invia dati a server esterni o terze parti e comunica unicamente in modo diretto tra il dispositivo locale e il provider email configurato dall'utente (Gmail, Microsoft Graph o IMAP). I token OAuth restano salvati solo in locale in una cartella protetta e possono essere revocati o eliminati in qualsiasi momento dalle impostazioni dell'account Google o rimuovendo i file locali.
