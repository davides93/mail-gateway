# mail-gateway (`mailgw`)

A local-first, read-only & draft-only **Model Context Protocol (MCP)** email gateway for **Gmail**, **Microsoft Outlook (Graph API)**, and **IMAP**, designed with strict privilege separation so AI assistants can read emails and prepare drafts **without ever having access to credentials or the ability to send, delete, move, or modify messages**.

## Architecture

```text
MCP Client ──▶ mailgw_proxy (MCP stdio) ──▶ Unix socket ──▶ mailgw (isolated user) ──▶ Email Providers
```

- **`mailgw`** — Privileged local daemon running under an unprivileged dedicated service user (`_mailgw` on macOS) with zero third-party Python dependencies (pure standard library). Only this process can read OAuth tokens / IMAP passwords.
- **`mailgw_proxy`** — Lightweight MCP stdio server running under the normal user account (member of `mailgwclients`). Exposes strictly 6 tools and isolates saved attachments to a single configured `--attachments-root` directory.

## Exposed MCP Tools

The MCP interface exposes **only** these 6 operations ([`CONTRACT.md`](CONTRACT.md)):

| Tool | Description |
|---|---|
| `list_accounts` | List configured email accounts and status |
| `search_messages` | Search messages with pagination and provider-safe filters |
| `read_message` | Read sanitized message headers/body (prompt-injection hardened) |
| `list_attachments` | List attachment metadata for a message |
| `save_attachment` | Save an attachment safely under `--attachments-root` (quarantined, executable extensions renamed) |
| `create_draft` | Create a plain-text draft only (never sends, deletes, moves, or modifies labels) |

**No send, reply, forward, delete, trash, archive, or label-mutation tools exist in the protocol or daemon.**

## Security Model

- **Credential isolation:** OAuth secrets and tokens live in root-managed / `_mailgw`-owned `0400` files inside a `0700` directory, never readable by the MCP client process or AI agent.
- **Zero third-party dependencies:** `mailgw` uses only the Python >= 3.12 standard library.
- **Strict API route allowlists:** Provider clients allow only read and draft-creation endpoints; send/delete routes are blocked in code.
- **Attachment safety:** Saved attachments are restricted to `--attachments-root`, never overwrite existing files, receive macOS quarantine attributes, and executable extensions are suffixed with `.bloccato`.
- **Header & content sanitization:** Strict ASCII email validation (preventing header injection) and bounded text output.

## Quick Start

### 1. Run tests (with local fakes, no real accounts required)

```bash
uv run --python 3.12 pytest
```

### 2. Run the MCP proxy

```bash
PYTHONPATH=src python3.12 -m mailgw_proxy --attachments-root /path/to/attachments-root
```

Example MCP client configuration (`stdio`):

- **Command:** `/path/to/mail-gateway/.venv/bin/python` (any Python >= 3.12)
- **Args:** `["-B", "-s", "-m", "mailgw_proxy", "--attachments-root", "/path/to/attachments-root"]`
- **Env:** `{"PYTHONPATH": "/path/to/mail-gateway/src"}` (optional `MAILGW_SOCKET`, default `/var/db/mailgw-run/mailgw.sock`)

### 3. macOS privileged deployment & OAuth setup

See [`deploy/README.md`](deploy/README.md) for the privileged macOS `launchd` installation (`_mailgw` user isolation, `set-secret.sh`, `add-account.sh`) and [`tools/google_consent.py`](tools/google_consent.py) for local PKCE OAuth setup.

## Privacy Policy

See [`PRIVACY.md`](PRIVACY.md).

## License

[MIT](LICENSE)
