# Agent & Contributor Guide

## Running tests locally

Run the exact commands used in `.github/workflows/ci.yml` before opening a pull request:

- **macOS (full test suite, including quarantine xattr, osacompile, and Swift app tests)**:

  ```bash
  uv run --locked --python 3.12 pytest -q
  ```

- **Linux (cross-platform test suite, including Unix socket `SO_PEERCRED` integration tests, excluding `@pytest.mark.macos` tests)**:

  ```bash
  uv run --locked --python 3.12 pytest -q -m "not macos"
  ```

- **Workflow linting (`actionlint` + `shellcheck` on `.github/workflows/*.yml`)**:

  ```bash
  uv run --locked --python 3.12 actionlint
  ```

## Test markers

Tests that depend on macOS-only APIs or tools (`/usr/bin/xattr` / `fsetxattr` quarantine attributes, `/usr/bin/osacompile`, or `xcrun`/`swiftc`) are marked with `@pytest.mark.macos` (registered in `pyproject.toml`). Unix socket peer credential checks (`src/mailgw/peercred.py`) support both macOS (`LOCAL_PEERCRED`) and Linux (`SO_PEERCRED`), so socket integration tests run on Linux unless they also write quarantined attachments.

- Always keep new macOS-only tests marked with `@pytest.mark.macos` so Linux CI remains green.
- Never remove or weaken existing tests; all tests run on `macos-15` on every `main` push.

## CI workflow overview

`.github/workflows/ci.yml` runs on pull requests targeting `main` and pushes to `main`:

- `lint-workflows` runs on `ubuntu-latest` for every pull request and `main` push, validating `.github/workflows/*.yml` with `actionlint` and `shellcheck`.
- `test-linux` runs on `ubuntu-latest` for every pull request and `main` push.
- `test-macos` depends on both `changes` and `test-linux` (`needs: [changes, test-linux]`), so it never queues on `macos-15` after a Linux failure. It runs the full `pytest -q` suite on every `main` push, and runs `pytest -q -m macos` on pull requests modifying macOS-relevant paths (`app/`, `deploy/`, `src/mailgw/peercred.py`, `src/mailgw/verify.py`, `src/mailgw_proxy/attachments.py`, `tests/test_app.py`, `tests/test_deploy.py`, `tests/test_guards.py`, `tests/test_review.py`, `tests/test_gate.py`, `tests/test_flow.py`, `pyproject.toml`, `uv.lock`, or `.github/workflows/ci.yml`).
- `ci-gate` aggregates job results and is the required status check for branch protection so pull requests that skip `test-macos` pass cleanly once `test-linux` succeeds.

# AGENTS.md

Istruzioni e controlli locali per chi lavora su `mail-gateway`.

## Controlli locali e release

1. **Test suite (Python 3.12, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 pytest -q
   ```

   Nota: i test dell'app SwiftUI, di `osacompile` e della quarantena allegati richiedono macOS (il controllo peer Unix funziona anche su Linux tramite `SO_PEERCRED`).

2. **Lint dei workflow GitHub Actions (`actionlint` + `shellcheck`, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 actionlint
   ```

3. **Costruzione locale degli archivi di release (macOS):**

   ```sh
   app/release.sh /tmp/mailgw-release [app-vX.Y.Z]
   ```

   Produce `MailGateway-<version>-non-firmata.zip`, `mail-gateway-<version>-sorgenti.tar.gz`,
   `IMPRONTE.txt` e `SHA256SUMS`. L'app prodotta non è firmata: la firma con Personal Team resta sul Mac.

4. **Verifica dei checksum SHA-256:**

   ```sh
   cd /tmp/mailgw-release && sha256sum -c SHA256SUMS
   ```

5. **Verifica delle attestazioni di provenienza GitHub (sugli archivi scaricati da una release):**

   ```sh
   gh attestation verify MailGateway-X.Y.Z-non-firmata.zip --repo davides93/mail-gateway
   gh attestation verify mail-gateway-X.Y.Z-sorgenti.tar.gz --repo davides93/mail-gateway
   ```

## Guardrail del repository

- **Dipendenze runtime:** `pyproject.toml` mantiene `dependencies = []` (solo libreria standard Python nel servizio privilegiato). Non aggiungere dipendenze Python di terze parti.
- **Sicurezza dei workflow GitHub Actions (`.github/workflows/release.yml`):**
  - Mantenere `permissions: contents: read` a livello di workflow e mantenere il job `build` in sola lettura (nessun `contents: write`, `id-token: write` o `attestations: write`).
  - Concedere `contents: write`, `id-token: write` e `attestations: write` solo al job `publish` (eseguito esclusivamente su tag `app-v*`).
  - Mantenere `persist-credentials: false` su `actions/checkout` e fissare tutte le GitHub Actions a uno SHA di commit completo a 40 caratteri.
- **Artefatti di release:** non rimuovere o alterare la generazione di `IMPRONTE.txt` e `SHA256SUMS` in `app/release.sh`. La firma Apple Developer e la notarizzazione in CI restano fuori ambito.
