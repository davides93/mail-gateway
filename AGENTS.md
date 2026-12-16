# Agent & Contributor Guide

## Static analysis & guardrails

- **Stdlib-only runtime**: Keep `dependencies = []` in `pyproject.toml`. Do not add third-party runtime dependencies.
- **No suppressed checks**: Do not disable enabled lint rules, add broad `# noqa` or `# type: ignore` suppressions, or skip hooks to make checks pass.

Run these static checks from the repository root before committing or opening a pull request (they match `.github/workflows/ci.yml`):

```bash
uv run --locked --python 3.12 ruff check src tests tools deploy/launch.py
uv run --locked --python 3.12 ruff format --check src tests tools deploy/launch.py
uv run --locked --python 3.12 mypy --python-version 3.12 src
```

To run the configured git hooks across the whole repository:

```bash
pre-commit run --all-files
```

## Running tests locally

Run the exact commands used in `.github/workflows/ci.yml` before opening a pull request:

- **macOS (full test suite, including socket peer credentials, quarantine xattr, osacompile, and Swift app tests)**:

  ```bash
  uv run --locked --python 3.12 pytest -q
  ```

- **Linux (cross-platform test suite, excluding `@pytest.mark.macos` tests)**:

  ```bash
  uv run --locked --python 3.12 pytest -q -m "not macos"
  ```

## Test markers

Tests that depend on macOS-only APIs or tools (`LOCAL_PEERCRED` in `src/mailgw/peercred.py`, `/usr/bin/xattr` quarantine attributes, `/usr/bin/osacompile`, or `xcrun`/`swiftc`) are marked with `@pytest.mark.macos` (registered in `pyproject.toml`).

- Always keep new macOS-only tests marked with `@pytest.mark.macos` so Linux CI remains green.
- Never remove or weaken existing tests; all tests run on `macos-15` in CI.

## CI workflow overview

`.github/workflows/ci.yml` runs on pull requests targeting `main` and pushes to `main`:

- `test-linux` runs on `ubuntu-latest` for every pull request and `main` push (Ruff lint, Ruff format, Mypy, and Linux cross-platform tests).
- `test-macos` runs on `macos-15` for every `main` push and for pull requests modifying `src/**`, `app/**`, `tests/**`, `deploy/**`, `pyproject.toml`, `uv.lock`, or `.github/workflows/ci.yml`.
- `ci-gate` aggregates job results and is the required status check for branch protection so documentation-only pull requests pass cleanly when `test-macos` is skipped.

# AGENTS.md

Istruzioni e controlli locali per chi lavora su `mail-gateway`.

## Controlli locali e release

1. **Test suite (Python 3.12, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 pytest -q
   ```

   Nota: i test dell'app SwiftUI, del controllo peer Unix e della quarantena allegati richiedono macOS.

2. **Costruzione locale degli archivi di release (macOS):**

   ```sh
   app/release.sh /tmp/mailgw-release [app-vX.Y.Z]
   ```

   Produce `MailGateway-<version>-non-firmata.zip`, `mail-gateway-<version>-sorgenti.tar.gz`,
   `IMPRONTE.txt` e `SHA256SUMS`. L'app prodotta non è firmata: la firma con Personal Team resta sul Mac.

3. **Verifica dei checksum SHA-256:**

   ```sh
   cd /tmp/mailgw-release && sha256sum -c SHA256SUMS
   ```

4. **Verifica delle attestazioni di provenienza GitHub (sugli archivi scaricati da una release):**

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
