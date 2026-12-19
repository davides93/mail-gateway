# Agent & Contributor Guide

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

- **Workflow linting (`actionlint` + `shellcheck` on `.github/workflows/*.yml`)**:

  ```bash
  uv run --locked --python 3.12 actionlint
  ```

## Test markers

Tests that depend on macOS-only APIs or tools (`LOCAL_PEERCRED` in `src/mailgw/peercred.py`, `/usr/bin/xattr` quarantine attributes, `/usr/bin/osacompile`, or `xcrun`/`swiftc`) are marked with `@pytest.mark.macos` (registered in `pyproject.toml`).

- Always keep new macOS-only tests marked with `@pytest.mark.macos` so Linux CI remains green.
- Never remove or weaken existing tests; all tests run on `macos-15` in CI.

## CI workflow overview

`.github/workflows/ci.yml` runs on pull requests targeting `main` and pushes to `main`:

- `lint-workflows` runs on `ubuntu-latest` for every pull request and `main` push, validating `.github/workflows/*.yml` with `actionlint` and `shellcheck`.
- `test-linux` runs on `ubuntu-latest` for every pull request and `main` push.
- `test-macos` runs on `macos-15` for every `main` push and for pull requests modifying `src/**`, `app/**`, `tests/**`, `deploy/**`, `pyproject.toml`, `uv.lock`, or `.github/workflows/ci.yml`.
- `ci-gate` aggregates job results and is the required status check for branch protection so documentation-only pull requests pass cleanly when `test-macos` is skipped.

## Main branch ruleset

`.github/rulesets/main.json` is the versioned source of truth for the GitHub repository ruleset protecting `main` (`~DEFAULT_BRANCH`):

- Blocks branch deletion and force-pushes (`deletion`, `non_fast_forward`).
- Requires changes to enter via pull request with `required_approving_review_count: 0` so solo maintainers are not blocked.
- Requires only `ci-gate` (`GitHub Actions`, integration ID `15368`) with `strict_required_status_checks_policy: false`. **Do not** add `test-macos`, `test-linux`, or `changes` as required status checks—requiring `test-macos` directly would permanently block documentation-only pull requests when `test-macos` is skipped.

GitHub repository settings live outside git, so merging `.github/rulesets/main.json` does not activate or update the ruleset automatically. A repository administrator must inspect and apply it via `gh api` (or GitHub Settings → Rules → Rulesets):

- **Inspect live rulesets:**

  ```bash
  gh api repos/davides93/mail-gateway/rulesets
  ```

- **Create the ruleset from the versioned manifest:**

  ```bash
  gh api -X POST repos/davides93/mail-gateway/rulesets --input .github/rulesets/main.json
  ```

- **Update an existing ruleset (replace `<ruleset-id>` with the ID from the inspect command):**

  ```bash
  gh api -X PUT repos/davides93/mail-gateway/rulesets/<ruleset-id> --input .github/rulesets/main.json
  ```

# AGENTS.md

Istruzioni e controlli locali per chi lavora su `mail-gateway`.

## Controlli locali e release

1. **Test suite (Python 3.12, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 pytest -q
   ```

   Nota: i test dell'app SwiftUI, del controllo peer Unix e della quarantena allegati richiedono macOS.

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
