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

- **macOS (Swift checks + full test suite, including socket peer credentials, quarantine xattr, osacompile, and Swift app tests)**:

  ```bash
  app/check-swift.sh
  uv run --locked --python 3.12 pytest -q
  ```

- **Linux (cross-platform test suite, excluding `@pytest.mark.macos` tests)**:

  ```bash
  uv run --locked --python 3.12 pytest -q -m "not macos"
  ```

- **Shell script linting (all scripts in `app/` and `deploy/`, matching `.github/workflows/ci.yml` and `.github/workflows/release.yml`)**:

  ```bash
  uv run --locked --python 3.12 shellcheck --severity=style app/*.sh deploy/*.sh
  ```

  Or via `pre-commit` (configured in `.pre-commit-config.yaml` with `shellcheck-py`):

  ```bash
  pre-commit run shellcheck --all-files
  ```

- **Workflow linting (`actionlint` + `shellcheck` on `.github/workflows/*.yml`)**:

  ```bash
  uv run --locked --python 3.12 actionlint
  ```

- **Main branch ruleset drift check and idempotent sync (`tools/sync_ruleset.py`, Python stdlib only)**:

  ```bash
  python3 tools/sync_ruleset.py --check
  python3 tools/sync_ruleset.py --apply
  ```

## Test markers

Tests that depend on macOS-only APIs or tools (`LOCAL_PEERCRED` in `src/mailgw/peercred.py`, `/usr/bin/xattr` quarantine attributes, `/usr/bin/osacompile`, or `xcrun`/`swiftc`) are marked with `@pytest.mark.macos` (registered in `pyproject.toml`).

- Always keep new macOS-only tests marked with `@pytest.mark.macos` so Linux CI remains green.
- Never remove or weaken existing tests; all tests run on `macos-15` in CI.

## CI workflow overview

`.github/workflows/ci.yml` runs on pull requests targeting `main` and pushes to `main`:

- `changes` detects modified paths on pull requests and sets `macos` and `release` outputs (both are always `true` on pushes to `main`).
- `lint-workflows` runs on `ubuntu-latest` for every pull request and `main` push, validating `.github/workflows/*.yml` with `actionlint` and `shellcheck`.
- `shellcheck` runs on `ubuntu-latest` for every pull request and `main` push, linting `app/*.sh` and `deploy/*.sh` with pinned `shellcheck-py` (`--severity=style`).
- `test-linux` runs on `ubuntu-latest` for every pull request and `main` push.
- `test-macos` depends on Linux and runs on `macos-15` for every `main` push and for pull requests where `macos` (`app/**`, `deploy/**`, `src/mailgw/peercred.py`, `src/mailgw/verify.py`, `src/mailgw_proxy/attachments.py`, `tests/test_app.py`, `tests/test_deploy.py`, `tests/test_guards.py`, `tests/test_review.py`, `tests/test_gate.py`, `tests/test_flow.py`, `pyproject.toml`, `uv.lock`, `.swift-format`, or `.github/workflows/ci.yml`) or `release` is `true`. It runs `app/check-swift.sh` before the macOS pytest step.
- When `release` is `true` (every `main` push and pull requests modifying `app/**`, `deploy/**`, `.github/workflows/ci.yml`, or `.github/workflows/release.yml`), `test-macos` also verifies a clean git tree across `app`, `deploy`, and `src`, runs `app/release.sh "$RUNNER_TEMP/release"` without a tag argument, verifies `shasum -a 256 -c SHA256SUMS` and the generated artifacts on macOS, and uploads them as `ci-release-dry-run` (`retention-days: 1`).
- `verify-release-linux` runs on `ubuntu-latest` whenever `release` is `true`, downloads `ci-release-dry-run`, verifies `sha256sum -c SHA256SUMS`, and checks that `IMPRONTE.txt` contains `versione:`, `commit:`, and `impronta-app:` entries.
- `ci-gate` aggregates `changes`, `lint-workflows`, `shellcheck`, `test-linux`, `test-macos`, and `verify-release-linux` results and is the required status check for branch protection so documentation-only pull requests pass cleanly when `test-macos` and `verify-release-linux` are skipped.

To reproduce the CI release dry run locally (on macOS for packaging, and on macOS/Linux for checksum verification):

```sh
app/release.sh /tmp/mailgw-release
cd /tmp/mailgw-release && sha256sum -c SHA256SUMS
```

`.github/workflows/release.yml` also runs the same pinned `shellcheck` command as a prerequisite (`needs: shellcheck`) before the `build` job.

## Main branch ruleset

`.github/rulesets/main.json` is the versioned source of truth for the GitHub repository ruleset protecting `main` (`~DEFAULT_BRANCH`):

- Blocks branch deletion and force-pushes (`deletion`, `non_fast_forward`).
- Requires changes to enter via pull request with `required_approving_review_count: 0` so solo maintainers are not blocked.
- Requires only `ci-gate` (`GitHub Actions`, integration ID `15368`) with `strict_required_status_checks_policy: false`. **Do not** add `test-macos`, `test-linux`, or `changes` as required status checks—requiring `test-macos` directly would permanently block documentation-only pull requests when `test-macos` is skipped.

`.github/workflows/ruleset-sync.yml` keeps live GitHub branch protection reconciled with `.github/rulesets/main.json` and guards against drift:

- **PR validation (`--plan`) & scheduled drift guard (`--check`)**: runs `python3 tools/sync_ruleset.py --plan` on pull requests touching `.github/rulesets/main.json`, `tools/sync_ruleset.py`, or `.github/workflows/ruleset-sync.yml` (validating the manifest and previewing drift without failing on expected pre-merge or pre-bootstrap drift), and runs strict `python3 tools/sync_ruleset.py --check` on manual `workflow_dispatch` (default `apply=false`), plus daily (`0 6 * * *` UTC) once the repository variable `RULESET_GUARD=true` is set.
- **Manual reconciliation (`--apply`)**: runs `python3 tools/sync_ruleset.py --apply` only on manual `workflow_dispatch` with `apply=true`; merging never changes branch protection.
- **Required repository secret (`RULESET_ADMIN_TOKEN`)**: GitHub's default `GITHUB_TOKEN` cannot modify repository rulesets. Configure a repository secret named `RULESET_ADMIN_TOKEN` (Settings → Secrets and variables → Actions → New repository secret) containing a fine-grained personal access token scoped to `davides93/mail-gateway` with **`Administration: Read and write`** permission. If `RULESET_ADMIN_TOKEN` is not configured, the `apply` job fails with the local remediation command below.

To inspect drift or bootstrap/reconcile protection locally as a repository administrator (uses `RULESET_ADMIN_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`):

- **Check live `main` ruleset against `.github/rulesets/main.json`:**

  ```bash
  python3 tools/sync_ruleset.py --check
  ```

- **Idempotently create or update the live `main` ruleset:**

  ```bash
  python3 tools/sync_ruleset.py --apply
  ```

# AGENTS.md

Istruzioni e controlli locali per chi lavora su `mail-gateway`.

## Controlli locali e release

1. **Controlli Swift (macOS, `swift-format` + `swiftc -warnings-as-errors`):**

   ```sh
   app/check-swift.sh
   ```

2. **Test suite (Python 3.12, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 pytest -q
   ```

   Nota: i test dell'app SwiftUI, del controllo peer Unix e della quarantena allegati richiedono macOS.

3. **Lint dei workflow GitHub Actions (`actionlint` + `shellcheck`, ambiente bloccato):**

   ```sh
   uv run --locked --python 3.12 actionlint
   ```

4. **Costruzione locale degli archivi di release (macOS):**

   ```sh
   app/release.sh /tmp/mailgw-release [app-vX.Y.Z]
   ```

   Produce `MailGateway-<version>-non-firmata.zip`, `mail-gateway-<version>-sorgenti.tar.gz`,
   `IMPRONTE.txt` e `SHA256SUMS`. L'app prodotta non è firmata: la firma con Personal Team resta sul Mac.

5. **Verifica dei checksum SHA-256:**

   ```sh
   cd /tmp/mailgw-release && sha256sum -c SHA256SUMS
   ```

6. **Verifica delle attestazioni di provenienza GitHub (sugli archivi scaricati da una release):**

   ```sh
   gh attestation verify MailGateway-X.Y.Z-non-firmata.zip --repo davides93/mail-gateway
   gh attestation verify mail-gateway-X.Y.Z-sorgenti.tar.gz --repo davides93/mail-gateway
   ```

6. **Verifica drift e sincronizzazione idempotente del ruleset di `main` (`.github/workflows/ruleset-sync.yml`):**

   ```sh
   python3 tools/sync_ruleset.py --check
   python3 tools/sync_ruleset.py --apply
   ```

   Il workflow `.github/workflows/ruleset-sync.yml` esegue `--plan` sulle PR che toccano `.github/rulesets/main.json`, `tools/sync_ruleset.py` o `.github/workflows/ruleset-sync.yml` (validando il manifest e mostrando il diff senza bloccare modifiche pre-merge o stato pre-bootstrap), esegue `--check` rigoroso via `workflow_dispatch` (e ogni giorno se la variabile `RULESET_GUARD` vale `true`), ed esegue `--apply` solo con `workflow_dispatch` e `apply=true`, usando il secret `RULESET_ADMIN_TOKEN` (`Administration: Read and write`).

## Guardrail del repository

- **Dipendenze runtime:** `pyproject.toml` mantiene `dependencies = []` (solo libreria standard Python nel servizio privilegiato). Non aggiungere dipendenze Python di terze parti.
- **Sicurezza dei workflow GitHub Actions (`.github/workflows/release.yml`):**
  - Mantenere `permissions: contents: read` a livello di workflow e mantenere il job `build` in sola lettura (nessun `contents: write`, `id-token: write` o `attestations: write`).
  - Concedere `contents: write`, `id-token: write` e `attestations: write` solo al job `publish` (eseguito esclusivamente su tag `app-v*`).
  - Mantenere `persist-credentials: false` su `actions/checkout` e fissare tutte le GitHub Actions a uno SHA di commit completo a 40 caratteri.
- **Aggiornamenti dipendenze (`.github/dependabot.yml`):**
  - Dependabot gestisce gli aggiornamenti settimanali raggruppati (con cooldown di 7 giorni) per le GitHub Actions fissate a SHA nei workflow e per le dipendenze di sviluppo in `uv.lock`.
  - Gli input `version` di `astral-sh/setup-uv` in `.github/workflows/ci.yml` e `.github/workflows/release.yml` non sono aggiornati automaticamente da Dependabot e richiedono aggiornamento manuale.
- **Artefatti di release:** non rimuovere o alterare la generazione di `IMPRONTE.txt` e `SHA256SUMS` in `app/release.sh`. La firma Apple Developer e la notarizzazione in CI restano fuori ambito.
