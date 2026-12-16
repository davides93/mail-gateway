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

## Test markers

Tests that depend on macOS-only APIs or tools (`LOCAL_PEERCRED` in `src/mailgw/peercred.py`, `/usr/bin/xattr` quarantine attributes, `/usr/bin/osacompile`, or `xcrun`/`swiftc`) are marked with `@pytest.mark.macos` (registered in `pyproject.toml`).

- Always keep new macOS-only tests marked with `@pytest.mark.macos` so Linux CI remains green.
- Never remove or weaken existing tests; all tests run on `macos-15` in CI.

## CI workflow overview

`.github/workflows/ci.yml` runs on pull requests targeting `main` and pushes to `main`:

- `test-linux` runs on `ubuntu-latest` for every pull request and `main` push.
- `test-macos` runs on `macos-15` for every `main` push and for pull requests modifying `src/**`, `app/**`, `tests/**`, `deploy/**`, `pyproject.toml`, `uv.lock`, or `.github/workflows/ci.yml`.
- `ci-gate` aggregates job results and is the required status check for branch protection so documentation-only pull requests pass cleanly when `test-macos` is skipped.
