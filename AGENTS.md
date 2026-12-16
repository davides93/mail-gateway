# AGENTS.md

## Guardrails

- **Stdlib-only runtime**: Keep `dependencies = []` in `pyproject.toml`. Do not add third-party runtime dependencies.
- **No suppressed checks**: Do not disable enabled lint rules, add broad `# noqa` or `# type: ignore` suppressions, or skip hooks to make checks pass.

## Local Validation Commands

Run these commands from the repository root before committing or opening a pull request. They match the static checks executed in `.github/workflows/ci.yml`:

```bash
uv run --locked --python 3.12 ruff check src tests tools deploy/launch.py
uv run --locked --python 3.12 ruff format --check src tests tools deploy/launch.py
uv run --locked --python 3.12 mypy --python-version 3.12 src
uv run --locked --python 3.12 pytest -q
```

To run the configured git hooks across the whole repository:

```bash
pre-commit run --all-files
```
