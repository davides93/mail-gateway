#!/usr/bin/env python3
"""Idempotent GitHub repository ruleset sync and drift-check CLI.

Uses only the Python standard library (zero third-party runtime dependencies).

Usage:
    python3 tools/sync_ruleset.py --check
    python3 tools/sync_ruleset.py --plan
    python3 tools/sync_ruleset.py --apply
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO_ROOT / ".github" / "rulesets" / "main.json"
DEFAULT_REPO = "davides93/mail-gateway"
DEFAULT_BRANCH = "main"
DEFAULT_API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
LOCAL_APPLY_CMD = "python3 tools/sync_ruleset.py --apply"

DECLARATIVE_TOP_LEVEL_KEYS = (
    "name",
    "target",
    "enforcement",
    "bypass_actors",
    "conditions",
    "rules",
)
RULE_METADATA_KEYS = {
    "ruleset_id",
    "ruleset_source_type",
    "ruleset_source",
}


class GitHubAPIError(RuntimeError):
    """Raised when a GitHub REST API request fails."""

    def __init__(self, status: int, message: str, url: str) -> None:
        super().__init__(f"GitHub API {status} for {url}: {message}")
        self.status = status
        self.message = message
        self.url = url


@dataclass(frozen=True)
class SyncResult:
    """Outcome of a --check or --apply operation."""

    ok: bool
    action: str
    diffs: tuple[str, ...] = ()
    ruleset_id: int | None = None
    message: str = ""


def load_manifest(path: Path) -> dict[str, Any]:
    """Load and minimally validate a repository ruleset JSON manifest."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Ruleset manifest must be a JSON object: {path}")
    for required in ("name", "target", "enforcement", "rules"):
        if required not in raw:
            raise ValueError(
                f"Ruleset manifest missing required key {required!r}: {path}"
            )
    return raw


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _normalize_bypass_actors(actors: Any) -> list[dict[str, Any]]:
    if not actors:
        return []
    normalized: list[dict[str, Any]] = []
    for actor in actors:
        entry = {
            "actor_id": actor.get("actor_id"),
            "actor_type": actor.get("actor_type"),
            "bypass_mode": actor.get("bypass_mode"),
        }
        normalized.append(entry)
    normalized.sort(
        key=lambda item: (
            str(item.get("actor_type") or ""),
            -1 if item.get("actor_id") is None else int(item["actor_id"]),
            str(item.get("bypass_mode") or ""),
        )
    )
    return normalized


def _normalize_conditions(conditions: Any) -> dict[str, Any]:
    if not isinstance(conditions, dict):
        return {}
    out: dict[str, Any] = {}
    for key in sorted(conditions):
        val = conditions[key]
        if key == "ref_name" and isinstance(val, dict):
            out["ref_name"] = {
                "include": sorted(val.get("include") or []),
                "exclude": sorted(val.get("exclude") or []),
            }
        else:
            out[key] = val
    return out


def _normalize_parameter_value(key: str, value: Any) -> Any:
    if key == "required_status_checks" and isinstance(value, list):
        checks: list[dict[str, Any]] = []
        for check in value:
            if isinstance(check, dict):
                item: dict[str, Any] = {"context": check.get("context")}
                if "integration_id" in check:
                    item["integration_id"] = check.get("integration_id")
                checks.append(item)
        checks.sort(
            key=lambda item: (
                str(item.get("context") or ""),
                -1
                if item.get("integration_id") is None
                else int(item["integration_id"]),
            )
        )
        return checks
    if isinstance(value, dict):
        return {k: _normalize_parameter_value(k, value[k]) for k in sorted(value)}
    if isinstance(value, list):
        return [_normalize_parameter_value(key, item) for item in value]
    return value


def _normalize_rule(
    rule: dict[str, Any],
    *,
    desired_param_keys: set[str] | None = None,
) -> dict[str, Any]:
    cleaned = {k: v for k, v in rule.items() if k not in RULE_METADATA_KEYS}
    rule_type = cleaned.get("type")
    raw_params = cleaned.get("parameters")
    if isinstance(raw_params, dict):
        if desired_param_keys is not None:
            filtered = {k: raw_params[k] for k in desired_param_keys if k in raw_params}
        else:
            filtered = raw_params
        params = {
            k: _normalize_parameter_value(k, filtered[k]) for k in sorted(filtered)
        }
    else:
        params = {}
    normalized: dict[str, Any] = {"type": rule_type}
    if params:
        normalized["parameters"] = params
    return normalized


def _desired_param_keys_by_type(
    desired_rules: list[dict[str, Any]],
) -> dict[str, set[str]]:
    counts: dict[str, int] = {}
    keys_by_type: dict[str, set[str]] = {}
    for rule in desired_rules:
        rtype = rule.get("type")
        if not isinstance(rtype, str):
            continue
        counts[rtype] = counts.get(rtype, 0) + 1
        raw_params = rule.get("parameters")
        keys_by_type[rtype] = (
            set(raw_params.keys()) if isinstance(raw_params, dict) else set()
        )
    return {
        rtype: keys for rtype, keys in keys_by_type.items() if counts.get(rtype) == 1
    }


def normalize_rules(
    rules: list[dict[str, Any]],
    *,
    reference_rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Normalize a list of ruleset rules for deterministic comparison.

    When reference_rules (from the desired manifest) is provided, live rule
    parameters for matching rule types are projected onto the keys declared in
    reference_rules so GitHub-injected default parameters do not trigger false
    drift. Missing rules, extra rules, and changes to any declared parameter are
    all preserved and detected.
    """
    param_keys_map = (
        _desired_param_keys_by_type(reference_rules)
        if reference_rules is not None
        else {}
    )
    normalized: list[dict[str, Any]] = []
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        rtype = rule.get("type")
        desired_keys = param_keys_map.get(rtype) if isinstance(rtype, str) else None
        normalized.append(_normalize_rule(rule, desired_param_keys=desired_keys))
    normalized.sort(
        key=lambda item: (str(item.get("type") or ""), _canonical_json(item))
    )
    return normalized


def normalize_ruleset(
    payload: dict[str, Any],
    *,
    reference: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize a full repository ruleset payload, stripping server metadata."""
    ref_rules = reference.get("rules") if isinstance(reference, dict) else None
    return {
        "name": payload.get("name"),
        "target": payload.get("target"),
        "enforcement": payload.get("enforcement"),
        "bypass_actors": _normalize_bypass_actors(payload.get("bypass_actors")),
        "conditions": _normalize_conditions(payload.get("conditions")),
        "rules": normalize_rules(payload.get("rules") or [], reference_rules=ref_rules),
    }


def diff_rules(
    desired_rules: list[dict[str, Any]],
    live_rules: list[dict[str, Any]],
) -> list[str]:
    """Return human-readable drift descriptions between desired and live rules."""
    norm_desired = normalize_rules(desired_rules)
    norm_live = normalize_rules(live_rules, reference_rules=desired_rules)
    if norm_desired == norm_live:
        return []

    diffs: list[str] = []
    desired_by_type: dict[str, list[dict[str, Any]]] = {}
    live_by_type: dict[str, list[dict[str, Any]]] = {}
    for rule in norm_desired:
        desired_by_type.setdefault(str(rule.get("type")), []).append(rule)
    for rule in norm_live:
        live_by_type.setdefault(str(rule.get("type")), []).append(rule)

    for rtype in sorted(set(desired_by_type) | set(live_by_type)):
        d_list = desired_by_type.get(rtype)
        l_list = live_by_type.get(rtype)
        if d_list is None:
            diffs.append(
                f"rules[{rtype}]: unexpected live rule {_canonical_json(l_list)}"
            )
        elif l_list is None:
            diffs.append(
                f"rules[{rtype}]: missing required rule {_canonical_json(d_list)}"
            )
        elif d_list != l_list:
            diffs.append(
                f"rules[{rtype}]: expected {_canonical_json(d_list)}, got {_canonical_json(l_list)}"
            )
    return diffs


def diff_rulesets(desired: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """Return human-readable drift descriptions between desired and live rulesets."""
    norm_desired = normalize_ruleset(desired)
    norm_live = normalize_ruleset(live, reference=desired)
    diffs: list[str] = []
    for key in DECLARATIVE_TOP_LEVEL_KEYS:
        if key == "rules":
            diffs.extend(
                diff_rules(desired.get("rules") or [], live.get("rules") or [])
            )
            continue
        if norm_desired[key] != norm_live[key]:
            diffs.append(
                f"{key}: expected {_canonical_json(norm_desired[key])}, "
                f"got {_canonical_json(norm_live[key])}"
            )
    return diffs


def resolve_token(
    *,
    explicit_token: str | None = None,
    env: dict[str, str] | None = None,
    allow_gh_cli: bool = True,
    gh_runner: Callable[[], str | None] | None = None,
) -> str | None:
    """Resolve a GitHub token from CLI args, environment variables, or gh CLI."""
    if explicit_token:
        return explicit_token.strip() or None

    environ = os.environ if env is None else env
    for var in ("RULESET_ADMIN_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        value = environ.get(var, "").strip()
        if value:
            return value

    if allow_gh_cli and environ.get("GITHUB_ACTIONS", "").lower() != "true":
        if gh_runner is not None:
            token = gh_runner()
            return token.strip() if token else None
        try:
            proc = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except (FileNotFoundError, subprocess.SubprocessError):
            return None

    return None


class GitHubClient:
    """Minimal GitHub REST API client built on urllib.request."""

    def __init__(
        self,
        *,
        repo: str,
        token: str | None = None,
        api_url: str = DEFAULT_API_URL,
        timeout: int = 30,
    ) -> None:
        self.repo = repo
        self.token = token
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "mail-gateway-ruleset-sync",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        data: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            message = body.strip() or exc.reason
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and parsed.get("message"):
                    message = str(parsed["message"])
            except json.JSONDecodeError:
                pass
            raise GitHubAPIError(exc.code, message, url) from exc

    def list_rulesets(self) -> list[dict[str, Any]]:
        result = self._request(
            "GET", f"/repos/{self.repo}/rulesets?includes_parents=false"
        )
        return result if isinstance(result, list) else []

    def get_ruleset(self, ruleset_id: int) -> dict[str, Any]:
        result = self._request("GET", f"/repos/{self.repo}/rulesets/{ruleset_id}")
        if not isinstance(result, dict):
            raise GitHubAPIError(
                500, "Unexpected ruleset payload", f"/rulesets/{ruleset_id}"
            )
        return result

    def get_branch_rules(self, branch: str) -> list[dict[str, Any]]:
        encoded_branch = urllib.parse.quote(branch, safe="")
        result = self._request(
            "GET", f"/repos/{self.repo}/rules/branches/{encoded_branch}"
        )
        return result if isinstance(result, list) else []

    def create_ruleset(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = self._request("POST", f"/repos/{self.repo}/rulesets", payload=payload)
        return result if isinstance(result, dict) else {}

    def update_ruleset(
        self, ruleset_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        result = self._request(
            "PUT",
            f"/repos/{self.repo}/rulesets/{ruleset_id}",
            payload=payload,
        )
        return result if isinstance(result, dict) else {}


def _find_matching_rulesets(
    rulesets: list[dict[str, Any]],
    name: str,
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for item in rulesets:
        if not isinstance(item, dict):
            continue
        source_type = item.get("source_type")
        if source_type is not None and source_type != "Repository":
            continue
        if item.get("name") == name:
            matches.append(item)
    return matches


def check_ruleset(
    client: GitHubClient,
    desired: dict[str, Any],
    *,
    branch: str = DEFAULT_BRANCH,
) -> SyncResult:
    """Compare desired ruleset manifest against live GitHub repository state."""
    name = str(desired["name"])
    try:
        rulesets = client.list_rulesets()
        matches = _find_matching_rulesets(rulesets, name)
        if not matches:
            return SyncResult(
                ok=False,
                action="drift",
                diffs=(f"ruleset {name!r}: not found in live repository rulesets",),
                message=f"Live ruleset {name!r} is missing.",
            )
        if len(matches) > 1:
            ids = ", ".join(str(m.get("id")) for m in matches)
            return SyncResult(
                ok=False,
                action="drift",
                diffs=(
                    f"ruleset {name!r}: found multiple repository rulesets (ids: {ids})",
                ),
                message=f"Found multiple repository rulesets named {name!r}.",
            )
        ruleset_id = int(matches[0]["id"])
        live = client.get_ruleset(ruleset_id)
    except GitHubAPIError as exc:
        if exc.status != 403:
            raise
        branch_rules = client.get_branch_rules(branch)
        if not branch_rules:
            return SyncResult(
                ok=False,
                action="drift",
                diffs=(
                    f"branch {branch!r}: no active rules reported by "
                    f"/rules/branches/{branch} (missing protection or inactive enforcement)",
                ),
                message=f"Branch {branch!r} has no active ruleset protection.",
            )
        diffs = diff_rules(desired.get("rules") or [], branch_rules)
        if diffs:
            return SyncResult(
                ok=False,
                action="drift",
                diffs=tuple(diffs),
                message=f"Active rules on branch {branch!r} diverge from manifest.",
            )
        return SyncResult(
            ok=True,
            action="in-sync",
            message=f"Active rules on branch {branch!r} match manifest (verified via /rules/branches/{branch}).",
        )

    diffs = diff_rulesets(desired, live)
    if diffs:
        return SyncResult(
            ok=False,
            action="drift",
            diffs=tuple(diffs),
            ruleset_id=ruleset_id,
            message=f"Live ruleset {name!r} (id={ruleset_id}) diverges from manifest.",
        )
    return SyncResult(
        ok=True,
        action="in-sync",
        ruleset_id=ruleset_id,
        message=f"Live ruleset {name!r} (id={ruleset_id}) matches manifest."
        + (
            ""
            if "bypass_actors" in live
            else " WARNING: bypass_actors not verified, this token cannot see them."
        ),
    )


def apply_ruleset(
    client: GitHubClient,
    desired: dict[str, Any],
) -> SyncResult:
    """Idempotently create or update the live GitHub ruleset from desired manifest."""
    name = str(desired["name"])
    rulesets = client.list_rulesets()
    matches = _find_matching_rulesets(rulesets, name)

    if len(matches) > 1:
        ids = ", ".join(str(m.get("id")) for m in matches)
        return SyncResult(
            ok=False,
            action="error",
            diffs=(
                f"ruleset {name!r}: found multiple repository rulesets (ids: {ids})",
            ),
            message=f"Refusing to apply: multiple repository rulesets named {name!r} exist (ids: {ids}).",
        )

    if not matches:
        created = client.create_ruleset(desired)
        created_id = int(created["id"]) if "id" in created else None
        return SyncResult(
            ok=True,
            action="created",
            ruleset_id=created_id,
            message=f"Created ruleset {name!r} (id={created_id}).",
        )

    ruleset_id = int(matches[0]["id"])
    live = client.get_ruleset(ruleset_id)
    diffs = diff_rulesets(desired, live)
    if not diffs:
        return SyncResult(
            ok=True,
            action="in-sync",
            ruleset_id=ruleset_id,
            message=f"Ruleset {name!r} (id={ruleset_id}) is already in sync; no changes made.",
        )

    client.update_ruleset(ruleset_id, desired)
    return SyncResult(
        ok=True,
        action="updated",
        diffs=tuple(diffs),
        ruleset_id=ruleset_id,
        message=f"Updated ruleset {name!r} (id={ruleset_id}).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check or idempotently apply .github/rulesets/main.json to GitHub.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify that the live GitHub ruleset matches the versioned manifest.",
    )
    mode.add_argument(
        "--plan",
        action="store_true",
        help=(
            "Validate the manifest and preview drift against the live GitHub ruleset "
            "without failing on expected pre-merge or pre-bootstrap drift."
        ),
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Idempotently create or update the live GitHub ruleset from the manifest.",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help=f"GitHub repository in owner/repo format (default: $GITHUB_REPOSITORY or {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST),
        help="Path to the ruleset JSON manifest (default: .github/rulesets/main.json).",
    )
    parser.add_argument(
        "--branch",
        default=DEFAULT_BRANCH,
        help=f"Branch name for /rules/branches/<branch> fallback check (default: {DEFAULT_BRANCH}).",
    )
    parser.add_argument(
        "--api-url",
        default=None,
        help=f"GitHub REST API base URL (default: $GITHUB_API_URL or {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="GitHub token (defaults to RULESET_ADMIN_TOKEN, GH_TOKEN, GITHUB_TOKEN, or gh auth token).",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    client_factory: Callable[..., GitHubClient] = GitHubClient,
    gh_runner: Callable[[], str | None] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    environ = os.environ if env is None else env

    repo = args.repo or environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO
    api_url = args.api_url or environ.get("GITHUB_API_URL") or DEFAULT_API_URL
    manifest_path = Path(args.manifest)

    try:
        desired = load_manifest(manifest_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to load manifest {manifest_path}: {exc}", file=sys.stderr)
        return 1

    token = resolve_token(
        explicit_token=args.token,
        env=environ,
        gh_runner=gh_runner,
    )

    if args.apply and not token:
        print(
            "ERROR: Missing GitHub admin token for --apply.\n"
            "Configure the repository secret RULESET_ADMIN_TOKEN with a fine-grained PAT "
            "granting 'Administration: Read and write' on this repository, or apply locally "
            "as a repository administrator with:\n"
            f"  {LOCAL_APPLY_CMD}",
            file=sys.stderr,
        )
        return 1

    client = client_factory(repo=repo, token=token, api_url=api_url)

    try:
        if args.check or args.plan:
            result = check_ruleset(client, desired, branch=args.branch)
        else:
            result = apply_ruleset(client, desired)
    except GitHubAPIError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if args.apply and exc.status in (401, 403, 404):
            print(
                "Ensure RULESET_ADMIN_TOKEN has 'Administration: Read and write' permission "
                f"for {repo}, or run locally:\n  {LOCAL_APPLY_CMD}",
                file=sys.stderr,
            )
        return 1
    except urllib.error.URLError as exc:
        print(
            f"ERROR: failed to reach GitHub API ({api_url}): {exc.reason}",
            file=sys.stderr,
        )
        return 1

    if result.ok:
        print(f"OK: {result.message}")
        for line in result.diffs:
            print(f"  reconciled: {line}")
        return 0

    if args.plan:
        print(f"PLAN: {result.message}")
        for line in result.diffs:
            print(f"  - {line}")
        print(
            f"Note: run `{LOCAL_APPLY_CMD}` as a repository administrator or merge to main "
            "to reconcile."
        )
        return 0

    print(f"DRIFT: {result.message}", file=sys.stderr)
    for line in result.diffs:
        print(f"  - {line}", file=sys.stderr)
    print(
        f"Remediation: run `{LOCAL_APPLY_CMD}` as a repository administrator.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
