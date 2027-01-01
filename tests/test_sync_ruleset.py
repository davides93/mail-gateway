"""Unit tests for tools/sync_ruleset.py."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "sync_ruleset.py"
MANIFEST_PATH = REPO_ROOT / ".github" / "rulesets" / "main.json"


def _load_sync_ruleset_module():
    spec = importlib.util.spec_from_file_location("sync_ruleset", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sync_ruleset = _load_sync_ruleset_module()


def _load_real_manifest() -> dict[str, Any]:
    return sync_ruleset.load_manifest(MANIFEST_PATH)


class FakeGitHubClient:
    """In-memory stand-in for sync_ruleset.GitHubClient."""

    def __init__(
        self,
        *,
        rulesets: list[dict[str, Any]] | None = None,
        details: dict[int, dict[str, Any]] | None = None,
        branch_rules: list[dict[str, Any]] | None = None,
        list_error: Exception | None = None,
        get_error: Exception | None = None,
    ) -> None:
        self.rulesets = list(rulesets or [])
        self.details = dict(details or {})
        self.branch_rules = list(branch_rules or [])
        self.list_error = list_error
        self.get_error = get_error
        self.calls: list[tuple[str, Any]] = []

    def list_rulesets(self) -> list[dict[str, Any]]:
        self.calls.append(("list_rulesets", None))
        if self.list_error is not None:
            raise self.list_error
        return copy.deepcopy(self.rulesets)

    def get_ruleset(self, ruleset_id: int) -> dict[str, Any]:
        self.calls.append(("get_ruleset", ruleset_id))
        if self.get_error is not None:
            raise self.get_error
        return copy.deepcopy(self.details[ruleset_id])

    def get_branch_rules(self, branch: str) -> list[dict[str, Any]]:
        self.calls.append(("get_branch_rules", branch))
        return copy.deepcopy(self.branch_rules)

    def create_ruleset(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("create_ruleset", copy.deepcopy(payload)))
        return {"id": 9001, **payload}

    def update_ruleset(
        self, ruleset_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        self.calls.append(("update_ruleset", (ruleset_id, copy.deepcopy(payload))))
        return {"id": ruleset_id, **payload}


def _live_from_manifest(
    manifest: dict[str, Any], ruleset_id: int = 42
) -> dict[str, Any]:
    """Build a realistic GitHub API GET /rulesets/{id} response from a manifest."""
    live = copy.deepcopy(manifest)
    live.update(
        {
            "id": ruleset_id,
            "node_id": "RRS_kwDO1234",
            "source_type": "Repository",
            "source": "davides93/mail-gateway",
            "created_at": "2026-12-20T00:00:00Z",
            "updated_at": "2026-12-21T00:00:00Z",
            "current_user_can_bypass": "never",
            "_links": {
                "self": {
                    "href": f"https://api.github.com/repos/davides93/mail-gateway/rulesets/{ruleset_id}"
                }
            },
        }
    )
    # Reverse rule order and inject GitHub default parameters to verify normalization.
    live["rules"] = list(reversed(live["rules"]))
    for rule in live["rules"]:
        if rule["type"] == "pull_request":
            rule["parameters"]["allowed_merge_methods"] = ["merge", "squash", "rebase"]
            rule["parameters"]["automatic_copilot_code_review_enabled"] = False
        elif rule["type"] == "required_status_checks":
            rule["parameters"]["do_not_enforce_on_create"] = False
    return live


# ---------------------------------------------------------------------------
# Payload normalization
# ---------------------------------------------------------------------------


def test_real_manifest_preserves_ci_gate_contract() -> None:
    manifest = _load_real_manifest()
    assert manifest["name"] == "main"
    assert manifest["target"] == "branch"
    assert manifest["enforcement"] == "active"
    checks_rules = [
        r for r in manifest["rules"] if r["type"] == "required_status_checks"
    ]
    assert len(checks_rules) == 1
    assert checks_rules[0]["parameters"]["required_status_checks"] == [
        {"context": "ci-gate", "integration_id": 15368}
    ]


def test_normalization_strips_server_metadata_and_is_order_independent() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired)
    assert sync_ruleset.diff_rulesets(desired, live) == []


def test_normalization_handles_null_actor_and_integration_ids() -> None:
    desired = _load_real_manifest()
    desired["bypass_actors"] = [
        {"actor_id": None, "actor_type": "DeployKey", "bypass_mode": "always"},
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
    ]
    live = copy.deepcopy(desired)
    live["bypass_actors"] = list(reversed(live["bypass_actors"]))
    assert sync_ruleset.diff_rulesets(desired, live) == []


def test_normalization_strips_branch_rules_metadata() -> None:
    desired = _load_real_manifest()
    branch_rules = []
    for rule in reversed(desired["rules"]):
        entry = copy.deepcopy(rule)
        entry["ruleset_id"] = 42
        entry["ruleset_source_type"] = "Repository"
        entry["ruleset_source"] = "davides93/mail-gateway"
        branch_rules.append(entry)
    assert sync_ruleset.diff_rules(desired["rules"], branch_rules) == []


# ---------------------------------------------------------------------------
# Drift detection (--check)
# ---------------------------------------------------------------------------


def test_check_passes_when_live_ruleset_matches_manifest() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is True
    assert result.action == "in-sync"
    assert result.ruleset_id == 42
    assert result.diffs == ()


def test_check_says_when_the_token_cannot_see_bypass_actors() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    assert "WARNING" not in sync_ruleset.check_ruleset(client, desired).message
    del client.details[42]["bypass_actors"]
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is True
    assert "bypass_actors not verified" in result.message


def test_check_fails_when_no_rulesets_exist() -> None:
    desired = _load_real_manifest()
    client = FakeGitHubClient(rulesets=[])
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is False
    assert result.action == "drift"
    assert any("not found" in d for d in result.diffs)


def test_check_fails_on_inactive_enforcement() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    live["enforcement"] = "disabled"
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is False
    assert any("enforcement" in d and "disabled" in d for d in result.diffs)


def test_check_fails_on_mismatched_required_status_check() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    for rule in live["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"] = [
                {"context": "test-linux", "integration_id": 15368}
            ]
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is False
    assert any("required_status_checks" in d for d in result.diffs)


def test_check_fails_on_missing_and_extra_rules() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    live["rules"] = [r for r in live["rules"] if r["type"] != "deletion"]
    live["rules"].append({"type": "required_signatures"})
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.check_ruleset(client, desired)
    assert result.ok is False
    assert any("rules[deletion]: missing" in d for d in result.diffs)
    assert any("rules[required_signatures]: unexpected" in d for d in result.diffs)


def test_check_falls_back_to_branch_rules_on_403_and_passes() -> None:
    desired = _load_real_manifest()
    branch_rules = [
        {**copy.deepcopy(r), "ruleset_id": 7, "ruleset_source_type": "Repository"}
        for r in desired["rules"]
    ]
    client = FakeGitHubClient(
        list_error=sync_ruleset.GitHubAPIError(403, "Forbidden", "/rulesets"),
        branch_rules=branch_rules,
    )
    result = sync_ruleset.check_ruleset(client, desired, branch="main")
    assert result.ok is True
    assert ("get_branch_rules", "main") in client.calls


def test_check_falls_back_to_branch_rules_on_403_and_detects_empty_protection() -> None:
    desired = _load_real_manifest()
    client = FakeGitHubClient(
        list_error=sync_ruleset.GitHubAPIError(403, "Forbidden", "/rulesets"),
        branch_rules=[],
    )
    result = sync_ruleset.check_ruleset(client, desired, branch="main")
    assert result.ok is False
    assert any("no active rules" in d for d in result.diffs)


# ---------------------------------------------------------------------------
# Idempotent create-or-update branching (--apply)
# ---------------------------------------------------------------------------


def test_apply_creates_ruleset_when_absent() -> None:
    desired = _load_real_manifest()
    client = FakeGitHubClient(rulesets=[])
    result = sync_ruleset.apply_ruleset(client, desired)
    assert result.ok is True
    assert result.action == "created"
    assert result.ruleset_id == 9001
    assert [name for name, _ in client.calls] == ["list_rulesets", "create_ruleset"]


def test_apply_is_noop_when_already_in_sync() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.apply_ruleset(client, desired)
    assert result.ok is True
    assert result.action == "in-sync"
    assert result.ruleset_id == 42
    assert [name for name, _ in client.calls] == ["list_rulesets", "get_ruleset"]


def test_apply_updates_ruleset_when_drifted() -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    live["enforcement"] = "evaluate"
    client = FakeGitHubClient(
        rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
        details={42: live},
    )
    result = sync_ruleset.apply_ruleset(client, desired)
    assert result.ok is True
    assert result.action == "updated"
    assert result.ruleset_id == 42
    assert [name for name, _ in client.calls] == [
        "list_rulesets",
        "get_ruleset",
        "update_ruleset",
    ]


def test_apply_refuses_on_duplicate_rulesets() -> None:
    desired = _load_real_manifest()
    client = FakeGitHubClient(
        rulesets=[
            {"id": 1, "name": "main", "source_type": "Repository"},
            {"id": 2, "name": "main", "source_type": "Repository"},
        ],
    )
    result = sync_ruleset.apply_ruleset(client, desired)
    assert result.ok is False
    assert result.action == "error"
    assert [name for name, _ in client.calls] == ["list_rulesets"]


# ---------------------------------------------------------------------------
# Missing-token handling and CLI end-to-end
# ---------------------------------------------------------------------------


def test_apply_fails_with_actionable_message_when_token_missing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    called = False

    def fail_if_called(**_kwargs: Any) -> FakeGitHubClient:
        nonlocal called
        called = True
        return FakeGitHubClient()

    rc = sync_ruleset.main(
        ["--apply", "--manifest", str(MANIFEST_PATH)],
        env={"GITHUB_ACTIONS": "true"},
        client_factory=fail_if_called,
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert called is False
    assert "RULESET_ADMIN_TOKEN" in captured.err
    assert "python3 tools/sync_ruleset.py --apply" in captured.err


def test_token_resolution_precedence() -> None:
    env = {
        "RULESET_ADMIN_TOKEN": "admin-tok",
        "GH_TOKEN": "gh-tok",
        "GITHUB_TOKEN": "github-tok",
    }
    assert sync_ruleset.resolve_token(explicit_token="cli-tok", env=env) == "cli-tok"
    assert sync_ruleset.resolve_token(env=env) == "admin-tok"
    assert (
        sync_ruleset.resolve_token(
            env={"GH_TOKEN": "gh-tok", "GITHUB_TOKEN": "github-tok"}
        )
        == "gh-tok"
    )
    assert (
        sync_ruleset.resolve_token(env={"GITHUB_TOKEN": "github-tok"}) == "github-tok"
    )
    assert (
        sync_ruleset.resolve_token(
            env={"GITHUB_ACTIONS": "true"}, gh_runner=lambda: "local"
        )
        is None
    )
    assert (
        sync_ruleset.resolve_token(env={}, gh_runner=lambda: "local-gh-tok")
        == "local-gh-tok"
    )


def test_cli_check_prints_remediation_on_drift(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = sync_ruleset.main(
        ["--check", "--manifest", str(MANIFEST_PATH)],
        env={},
        client_factory=lambda **_kwargs: FakeGitHubClient(rulesets=[]),
        gh_runner=lambda: None,
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "DRIFT:" in captured.err
    assert "python3 tools/sync_ruleset.py --apply" in captured.err


def test_cli_plan_reports_drift_and_exits_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = sync_ruleset.main(
        ["--plan", "--manifest", str(MANIFEST_PATH)],
        env={},
        client_factory=lambda **_kwargs: FakeGitHubClient(rulesets=[]),
        gh_runner=lambda: None,
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "PLAN:" in captured.out
    assert "not found in live repository rulesets" in captured.out
    assert "python3 tools/sync_ruleset.py --apply" in captured.out


def test_cli_plan_exits_zero_when_in_sync(
    capsys: pytest.CaptureFixture[str],
) -> None:
    desired = _load_real_manifest()
    live = _live_from_manifest(desired, ruleset_id=42)
    rc = sync_ruleset.main(
        ["--plan", "--manifest", str(MANIFEST_PATH)],
        env={},
        client_factory=lambda **_kwargs: FakeGitHubClient(
            rulesets=[{"id": 42, "name": "main", "source_type": "Repository"}],
            details={42: live},
        ),
        gh_runner=lambda: None,
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "OK:" in captured.out


def test_cli_plan_fails_on_invalid_manifest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_manifest = tmp_path / "bad.json"
    bad_manifest.write_text('{"name": "main"}', encoding="utf-8")
    rc = sync_ruleset.main(
        ["--plan", "--manifest", str(bad_manifest)],
        env={},
        client_factory=lambda **_kwargs: FakeGitHubClient(rulesets=[]),
        gh_runner=lambda: None,
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "ERROR: failed to load manifest" in captured.err


def test_end_to_end_http_check_apply_check() -> None:
    """Exercise real GitHubClient HTTP calls against an in-process mock server."""
    state: dict[str, Any] = {"ruleset": None, "requests": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def _send_json(self, status: int, body: Any) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            state["requests"].append(
                ("GET", self.path, self.headers.get("Authorization"))
            )
            if self.path.startswith("/repos/davides93/mail-gateway/rulesets?"):
                if state["ruleset"] is None:
                    self._send_json(200, [])
                else:
                    self._send_json(
                        200, [{"id": 77, "name": "main", "source_type": "Repository"}]
                    )
                return
            if self.path == "/repos/davides93/mail-gateway/rulesets/77":
                self._send_json(200, state["ruleset"])
                return
            self._send_json(404, {"message": "Not Found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            state["requests"].append(
                ("POST", self.path, self.headers.get("Authorization"))
            )
            state["ruleset"] = _live_from_manifest(payload, ruleset_id=77)
            self._send_json(201, state["ruleset"])

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            state["requests"].append(
                ("PUT", self.path, self.headers.get("Authorization"))
            )
            state["ruleset"] = _live_from_manifest(payload, ruleset_id=77)
            self._send_json(200, state["ruleset"])

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        api_url = f"http://127.0.0.1:{port}"
        # 1. Check before apply -> drift (exit 1)
        rc_before = sync_ruleset.main(
            ["--check", "--api-url", api_url, "--manifest", str(MANIFEST_PATH)],
            env={},
            gh_runner=lambda: None,
        )
        assert rc_before == 1

        # 2. Apply -> creates ruleset (exit 0)
        rc_apply1 = sync_ruleset.main(
            ["--apply", "--api-url", api_url, "--manifest", str(MANIFEST_PATH)],
            env={"RULESET_ADMIN_TOKEN": "test-admin-token"},
        )
        assert rc_apply1 == 0
        assert any(method == "POST" for method, _, _ in state["requests"])

        # 3. Check after apply -> in sync (exit 0)
        rc_after = sync_ruleset.main(
            ["--check", "--api-url", api_url, "--manifest", str(MANIFEST_PATH)],
            env={},
            gh_runner=lambda: None,
        )
        assert rc_after == 0

        # 4. Second apply -> idempotent no-op (no POST/PUT)
        state["requests"].clear()
        rc_apply2 = sync_ruleset.main(
            ["--apply", "--api-url", api_url, "--manifest", str(MANIFEST_PATH)],
            env={"RULESET_ADMIN_TOKEN": "test-admin-token"},
        )
        assert rc_apply2 == 0
        assert not any(method in ("POST", "PUT") for method, _, _ in state["requests"])
    finally:
        server.shutdown()
        server.server_close()
