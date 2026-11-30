"""propagate.py keeps existing callers compatible with the callee they are being bumped to."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("propagate", REPO / "scripts" / "propagate.py")
propagate = importlib.util.module_from_spec(spec)
sys.modules["propagate"] = propagate
spec.loader.exec_module(propagate)

SHA_OLD = "a" * 40
SHA_NEW = "b" * 40

V010_CALLER = f"""name: security

permissions:
  contents: read

jobs:
  full:
    uses: thyn-ai/security-toolchain/.github/workflows/security-full.yml@{SHA_OLD} # v0.1.0
    permissions:
      contents: read
      security-events: write
      pull-requests: read
    with:
      overlay: python-uv
      mode: advisory
"""


def test_bump_adds_permissions_the_new_callee_requires():
    out = propagate.upsert_workflow(V010_CALLER, "full", SHA_NEW, "v0.1.1", "python-uv", "advisory")
    assert f"@{SHA_NEW} # v0.1.1" in out and SHA_OLD not in out
    job_block = out.split("    permissions:\n", 1)[1].split("    with:", 1)[0]
    assert "      actions: read" in job_block, out
    # the top-level (workflow) permissions block is left alone
    assert out.split("jobs:")[0].count("actions:") == 0
    assert "      overlay: python-uv" in out and "      mode: advisory" in out


def test_bump_is_idempotent_and_matches_the_template_permissions():
    rendered = (
        (REPO / "templates" / "security.yml")
        .read_text()
        .format(sha=SHA_OLD, tag="v0.1.0", overlay="site", mode="ratchet")
    )
    once = propagate.upsert_workflow(rendered, "full", SHA_NEW, "v0.1.1", "site", "ratchet")
    twice = propagate.upsert_workflow(once, "full", SHA_NEW, "v0.1.1", "site", "ratchet")
    assert once == twice
    assert once.count("actions: read") == 1
    # every permission the template grants must be in the carry-forward list, and vice versa
    template_perms = {
        ln.strip().split(":")[0]
        for ln in rendered.split("    permissions:\n", 1)[1].split("    with:", 1)[0].splitlines()
        if ln.strip()
    }
    required = {p.split(":")[0] for p in propagate._REQUIRED_CALLER_PERMISSIONS["full"]}
    assert template_perms == required, (template_perms, required)


def test_smoke_callers_are_not_given_sarif_permissions():
    rendered = (
        (REPO / "templates" / "security-smoke.yml")
        .read_text()
        .format(sha=SHA_OLD, tag="v0.1.0", mode="advisory")
    )
    out = propagate.upsert_workflow(rendered, "smoke", SHA_NEW, "v0.1.1", "smoke", "advisory")
    assert "actions:" not in out and "security-events" not in out
    assert f"@{SHA_NEW} # v0.1.1" in out


def test_new_precommit_config_ends_with_exactly_one_newline():
    block = propagate.render_block("v0.1.1", "python-uv")
    for python in (False, True):
        out = propagate.upsert_block(None, block, python, "v0.12.0")
        assert out.endswith("# thyn-security-toolchain:end\n"), out[-80:]
        assert not out.endswith("\n\n")
        assert "\n\n\n" not in out
        # re-applying to the generated file is a no-op (block-replace path)
        assert propagate.upsert_block(out, block, python, "v0.12.0") == out


def _on_block(text: str) -> str:
    return propagate._ON_BLOCK_RE.search(text).group(0)


def _rendered(name: str, **fields: str) -> str:
    return (REPO / "templates" / name).read_text().format(**fields)


@pytest.mark.parametrize(
    "name,kind,fields",
    [
        ("security.yml", "full", {"overlay": "site", "mode": "advisory"}),
        ("security-smoke.yml", "smoke", {"mode": "advisory"}),
    ],
    ids=["full", "smoke"],
)
def test_bump_adds_the_merge_group_trigger_the_fleet_callers_lack(name, kind, fields):
    """Every caller rendered before v0.1.13 triggers on pull_request and push only. The bump
    inserts merge_group right after pull_request, so the caller's `on:` block comes out equal
    to what the current template renders -- and a second bump changes nothing."""
    template = _rendered(name, sha=SHA_OLD, tag="v0.1.12", **fields)
    assert "\n  merge_group:\n" in template
    fleet_caller = template.replace("\n  merge_group:\n", "\n", 1)
    assert "merge_group:" not in _on_block(fleet_caller)
    overlay = fields.get("overlay", "smoke")
    out = propagate.upsert_workflow(fleet_caller, kind, SHA_NEW, "v0.1.13", overlay, fields["mode"])
    assert f"@{SHA_NEW} # v0.1.13" in out and SHA_OLD not in out
    assert _on_block(out) == _on_block(template)
    assert propagate.upsert_workflow(out, kind, SHA_NEW, "v0.1.13", overlay, fields["mode"]) == out


def _caller_with(pull_request_filters: str) -> str:
    return (
        "name: security\n\non:\n  pull_request:\n"
        + pull_request_filters
        + "  push:\n    branches: [main]\n\n"
        + V010_CALLER.split("\n", 2)[2]
    )


@pytest.mark.parametrize(
    "filters,mirrored",
    [
        ("", ""),
        ("    branches: [main, release/*]\n", "    branches: [main, release/*]\n"),
        (
            "    branches:\n      - main\n      - release/*\n",
            "    branches:\n      - main\n      - release/*\n",
        ),
        ("    branches-ignore: [wip/**]\n", "    branches-ignore: [wip/**]\n"),
        # a merge group takes no `types` or `paths` filter: only the branch filter is mirrored
        ("    types: [opened, synchronize]\n    paths: ['src/**']\n", ""),
        (
            "    types: [opened]\n    branches: [main]\n    paths: ['src/**']\n",
            "    branches: [main]\n",
        ),
    ],
    ids=["none", "flow", "block", "ignore", "types-and-paths-only", "mixed"],
)
def test_merge_group_mirrors_only_the_pull_request_branch_filter(filters, mirrored):
    out = propagate.add_merge_group_trigger(_caller_with(filters))
    assert ("  pull_request:\n" + filters + "  merge_group:\n" + mirrored + "  push:\n") in out, out
    assert out.count("merge_group:") == 1


def _auto_merge_caller(sha: str, tag: str, majors: str = "false") -> str:
    return _rendered("dependabot-auto-merge.yml", sha=sha, tag=tag, auto_merge_majors=majors)


def test_auto_merge_caller_is_rendered_when_absent_and_re_rendered_on_a_bump():
    fresh = propagate.upsert_auto_merge_workflow(None, SHA_OLD, "v0.1.14", majors=False)
    assert fresh == _auto_merge_caller(SHA_OLD, "v0.1.14")
    assert "auto_merge_majors: false" in fresh
    # a repository that opted majors in stays opted in on the bump, whatever fleet.json says
    opted_in = _auto_merge_caller(SHA_OLD, "v0.1.14", majors="true")
    bumped = propagate.upsert_auto_merge_workflow(opted_in, SHA_NEW, "v0.1.15", majors=False)
    assert bumped == _auto_merge_caller(SHA_NEW, "v0.1.15", majors="true")
    assert propagate.upsert_auto_merge_workflow(bumped, SHA_NEW, "v0.1.15", majors=False) == bumped
    # and one that did not is not opted in by a bump either
    plain = propagate.upsert_auto_merge_workflow(fresh, SHA_NEW, "v0.1.15", majors=True)
    assert plain == _auto_merge_caller(SHA_NEW, "v0.1.15", majors="false")


V0114_AUTO_MERGE_CALLER_TAIL = """name: dependabot-auto-merge

on:
  pull_request_target:
    types: [opened, synchronize, reopened]
  pull_request_review:
    types: [submitted]

permissions: {}

jobs:
  enable:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    uses: thyn-ai/security-toolchain/.github/workflows/dependabot-auto-merge.yml@%s # v0.1.14
    permissions:
      contents: read
      pull-requests: read
    with:
      auto_merge_majors: false
    secrets:
      app_private_key: ${{ secrets.ALGENTA_SDK_SYNC_APP_PRIVATE_KEY }}
"""


def test_bump_carries_a_v0114_caller_to_the_filtered_review_trigger():
    """Every caller v0.1.14 rendered lets a `pull_request_review` event through for any
    reviewer in any state (codna, on thyn-ai/telys#143 and thyn-ai/codna#575), under a header
    comment that has since changed too. The bump re-renders it, so the caller comes out equal
    to what the current template renders -- filtered condition, current comments -- and a
    second bump changes nothing."""
    v0114 = (
        "# Dependabot pull requests land on their own: this enables GitHub auto-merge on each\n"
        "# one.\n"
        "# Managed by thyn-ai/security-toolchain (propagate bumps the pin).\n"
        + V0114_AUTO_MERGE_CALLER_TAIL
        % SHA_OLD
    )
    assert "review.user.login" not in v0114 and "push:" not in v0114
    out = propagate.upsert_auto_merge_workflow(v0114, SHA_NEW, "v0.1.15", majors=False)
    assert out == _auto_merge_caller(SHA_NEW, "v0.1.15")
    # v0.1.15 filtered the review event to codna; v0.1.17 admits codna's reviews of any state
    # (the callee disarms its own auto-merge on a non-approval) and adds the push trigger for
    # the callee's sweep of BEHIND pull requests
    assert "github.event.review.user.login == 'codna-ai[bot]'" in out
    assert "review.state" not in out
    assert "\n  push:\n    branches: [main]\n" in out
    assert propagate.upsert_auto_merge_workflow(out, SHA_NEW, "v0.1.15", majors=False) == out


def test_auto_merge_caller_regex_does_not_touch_the_security_caller_and_vice_versa():
    security = _rendered(
        "security.yml", sha=SHA_OLD, tag="v0.1.14", overlay="site", mode="advisory"
    )
    assert not propagate._AUTO_MERGE_USES_RE.search(security)
    assert not propagate._USES_RE.search(_auto_merge_caller(SHA_OLD, "v0.1.14"))


def _auto_merge_pr(**overrides) -> dict:
    pr = {
        "id": "PR_fanout",
        "state": "OPEN",
        "headRefOid": SHA_NEW,
        "isMergeQueueEnabled": False,
        "isInMergeQueue": False,
        "mergeStateStatus": "BLOCKED",
        "autoMergeRequest": None,
        "mergeQueueEntry": None,
    }
    pr.update(overrides)
    return pr


def _ours() -> dict:
    return {"enabledBy": {"login": "algenta-sdk-sync", "__typename": "Bot"}}


def _run_auto_merge(monkeypatch, reads: list[dict], **errors: bool) -> list[tuple[str, list[str]]]:
    calls: list[tuple[str, list[str]]] = []
    read_count = 0

    def fake_sh(cmd: list[str], cwd: Path | None = None, check: bool = True) -> str:
        nonlocal read_count
        if cmd[:3] == ["gh", "pr", "view"]:
            calls.append(("read", cmd))
            return json.dumps({"id": "PR_fanout"})
        if cmd[:3] == ["gh", "pr", "merge"]:
            calls.append(("enable", cmd))
            if errors.get("enable_error"):
                raise SystemExit("fixture enable failure")
            return ""
        if cmd[:3] == ["gh", "api", "graphql"]:
            query = next(arg for arg in cmd if arg.startswith("query="))
            if "enablePullRequestAutoMerge(" in query:
                calls.append(("enable", cmd))
                if errors.get("enable_error"):
                    raise SystemExit("fixture enable failure")
            elif "enqueuePullRequest(" in query:
                calls.append(("enqueue", cmd))
                if errors.get("enqueue_error"):
                    raise SystemExit("fixture enqueue failure")
            else:
                pr = _auto_merge_pr(**reads[min(read_count, len(reads) - 1)])
                read_count += 1
                return json.dumps({"data": {"node": pr}})
            return ""
        raise AssertionError(f"unexpected gh command: {cmd}")

    monkeypatch.setattr(propagate, "sh", fake_sh)
    propagate.enable_auto_merge(
        "https://github.com/thyn-ai/example/pull/1", "algenta-sdk-sync[bot]"
    )
    return calls


def test_propagation_non_queue_auto_merge_uses_the_exact_head(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"mergeStateStatus": "BLOCKED"},
            {"mergeStateStatus": "BLOCKED", "autoMergeRequest": _ours()},
        ],
    )
    assert [name for name, _ in calls] == ["read", "enable", "read"]
    command = calls[1][1]
    assert command[:3] == ["gh", "pr", "merge"]
    assert "--auto" in command and "--squash" in command
    assert command[command.index("--match-head-commit") + 1] == SHA_NEW
    assert "--admin" not in command and "--disable-auto" not in command


def test_propagation_non_queue_can_merge_immediately(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"mergeStateStatus": "CLEAN"},
            {"state": "MERGED", "mergeStateStatus": "UNKNOWN"},
        ],
    )
    assert [name for name, _ in calls] == ["read", "enable", "read"]


def test_propagation_queue_pending_uses_an_explicit_squash_head_arm(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "BLOCKED"},
            {
                "isMergeQueueEnabled": True,
                "mergeStateStatus": "BLOCKED",
                "autoMergeRequest": _ours(),
            },
        ],
    )
    assert [name for name, _ in calls] == ["read", "enable", "read"]
    command = calls[1][1]
    assert command[:3] == ["gh", "api", "graphql"]
    assert f"head={SHA_NEW}" in command and "id=PR_fanout" in command
    query = next(arg for arg in command if arg.startswith("query="))
    assert "mergeMethod: SQUASH" in query and "expectedHeadOid: $head" in query


def test_propagation_queue_ready_enqueues_the_same_head(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN"},
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": _ours()},
            {"isMergeQueueEnabled": True, "isInMergeQueue": True, "mergeStateStatus": "CLEAN"},
        ],
    )
    assert [name for name, _ in calls] == ["read", "enable", "read", "enqueue", "read"]
    command = calls[3][1]
    assert f"head={SHA_NEW}" in command and "id=PR_fanout" in command
    query = next(arg for arg in command if arg.startswith("query="))
    assert "enqueuePullRequest(" in query and "expectedHeadOid: $head" in query


def test_propagation_recovers_an_inert_app_arm_without_disabling_it(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": _ours()},
            {"isMergeQueueEnabled": True, "isInMergeQueue": True, "mergeStateStatus": "CLEAN"},
        ],
    )
    assert [name for name, _ in calls] == ["read", "enqueue", "read"]
    assert all("--disable-auto" not in command for _, command in calls)


def test_propagation_leaves_another_actors_arm_untouched(monkeypatch):
    theirs = {"enabledBy": {"login": "0xamlab", "__typename": "User"}}
    calls = _run_auto_merge(
        monkeypatch,
        [{"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": theirs}],
    )
    assert [name for name, _ in calls] == ["read"]


def test_propagation_does_not_confuse_a_human_with_the_app_slug(monkeypatch):
    theirs = {"enabledBy": {"login": "algenta-sdk-sync", "__typename": "User"}}
    calls = _run_auto_merge(
        monkeypatch,
        [{"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": theirs}],
    )
    assert [name for name, _ in calls] == ["read"]


def test_propagation_existing_queue_entry_is_an_idempotent_no_op(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [{"isMergeQueueEnabled": True, "isInMergeQueue": True, "mergeStateStatus": "CLEAN"}],
    )
    assert [name for name, _ in calls] == ["read"]


def test_propagation_recovers_a_concurrent_enable_by_ownership(monkeypatch):
    theirs = {"enabledBy": {"login": "0xamlab", "__typename": "User"}}
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN"},
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": theirs},
        ],
        enable_error=True,
    )
    assert [name for name, _ in calls] == ["read", "enable", "read"]


def test_propagation_enable_failure_without_an_arm_is_explicit(monkeypatch):
    with pytest.raises(SystemExit, match="could not enable auto-merge"):
        _run_auto_merge(
            monkeypatch,
            [
                {"isMergeQueueEnabled": True, "mergeStateStatus": "BLOCKED"},
                {"isMergeQueueEnabled": True, "mergeStateStatus": "BLOCKED"},
            ],
            enable_error=True,
        )


def test_propagation_enqueue_failure_without_a_queue_entry_is_explicit(monkeypatch):
    with pytest.raises(SystemExit, match="could not enqueue"):
        _run_auto_merge(
            monkeypatch,
            [
                {
                    "isMergeQueueEnabled": True,
                    "mergeStateStatus": "CLEAN",
                    "autoMergeRequest": _ours(),
                },
                {
                    "isMergeQueueEnabled": True,
                    "mergeStateStatus": "CLEAN",
                    "autoMergeRequest": _ours(),
                },
            ],
            enqueue_error=True,
        )


def test_propagation_enqueue_race_succeeds_only_with_a_verified_entry(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": _ours()},
            {"isMergeQueueEnabled": True, "isInMergeQueue": True, "mergeStateStatus": "CLEAN"},
        ],
        enqueue_error=True,
    )
    assert [name for name, _ in calls] == ["read", "enqueue", "read"]


def test_propagation_head_change_after_verified_enable_enqueue_is_success(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN"},
            {
                "headRefOid": SHA_OLD,
                "isMergeQueueEnabled": True,
                "isInMergeQueue": True,
                "mergeStateStatus": "CLEAN",
            },
        ],
    )
    assert [name for name, _ in calls] == ["read", "enable", "read"]


def test_propagation_head_change_after_successful_enqueue_is_success(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": _ours()},
            {
                "headRefOid": SHA_OLD,
                "isMergeQueueEnabled": True,
                "isInMergeQueue": True,
                "mergeStateStatus": "CLEAN",
            },
        ],
    )
    assert [name for name, _ in calls] == ["read", "enqueue", "read"]


def test_propagation_head_change_after_concurrent_enqueue_is_verified(monkeypatch):
    calls = _run_auto_merge(
        monkeypatch,
        [
            {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN", "autoMergeRequest": _ours()},
            {
                "headRefOid": SHA_OLD,
                "isMergeQueueEnabled": True,
                "isInMergeQueue": True,
                "mergeStateStatus": "CLEAN",
            },
        ],
        enqueue_error=True,
    )
    assert [name for name, _ in calls] == ["read", "enqueue", "read"]


def test_propagation_head_change_refuses_the_enqueue(monkeypatch):
    with pytest.raises(SystemExit, match="head changed"):
        _run_auto_merge(
            monkeypatch,
            [
                {"isMergeQueueEnabled": True, "mergeStateStatus": "CLEAN"},
                {
                    "headRefOid": SHA_OLD,
                    "isMergeQueueEnabled": True,
                    "mergeStateStatus": "CLEAN",
                    "autoMergeRequest": _ours(),
                },
            ],
        )


def test_fanout_calls_the_exact_head_merge_queue_helper():
    script = (REPO / "scripts" / "propagate.py").read_text(encoding="utf-8")
    assert "enable_auto_merge(url, actor=args.git_user, cwd=repo_dir)" in script
    assert 'sh(["gh", "pr", "merge", "--auto", "--squash", url]' not in script
    assert '"-F"' not in script, "node ids and SHAs are raw GraphQL strings, not typed values"


def _fleet() -> dict:
    return json.loads((REPO / "fleet.json").read_text(encoding="utf-8"))


def _plan_paths(repo_dir: Path, cfg: dict) -> dict[str, str]:
    fleet = _fleet()
    return {
        str(p.relative_to(repo_dir)): text
        for p, text in propagate.plan(repo_dir, cfg, fleet["defaults"], "v0.1.14", SHA_NEW)
    }


def test_plan_adds_the_auto_merge_caller_next_to_the_gate_by_default(tmp_path: Path):
    changes = _plan_paths(tmp_path, {"overlay": "site"})
    assert set(changes) == {
        ".pre-commit-config.yaml",
        ".github/workflows/security.yml",
        ".github/workflows/dependabot-auto-merge.yml",
    }
    assert changes[".github/workflows/dependabot-auto-merge.yml"] == _auto_merge_caller(
        SHA_NEW, "v0.1.14"
    )
    # the fleet default is on, and it is spelled out rather than implied
    assert _fleet()["defaults"]["dependabot_auto_merge"] is True


def test_plan_honours_the_per_repository_opt_out_and_the_majors_opt_in(tmp_path: Path):
    off = _plan_paths(tmp_path / "off", {"overlay": "site", "dependabot_auto_merge": False})
    assert ".github/workflows/dependabot-auto-merge.yml" not in off
    majors = _plan_paths(
        tmp_path / "majors", {"overlay": "site", "dependabot_auto_merge_majors": True}
    )
    assert "auto_merge_majors: true" in majors[".github/workflows/dependabot-auto-merge.yml"]


def test_plan_is_a_no_op_on_a_repository_already_at_the_tag(tmp_path: Path):
    first = _plan_paths(tmp_path, {"overlay": "site"})
    for rel, text in first.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    assert _plan_paths(tmp_path, {"overlay": "site"}) == {}


def test_plan_refuses_the_auto_merge_caller_outside_sync_safe_paths(tmp_path: Path):
    cfg = {"overlay": "site", "sync_safe_paths": [".pre-commit-config.yaml"]}
    with pytest.raises(SystemExit, match="refusing to touch .github/workflows/"):
        propagate.plan(tmp_path, cfg, _fleet()["defaults"], "v0.1.14", SHA_NEW)


def test_every_fleet_repository_gets_the_auto_merge_caller():
    """fleet.json documents that every repository requires `codna review` on its default branch,
    the precondition for adopting the caller; none opts out, and none opts majors in."""
    fleet = _fleet()
    for name, cfg in fleet["repos"].items():
        assert (
            cfg.get("dependabot_auto_merge", fleet["defaults"]["dependabot_auto_merge"]) is True
        ), name
        assert not cfg.get("dependabot_auto_merge_majors", False), name
    assert any("codna review" in line for line in fleet["_comment"])


@pytest.mark.parametrize(
    "text",
    [
        "on: [push, pull_request]\n\njobs: {}\n",  # flow style: not this reader's shape
        "on:\n  push:\n    branches: [main]\n\njobs: {}\n",  # nothing to sit next to
        "on:\n  pull_request:\n  merge_group:\n  push:\n\njobs: {}\n",  # already there
        '"on":\n  merge_group:\n    branches: [main]\n  pull_request:\n\njobs: {}\n',
        "jobs: {}\n",
    ],
    ids=["flow", "no-pull-request", "present", "present-quoted-key", "no-on"],
)
def test_callers_already_triggering_or_of_another_shape_are_left_alone(text):
    assert propagate.add_merge_group_trigger(text) == text
