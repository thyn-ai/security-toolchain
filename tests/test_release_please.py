"""The automatic release path mirrors the org's protected App-based release-please flow."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml

from thyn_security_toolchain import __version__

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "release-please.yml"
TEXT = WORKFLOW.read_text(encoding="utf-8")
DOC = yaml.safe_load(TEXT)
JOB = DOC["jobs"]["release-please"]
STEPS = JOB["steps"]
CONFIG = json.loads((REPO / "release-please-config.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((REPO / ".release-please-manifest.json").read_text(encoding="utf-8"))
MINT_ACTION = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc"
RELEASE_ACTION = "googleapis/release-please-action@45996ed1f6d02564a971a2fa1b5860e934307cf7"
MINTED = "${{ steps.app-token.outputs.token }}"


def _triggers(doc: dict) -> dict:
    return doc.get("on") or doc[True]


def _step(*, step_id: str) -> dict:
    return next(step for step in STEPS if step.get("id") == step_id)


def _version_tuple(version: str) -> tuple[int, int, int]:
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), version
    return tuple(int(part) for part in version.split("."))


def test_every_action_is_pinned_and_the_default_token_is_read_only():
    uses = [step["uses"] for step in STEPS if "uses" in step]
    assert uses == [MINT_ACTION, RELEASE_ACTION]
    raw = [line for line in TEXT.splitlines() if re.match(r"^\s*-?\s*uses:", line)]
    assert len(raw) == len(uses)
    for line in raw:
        assert re.search(r"@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+\s*$", line), line
    assert DOC["permissions"] == {"contents": "read"}
    assert "permissions" not in JOB
    assert JOB["timeout-minutes"] == 15
    assert DOC["concurrency"] == {"group": "release-please", "cancel-in-progress": False}
    assert all(not step.get("uses", "").startswith("actions/checkout") for step in STEPS)


def test_release_runs_on_main_or_owner_reconciliation_only():
    triggers = _triggers(DOC)
    assert triggers["push"] == {"branches": ["main"]}
    assert triggers["workflow_dispatch"] is None
    assert set(triggers) == {"push", "workflow_dispatch"}
    propagate = yaml.safe_load((REPO / ".github" / "workflows" / "propagate.yml").read_text())
    assert _triggers(propagate)["release"] == {"types": ["published"]}


def test_credentials_are_boolean_checked_and_scoped_to_this_repository():
    creds = _step(step_id="creds")
    assert creds["env"] == {
        "APP_ID_SET": "${{ secrets.ALGENTA_SDK_SYNC_APP_ID != '' }}",
        "APP_PRIVATE_KEY_SET": "${{ secrets.ALGENTA_SDK_SYNC_APP_PRIVATE_KEY != '' }}",
    }
    assert "configured=true" in creds["run"] and "configured=false" in creds["run"]
    mint = _step(step_id="app-token")
    assert mint["if"] == "steps.creds.outputs.configured == 'true'"
    assert mint["uses"] == MINT_ACTION
    assert mint["with"] == {
        "app-id": "${{ secrets.ALGENTA_SDK_SYNC_APP_ID }}",
        "private-key": "${{ secrets.ALGENTA_SDK_SYNC_APP_PRIVATE_KEY }}",
        "owner": "thyn-ai",
        "repositories": "security-toolchain",
        "permission-contents": "write",
        "permission-pull-requests": "write",
        "permission-metadata": "read",
    }
    skip = next(step for step in STEPS if step["name"].startswith("Explain the skip"))
    assert skip["if"] == "steps.creds.outputs.configured != 'true'"
    assert "GITHUB_STEP_SUMMARY" in skip["run"] and "nothing was tagged" in skip["run"]


def test_label_bootstrap_is_idempotent_and_uses_only_the_scoped_token():
    labels = next(
        step for step in STEPS if step["name"] == "Ensure the release lifecycle labels exist"
    )
    assert labels["if"] == "steps.creds.outputs.configured == 'true'"
    assert labels["env"] == {"GH_TOKEN": MINTED}
    assert "autorelease: pending" in labels["run"] and "autorelease: tagged" in labels["run"]
    assert labels["run"].index("ensure_label()") < labels["run"].index("-X POST")
    assert labels["run"].index("labels/${encoded}") < labels["run"].index("-X POST")


def test_release_action_uses_the_manifest_and_scoped_token():
    release = _step(step_id="release")
    assert release["if"] == "steps.creds.outputs.configured == 'true'"
    assert release["uses"] == RELEASE_ACTION
    assert release["with"] == {
        "token": MINTED,
        "config-file": "release-please-config.json",
        "manifest-file": ".release-please-manifest.json",
    }


def test_python_strategy_covers_every_existing_version_location():
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    package = CONFIG["packages"]["."]
    assert CONFIG["release-type"] == "python"
    assert package["package-name"] == project["name"] == "thyn-security-toolchain"
    package_init = REPO / project["name"].replace("-", "_") / "__init__.py"
    assert package_init.is_file()
    assert f'__version__ = "{__version__}"' in package_init.read_text(encoding="utf-8")
    assert project["version"] == __version__
    assert package["extra-files"] == [{"type": "generic", "path": "README.md"}]
    assert _version_tuple(MANIFEST["."]) <= _version_tuple(__version__)


def test_tags_release_prs_and_changelog_follow_org_conventions():
    assert CONFIG["include-component-in-tag"] is False
    assert CONFIG["include-v-in-tag"] is True
    assert CONFIG["bump-minor-pre-major"] is True
    assert CONFIG["bump-patch-for-minor-pre-major"] is False
    assert CONFIG["pull-request-title-pattern"] == "chore(release): v${version}"
    assert "propagate.yml" in CONFIG["pull-request-header"]
    visible = {s["type"]: s["section"] for s in CONFIG["changelog-sections"] if not s.get("hidden")}
    assert visible == {
        "feat": "Added",
        "fix": "Fixed",
        "perf": "Performance",
        "security": "Security",
        "deps": "Dependencies",
        "revert": "Reverted",
    }
    hidden = {s["type"] for s in CONFIG["changelog-sections"] if s.get("hidden")}
    assert hidden == {"docs", "ci", "chore", "build", "refactor", "test", "style"}


def test_readme_version_blocks_preserve_both_pins():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert readme.count("x-release-please-start-version") == 2
    assert readme.count("x-release-please-end") == 2
    assert f"rev: v{__version__}" in readme
    assert f"@<sha> # v{__version__}" in readme
    releasing = readme.split("Releasing is automatic", 1)[1].split("\n## ", 1)[0]
    assert "No\nmanual tag or Release" in releasing
    assert "ALGENTA_SDK_SYNC_APP_ID" in releasing


def test_changelog_is_ready_for_the_first_automated_entry():
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert changelog.startswith("# Changelog\n")
    assert "Keep a Changelog" in changelog and "Semantic Versioning" in changelog
    assert "Entries after 0.1.17 are written by" in changelog
    assert "[Unreleased]" not in changelog
    assert len(re.findall(r"^# ", changelog, re.M)) == 1
    assert not re.search(r"^## Changelog$", changelog, re.M)
    if "## [" in changelog:
        assert changelog.index("All notable changes") < changelog.index("## [")
