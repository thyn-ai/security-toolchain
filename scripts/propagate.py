#!/usr/bin/env python3
"""Fan a security-toolchain release out to every repository in fleet.json.

For each repository this opens ONE pull request that touches only:

* the marker-delimited block in ``.pre-commit-config.yaml`` (created if absent, together
  with a minimal config for repositories that have none),
* the ``uses: thyn-ai/security-toolchain/...@<sha> # <tag>`` pin in
  ``.github/workflows/security.yml`` (created from the template if absent), and
* the ``merge_group:`` trigger next to ``pull_request:`` in that workflow, added when it is
  missing (mirroring the pull-request ``branches`` filter), so the gate stays a valid required
  check behind a merge queue, and
* the same pin in ``.github/workflows/dependabot-auto-merge.yml`` (created from the template if
  absent), the caller that lets Dependabot pull requests land on their own once the repository's
  ruleset requirements are met. ``dependabot_auto_merge: false`` on a repository leaves it out;
  ``dependabot_auto_merge_majors: true`` renders the opt-in for semver-major updates. Every
  fleet repository requires the ``codna review`` status on its default branch (checked
  2026-09-20: the org ruleset "Codna Review required" or a repository ruleset), which is the
  precondition for adopting that caller.

Existing ``overlay``/``mode`` choices in a security caller are preserved and only its pin
moves; the auto-merge caller is re-rendered from its template with the ``auto_merge_majors``
choice it already carries. Repositories that are mirrored from elsewhere declare ``sync_safe_paths``
and the script refuses to write outside them. New fan-out pull requests use exact-head auto-merge;
merge-queue repositories get an explicit squash/head arm and an enqueue when ready, with another
actor's auto-merge left untouched and mutation failures verified rather than ignored.

Runs anywhere ``gh`` is authenticated (a laptop, or propagate.yml with a token).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLEET = ROOT / "fleet.json"
TEMPLATES = ROOT / "templates"
BEGIN = "# thyn-security-toolchain:begin"
END = "# thyn-security-toolchain:end"
TOOLCHAIN_REPO = "thyn-ai/security-toolchain"

_USES_RE = re.compile(
    r"(uses:\s*thyn-ai/security-toolchain/\.github/workflows/security-(?:full|smoke)\.ya?ml@)"
    r"[^\s#]+([ \t]*#[ \t]*[^\s]+)?"
)
_AUTO_MERGE_USES_RE = re.compile(
    r"(uses:\s*thyn-ai/security-toolchain/\.github/workflows/dependabot-auto-merge\.ya?ml@)"
    r"[^\s#]+([ \t]*#[ \t]*[^\s]+)?"
)
# A block-style `on:` and the indented entries under it; a flow-style `on: [push, ...]` does not
# match, and such a caller is left as it is.
_ON_BLOCK_RE = re.compile(
    r"(?m)^(?:on|\"on\"|'on'):[ \t]*\n(?P<body>(?:[ \t]+\S[^\n]*\n|[ \t]*\n)*)"
)
_ATTRIBUTION = "\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)"
_TRAILER = "\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"


def sh(cmd: list[str], cwd: Path | None = None, check: bool = True) -> str:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise SystemExit(f"$ {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout.strip()


def resolve_tag(tag: str) -> str:
    """Return the commit SHA a tag points at (dereferencing annotated tags)."""
    ref = json.loads(sh(["gh", "api", f"repos/{TOOLCHAIN_REPO}/git/ref/tags/{tag}"]))
    sha, kind = ref["object"]["sha"], ref["object"]["type"]
    if kind == "tag":
        sha = json.loads(sh(["gh", "api", f"repos/{TOOLCHAIN_REPO}/git/tags/{sha}"]))["object"][
            "sha"
        ]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SystemExit(f"tag {tag} did not resolve to a commit sha: {sha!r}")
    return sha


def latest_tag() -> str:
    return json.loads(sh(["gh", "api", f"repos/{TOOLCHAIN_REPO}/releases/latest"]))["tag_name"]


def render_block(rev: str, overlay: str) -> str:
    return (
        (TEMPLATES / "pre-commit-block.yaml")
        .read_text(encoding="utf-8")
        .format(rev=rev, overlay=overlay)
    )


def upsert_block(existing: str | None, block: str, python: bool, ruff_rev: str) -> str:
    if existing is None:
        extra = ""
        if python:
            extra = (
                (TEMPLATES / "extra-hooks.python.yaml")
                .read_text(encoding="utf-8")
                .format(ruff_rev=ruff_rev)
            )
        rendered = (
            (TEMPLATES / "pre-commit-config.yaml")
            .read_text(encoding="utf-8")
            .format(extra_hooks=extra.rstrip("\n"), block=block.rstrip("\n"))
        )
        # Exactly one trailing newline: the generated file must pass its own end-of-file-fixer.
        return re.sub(r"\n{3,}", "\n\n", rendered).rstrip("\n") + "\n"
    text = existing
    if BEGIN in text and END in text:
        start = text.index(BEGIN)
        start = text.rfind("\n", 0, start) + 1
        end = text.index(END) + len(END)
        end = text.find("\n", end)
        end = len(text) if end < 0 else end + 1
        return text[:start] + block + text[end:]
    if not re.search(r"(?m)^default_install_hook_types:", text):
        text = "default_install_hook_types: [pre-commit, pre-push]\n" + text
    if not re.search(r"(?m)^repos:", text):
        text = text.rstrip("\n") + "\nrepos:\n"
    return text.rstrip("\n") + "\n" + block


def upsert_workflow(
    existing: str | None, kind: str, sha: str, tag: str, overlay: str, mode: str
) -> str:
    if existing is not None and _USES_RE.search(existing):
        text = _USES_RE.sub(lambda m: f"{m.group(1)}{sha} # {tag}", existing)
        return add_merge_group_trigger(_carry_forward_permissions(text, kind))
    template = TEMPLATES / ("security.yml" if kind == "full" else "security-smoke.yml")
    return template.read_text(encoding="utf-8").format(sha=sha, tag=tag, overlay=overlay, mode=mode)


_AUTO_MERGE_MAJORS_RE = re.compile(r"(?m)^\s*auto_merge_majors:\s*(true|false)\s*$")


def upsert_auto_merge_workflow(existing: str | None, sha: str, tag: str, majors: bool) -> str:
    """The Dependabot auto-merge caller is rendered from the template on every bump.

    Unlike ``security.yml``, whose ``overlay``/``mode`` are per-repository choices edited in
    place, this caller is fully managed: the template is the file, and the one choice a
    repository makes in it -- ``auto_merge_majors`` -- is read from the existing caller and
    carried over (a repository that opted majors in stays opted in whatever fleet.json says).
    So a release that changes the caller's shape reaches every repository: v0.1.15 narrowed
    the job condition so a ``pull_request_review`` event starts the job only as codna's
    approval (on a public repository any account can review a Dependabot pull request), and
    the v0.1.14 callers took that on their bump; v0.1.17 admits codna's reviews of any state
    (the callee disarms its own auto-merge on a non-approval) and adds the ``push`` trigger
    on ``main`` for the callee's sweep of BEHIND pull requests.
    """
    if existing is not None and _AUTO_MERGE_USES_RE.search(existing):
        chosen = _AUTO_MERGE_MAJORS_RE.search(existing)
        if chosen:
            majors = chosen.group(1) == "true"
    template = TEMPLATES / "dependabot-auto-merge.yml"
    return template.read_text(encoding="utf-8").format(
        sha=sha, tag=tag, auto_merge_majors="true" if majors else "false"
    )


def add_merge_group_trigger(text: str) -> str:
    """Trigger the caller on ``merge_group`` too, right after its ``pull_request`` entry.

    A merge queue runs the checks it requires on a ``merge_group`` event, so a caller that
    triggers on ``pull_request`` and ``push`` only can never report ``full / security gate`` for
    a queued pull request and the queue waits forever. The entry mirrors the pull-request
    ``branches`` / ``branches-ignore`` filter -- the only pull-request filters a merge group
    accepts -- and nothing else. Callers already triggering on it, and shapes this reader does
    not recognise (a flow-style ``on: [push, pull_request]``, no ``pull_request`` entry), come
    back unchanged.
    """
    on = _ON_BLOCK_RE.search(text)
    if not on:
        return text
    body = on.group("body")
    first = re.search(r"(?m)^([ \t]+)\S", body)
    if not first:
        return text
    indent = first.group(1)
    # spaces and tabs only, by the capture above; escaped anyway so the patterns read as literal
    indent_re = re.escape(indent)
    if re.search(rf"(?m)^{indent_re}merge_group:", body):
        return text
    pull = re.search(
        rf"(?m)^{indent_re}pull_request:[^\n]*\n(?P<nested>(?:{indent_re}[ \t]+\S[^\n]*\n)*)", body
    )
    if not pull:
        return text
    branches = re.search(
        rf"(?m)^(?P<i>{indent_re}[ \t]+)branches(?:-ignore)?:[^\n]*\n(?:(?P=i)[ \t]+\S[^\n]*\n)*",
        pull.group("nested"),
    )
    entry = f"{indent}merge_group:\n" + (branches.group(0) if branches else "")
    at = on.start("body") + pull.end()
    return text[:at] + entry + text[at:]


# A caller job may grant no less than the reusable workflow's job requests, or GitHub
# rejects the run at startup ("requesting X, but is only allowed none"). When a release
# adds a permission to the callee, every existing caller must gain it in the same bump.
_REQUIRED_CALLER_PERMISSIONS = {
    "full": (
        "contents: read",
        "security-events: write",
        "pull-requests: read",
        "actions: read # SARIF upload needs it while this repository is private",
    ),
    "smoke": ("contents: read",),
}
_PERMISSIONS_BLOCK_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]+)permissions:\n(?P<body>(?:(?P=indent)[ \t]+\S[^\n]*\n)+)"
)


def _carry_forward_permissions(text: str, kind: str) -> str:
    """Ensure the caller job's `permissions:` block lists everything the callee needs."""
    m = _PERMISSIONS_BLOCK_RE.search(text)
    if not m:
        return text
    indent = m.group("indent")
    body = m.group("body")
    present = {ln.strip().split(":")[0] for ln in body.splitlines() if ln.strip()}
    missing = [p for p in _REQUIRED_CALLER_PERMISSIONS[kind] if p.split(":")[0] not in present]
    if not missing:
        return text
    inner = body.splitlines()[0][len(indent) :]
    inner_indent = inner[: len(inner) - len(inner.lstrip())]
    addition = "".join(f"{indent}{inner_indent}{p}\n" for p in missing)
    return text[: m.end()] + addition + text[m.end() :]


def plan(repo_dir: Path, cfg: dict, defaults: dict, tag: str, sha: str) -> list[tuple[Path, str]]:
    overlay = cfg["overlay"]
    mode = cfg.get("mode", defaults["mode"])
    kind = cfg.get("workflow", defaults["workflow"])
    changes: list[tuple[Path, str]] = []

    pc = repo_dir / ".pre-commit-config.yaml"
    pc_text = pc.read_text(encoding="utf-8") if pc.is_file() else None
    new_pc = upsert_block(
        pc_text, render_block(tag, overlay), cfg.get("python", False), defaults["ruff_rev"]
    )
    if new_pc != pc_text:
        changes.append((pc, new_pc))

    wf = repo_dir / ".github" / "workflows" / "security.yml"
    wf_text = wf.read_text(encoding="utf-8") if wf.is_file() else None
    new_wf = upsert_workflow(wf_text, kind, sha, tag, overlay, mode)
    if new_wf != wf_text:
        changes.append((wf, new_wf))

    if cfg.get("dependabot_auto_merge", defaults.get("dependabot_auto_merge", True)):
        am = repo_dir / ".github" / "workflows" / "dependabot-auto-merge.yml"
        am_text = am.read_text(encoding="utf-8") if am.is_file() else None
        new_am = upsert_auto_merge_workflow(
            am_text, sha, tag, bool(cfg.get("dependabot_auto_merge_majors", False))
        )
        if new_am != am_text:
            changes.append((am, new_am))

    safe = cfg.get("sync_safe_paths")
    if safe:
        for path, _ in changes:
            rel = str(path.relative_to(repo_dir))
            if not any(rel == s or rel.startswith(s) for s in safe):
                raise SystemExit(
                    f"{repo_dir.name}: refusing to touch {rel}; not in sync_safe_paths {safe}"
                )
    return changes


_QUEUE_READY_STATES = {"CLEAN", "HAS_HOOKS", "UNSTABLE"}
_ENABLE_AUTO_MERGE_QUERY = """
mutation($id: ID!, $head: GitObjectID!) {
  enablePullRequestAutoMerge(
    input: {pullRequestId: $id, mergeMethod: SQUASH, expectedHeadOid: $head}
  ) { clientMutationId }
}
"""
_ENQUEUE_QUERY = """
mutation($id: ID!, $head: GitObjectID!) {
  enqueuePullRequest(input: {pullRequestId: $id, expectedHeadOid: $head}) {
    mergeQueueEntry { id state position }
  }
}
"""
_READ_AUTO_MERGE_QUERY = """
query($id: ID!) {
  node(id: $id) {
    ... on PullRequest {
      id state headRefOid isMergeQueueEnabled isInMergeQueue mergeStateStatus
      autoMergeRequest { enabledBy { login __typename } }
      mergeQueueEntry { id state position }
    }
  }
}
"""


def _read_auto_merge_pr(url: str, cwd: Path | None) -> dict:
    identity = json.loads(sh(["gh", "pr", "view", url, "--json", "id"], cwd=cwd))
    pr_id = identity.get("id")
    if not pr_id:
        raise SystemExit(f"{url} has no GraphQL pull request id")
    response = json.loads(
        sh(
            ["gh", "api", "graphql", "-f", f"id={pr_id}", "-f", f"query={_READ_AUTO_MERGE_QUERY}"],
            cwd=cwd,
        )
    )
    pr = response.get("data", {}).get("node")
    if not isinstance(pr, dict):
        raise SystemExit(f"could not read {url} through GraphQL")
    return pr


def _attempt(command: list[str], cwd: Path | None) -> str | None:
    try:
        sh(command, cwd=cwd)
    except SystemExit as exc:
        return str(exc)
    return None


def _owns_auto_merge(pr: dict, actor: str) -> bool:
    request = pr.get("autoMergeRequest")
    if not request:
        return False
    enabled_by = request.get("enabledBy") or {}
    login = enabled_by.get("login", "")
    slug = actor.removesuffix("[bot]")
    expected_type = "Bot" if actor.endswith("[bot]") else "User"
    return enabled_by.get("__typename") == expected_type and login in {actor, slug, f"app/{slug}"}


def _check_auto_merge_head(pr: dict, expected: str) -> None:
    actual = pr.get("headRefOid")
    if actual != expected:
        raise SystemExit(
            f"pull request head changed from {expected} to {actual}; "
            "refusing to enable or enqueue a different head"
        )


def enable_auto_merge(url: str, actor: str, cwd: Path | None = None) -> None:
    """Arm a fan-out pull request without losing a merge queue or racing its head."""
    pr = _read_auto_merge_pr(url, cwd)
    head = pr["headRefOid"]
    if pr["state"] == "MERGED" or pr["isInMergeQueue"]:
        return
    if pr["state"] != "OPEN":
        raise SystemExit(f"{url} is not open")
    if pr.get("autoMergeRequest") and not _owns_auto_merge(pr, actor):
        return

    if not pr.get("autoMergeRequest"):
        if pr["isMergeQueueEnabled"]:
            command = [
                "gh",
                "api",
                "graphql",
                "-f",
                f"id={pr['id']}",
                "-f",
                f"head={head}",
                "-f",
                f"query={_ENABLE_AUTO_MERGE_QUERY}",
            ]
        else:
            command = ["gh", "pr", "merge", "--auto", "--squash", "--match-head-commit", head, url]
        error = _attempt(command, cwd)
        pr = _read_auto_merge_pr(url, cwd)
        if pr["state"] == "MERGED" or pr["isInMergeQueue"]:
            return
        _check_auto_merge_head(pr, head)
        if not pr.get("autoMergeRequest"):
            raise SystemExit(f"could not enable auto-merge for {url}: {error or 'no arm recorded'}")
        if not _owns_auto_merge(pr, actor):
            return

    if not pr["isMergeQueueEnabled"] or pr["mergeStateStatus"] not in _QUEUE_READY_STATES:
        return
    error = _attempt(
        [
            "gh",
            "api",
            "graphql",
            "-f",
            f"id={pr['id']}",
            "-f",
            f"head={head}",
            "-f",
            f"query={_ENQUEUE_QUERY}",
        ],
        cwd,
    )
    pr = _read_auto_merge_pr(url, cwd)
    if pr["state"] == "MERGED" or pr["isInMergeQueue"]:
        return
    _check_auto_merge_head(pr, head)
    raise SystemExit(f"could not enqueue {url}: {error or 'no queue entry recorded'}")


def propagate(
    name: str, cfg: dict, defaults: dict, tag: str, sha: str, args: argparse.Namespace
) -> str:
    org = defaults.get("org", "thyn-ai")
    with tempfile.TemporaryDirectory(prefix=f"propagate-{name}-") as td:
        repo_dir = Path(td) / name
        sh(["gh", "repo", "clone", f"{org}/{name}", str(repo_dir), "--", "--depth", "1", "--quiet"])
        default_branch = sh(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_dir)
        changes = plan(repo_dir, cfg, defaults, tag, sha)
        if not changes:
            return f"{name}: already at {tag}"
        branch = f"chore/security-toolchain-{tag}"
        if args.dry_run:
            return f"{name}: would change " + ", ".join(
                str(p.relative_to(repo_dir)) for p, _ in changes
            )
        sh(["git", "checkout", "-q", "-b", branch], cwd=repo_dir)
        for path, text in changes:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            sh(["git", "add", "--", str(path.relative_to(repo_dir))], cwd=repo_dir)
        sh(["git", "config", "user.name", args.git_user], cwd=repo_dir)
        sh(["git", "config", "user.email", args.git_email], cwd=repo_dir)
        title = f"chore(security): thyn-ai/security-toolchain {tag}"
        body = (
            f"Pins the security toolchain to `{tag}` (`{sha}`) for the pre-commit/pre-push hooks\n"
            "and the CI gate.\n\n"
            f"- overlay `{cfg['overlay']}`, mode `{cfg.get('mode', defaults['mode'])}`\n"
            "- advisory mode never fails CI; ratchet fails only on findings not in\n"
            "  `security/baseline/`\n"
            "- baselines are measured on CI via `workflow_dispatch` → `measure_baseline`\n"
            "- the caller triggers on `merge_group` as well as `pull_request` and `push`, so the\n"
            "  gate stays a valid required check behind a merge queue\n"
            "- `.github/workflows/dependabot-auto-merge.yml` enables auto-merge on a Dependabot\n"
            "  pull request once codna's review is APPROVED with no unresolved thread\n"
            "  (minor/patch; a major stays open unless the caller opts in), attributed to the\n"
            "  algenta-sdk-sync App so the `push` workflows run after the merge; GitHub\n"
            "  completes the merge only once `codna review` and the required checks pass\n\n"
            f"Opened by `scripts/propagate.py` from {TOOLCHAIN_REPO}."
        )
        message = title + "\n\n" + body + (_TRAILER if args.attribution else "")
        sh(["git", "commit", "-q", "-m", message], cwd=repo_dir)
        sh(["git", "push", "-q", "-u", "origin", branch], cwd=repo_dir)
        pr_body = body + (_ATTRIBUTION if args.attribution else "")
        url = sh(
            [
                "gh",
                "pr",
                "create",
                "--base",
                default_branch,
                "--head",
                branch,
                "--title",
                title,
                "--body",
                pr_body,
            ],
            cwd=repo_dir,
        )
        if cfg.get("auto_merge", defaults.get("auto_merge", False)) and not args.no_auto_merge:
            enable_auto_merge(url, actor=args.git_user, cwd=repo_dir)
        return f"{name}: {url}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--tag", help="toolchain tag to pin (default: latest release)")
    ap.add_argument("--repos", help="comma list of repository names to limit to")
    ap.add_argument("--wave", type=int, help="limit to repositories in this rollout wave")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-auto-merge", action="store_true")
    ap.add_argument("--no-attribution", dest="attribution", action="store_false")
    ap.add_argument("--git-user", default="0xamlab")
    ap.add_argument("--git-email", default="79715912+0xamlab@users.noreply.github.com")
    args = ap.parse_args(argv)

    fleet = json.loads(FLEET.read_text(encoding="utf-8"))
    defaults = fleet["defaults"]
    tag = args.tag or latest_tag()
    sha = resolve_tag(tag)
    print(f"propagating {tag} ({sha})", file=sys.stderr)

    selected = fleet["repos"]
    if args.repos:
        wanted = {r.strip() for r in args.repos.split(",") if r.strip()}
        unknown = wanted - set(selected)
        if unknown:
            raise SystemExit(f"not in fleet.json: {sorted(unknown)}")
        selected = {k: v for k, v in selected.items() if k in wanted}
    if args.wave is not None:
        selected = {k: v for k, v in selected.items() if v.get("wave") == args.wave}

    failures = 0
    for name, cfg in selected.items():
        if cfg.get("skip"):
            print(f"{name}: skipped -- {cfg['skip']}")
            continue
        try:
            print(propagate(name, cfg, defaults, tag, sha, args))
        except SystemExit as exc:
            failures += 1
            print(f"{name}: FAILED\n{exc}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
