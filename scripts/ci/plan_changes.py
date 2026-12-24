"""Plan which CI lanes a change actually needs, from a trusted merge-base diff.

Shadow-mode contract
---------------------
``ci-plan.json`` classifies the PR's changed files into the validation lanes that
protect them. In shadow mode every lane still runs; the plan is data consumed by
the ``hol-guard / required`` aggregate so it can report *which* lanes were planned
versus required. A later cutover uses the same plan to skip lanes the diff cannot
affect. Escalation is always conservative: anything ambiguous, security-adjacent,
or outside the authored-source set selects the full lane set.

Trusted-base policy
-------------------
The planner runs in the trusted workflow. The comparison base is the strict PR
merge parent from ``pr_merge_base`` (or ``GITHUB_BASE_REF`` for a same-repo merge
SHA already validated by the caller), never a value the contributor controls.
Lane selection is a pure function of the *changed file list* — a malicious PR can
at most cause *more* lanes to run, never fewer than its diff requires, because any
path outside the conservative fast set escalates to full.

# The base must be the strict PR merge parent validated by ``pr_merge_base``
# (or an explicit trusted ``PLAN_BASE_SHA``); ``GITHUB_BASE_REF`` is a mutable
# branch name, never used as a diff anchor.
Lanes
-----
- ``data``: root release documentation, extension listing/catalog metadata
  (including icons), and portable test fixtures. Authored command/MCP policies,
  descriptors, manifests, and schemas carry protection authority and always
  require the full lane.
- ``full``: everything else, including deletions and mixed data/code diffs.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

PLAN_VERSION = 1
SHA_RE = re.compile(r"[0-9a-f]{40}")

# Lane identifiers must match the names the aggregate step reads.
LANE_DATA = "data"
LANE_FULL = "full"

# Only listing metadata and portable fixtures are covered by the fast lane.
# Do not classify policy sources from their JSON contents or import PR code:
# new/unknown contribution directories must fail closed.
_DATA_GLOBS = (
    re.compile(r"^CHANGELOG\.md$"),
    re.compile(r"^contributions/extension-listings/[^/]+\.json$"),
    re.compile(r"^tests/fixtures/command-source-.*\.v1\.json$"),
    re.compile(r"^tests/fixtures/extension-listings/[^/]+\.json$"),
    re.compile(r"^tests/fixtures/mcp-server-.*\.v1\.json$"),
)

# CI contract tests execute in the Python coverage matrix and do not alter
# shipped platform binaries. They can skip the slower Windows/macOS runtime
# jobs while retaining the complete Python suite. Any product, Rust, workflow,
# dependency, or unknown path keeps platform validation enabled.
_PLATFORM_REUSABLE_GLOBS = (re.compile(r"^tests/test_ci_[^/]+\.py$"),)
_PYTHON_REUSABLE_GLOBS = (re.compile(r"^(src|tests)/.+\.py$"),)
# Python-only validation keeps the focused provider for ordinary modules. These
# files exercise native/sandbox behavior that the focused provider cannot model.
_PYTHON_PLATFORM_REQUIRED_GLOBS = (
    re.compile(r"^src/codex_plugin_scanner/guard/(cli|native|policy|runtime|store)([_./]|$)"),
    # Approval adapters and these suites provision native stores or MCP identity digests.
    re.compile(r"^src/codex_plugin_scanner/guard/approvals\.py$"),
    re.compile(r"^tests/test_guard_(approvals|approvals_list_command|temporary_mcp_approvals)\.py$"),
    re.compile(r"^tests/test_native_[^/]+\.py$"),
    re.compile(r"^tests/test_codex_install_transaction\.py$"),
    re.compile(r"^tests/test_guard_(benign_false_positive_gate|cli_hook_rpc_budget|gauntlet_replay_gate|shell_command_wrappers)\.py$"),
    re.compile(r"^tests/test_guard_package_intent_typescript\.py$"),
    re.compile(r"^tests/test_guard_(github_command|local_cli|protection|restricted_node|workflow)_capabilities\.py$"),
    re.compile(r"^tests/test_opencode_(adapter|config_lock|native_bridge|pretool|pretool_description|v2_refresh)\.py$"),
    re.compile(r"^tests/test_mcp_relay_[^/]+\.py$"),
)

# Paths that ALWAYS escalate to full even inside an otherwise-data diff, because
# they carry security/trust/activation semantics a data lane must not shortcut.
_ESCALATE_ALWAYS = (
    re.compile(r"^\.github/workflows/"),
    re.compile(r"^\.github/actions/"),
    re.compile(r"^rust/"),
    re.compile(r"^src/"),
    re.compile(r"^scripts/"),
    re.compile(r"^tests/.*\.py$"),
    re.compile(r"^contracts/.*trust"),
    re.compile(r"^pyproject\.toml$"),
    re.compile(r"^uv\.lock$"),
    re.compile(r"^rust-toolchain"),
    # Authority surface under contracts/extensions/: generated catalog/program,
    # packaging lists, and schemas carry security semantics; changes there take
    # the full lane (maintainer regen PRs intentionally stay full).
    re.compile(r"^contracts/extensions/"),
    re.compile(r"^contributions/(command-sources|extensions|authoring|mcp-servers)/"),
    re.compile(r"^contracts/mcp-servers/"),
    re.compile(r"^docs/"),
    re.compile(r"^\.[^/]+$"),
)



# Raw-diff modes that are never data: symlink, gitlink, or a typechange to any
# non-regular file. ``--no-renames`` surfaces renames as delete+add, so the
# deleted source path escalates on its own.
_UNSAFE_MODES = {"120000", "160000"}

@dataclass
class Plan:
    """The emitted plan. ``lanes`` is the set of lanes the diff requires."""

    version: int = PLAN_VERSION
    base: str = ""
    head: str = ""
    lanes: list[str] = field(default_factory=list)
    data_only: bool = False
    platform_required: bool = True
    contract_only: bool = False
    escalate_reason: str = ""
    changed: list[str] = field(default_factory=list)


def _is_data_path(path: str) -> bool:
    # This allowlist intentionally excludes authored protection policies.
    return any(pattern.match(path) for pattern in _DATA_GLOBS)


def _escalates(path: str) -> str:
    for pattern in _ESCALATE_ALWAYS:
        if pattern.match(path):
            return pattern.pattern
    return ""


def _platform_reusable(path: str) -> bool:
    return any(pattern.match(path) for pattern in _PLATFORM_REUSABLE_GLOBS)


def _python_reusable(path: str) -> bool:
    return any(pattern.match(path) for pattern in _PYTHON_REUSABLE_GLOBS)


def _python_requires_platform(path: str) -> bool:
    return any(pattern.match(path) for pattern in _PYTHON_PLATFORM_REQUIRED_GLOBS)


def focused_tests_for_source(path: str, *, root: Path) -> list[str]:
    stem = Path(path).stem
    return sorted(candidate.relative_to(root).as_posix() for candidate in (root / "tests").glob(f"test_*{stem}*.py"))


_NATIVE_RUNTIME_FIXTURE = "native_hook_force"


def _uses_native_runtime(test: Path) -> bool:
    """Whether a test file asks for the compiled runtime, which the focused job does not build.

    Only a use counts: an import, a parameter, a name, or the fixture named by a whole string such as
    ``usefixtures("native_hook_force")``. Source text quoted inside a longer string does not.
    """
    try:
        tree = ast.parse(test.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return True
    for node in ast.walk(tree):
        used = (
            (isinstance(node, ast.alias) and node.name)
            or (isinstance(node, ast.arg) and node.arg)
            or (isinstance(node, ast.Name) and node.id)
            or (isinstance(node, ast.Constant) and node.value)
        )
        if used == _NATIVE_RUNTIME_FIXTURE:
            return True
    return False


def _python_change_requires_platform(path: str, *, root: Path) -> bool:
    if path.startswith("tests/"):
        return not Path(path).name.startswith("test_") or _uses_native_runtime(root / path)
    if not path.startswith("src/"):
        return False
    targets = focused_tests_for_source(path, root=root)
    return not targets or any(
        _python_requires_platform(target) or _uses_native_runtime(root / target) for target in targets
    )


def plan(base: str, head: str, *, root: Path) -> Plan:
    raw = subprocess.run(
        ["git", "-C", str(root), "diff", "--raw", "--no-renames", "--diff-filter=ACDMRT", base, head],
        capture_output=True, text=True, check=True, timeout=60,
    )
    files: list[str] = []
    unsafe: list[str] = []
    for line in raw.stdout.splitlines():
        meta, _, path = line.partition("\t")
        if not meta.startswith(":") or not path:
            continue
        parts = meta[1:].split()
        dst_mode = parts[1] if len(parts) > 1 else ""
        status = parts[4][:1] if len(parts) > 4 else ""
        files.append(path)
        if status == "D" or dst_mode != "100644":
            unsafe.append(path)
    files = sorted(set(files))
    result = Plan(base=base, head=head, changed=files)
    if not files:
        # Empty/ambiguous diff: never hand out the cheap lane blind.
        result.lanes = [LANE_FULL]
        result.data_only = False
        result.escalate_reason = "empty-diff"
        return result
    for path in unsafe:
        result.lanes = [LANE_FULL]
        result.data_only = False
        result.escalate_reason = f"unsafe-file-mode-or-deletion: {path}"
        return result
    for path in files:
        reason = _escalates(path)
        if reason or not _is_data_path(path):
            result.lanes = [LANE_FULL]
            result.data_only = False
            # Unsafe modes and deletions return above before this classification.
            # The remaining escalation reasons select the full Python lane, while
            # the file allowlists decide whether platform binaries are relevant.
            all_contract = all(_platform_reusable(candidate) for candidate in files)
            result.contract_only = all_contract
            result.platform_required = (
                not all(_python_reusable(candidate) for candidate in files)
                or any(_python_requires_platform(candidate) for candidate in files)
                or any(_python_change_requires_platform(candidate, root=root) for candidate in files)
                or (any(_platform_reusable(candidate) for candidate in files) and not all_contract)
            )
            result.escalate_reason = reason or f"non-data path: {path}"
            return result
    result.lanes = [LANE_DATA]
    result.data_only = True
    result.platform_required = False
    return result


def resolve_base(environment: dict, *, root: Path) -> tuple[str, str]:
    """Return (base, head) from trusted event data, validating a PR merge checkout."""
    head = environment.get("PLAN_PR_HEAD_SHA") or environment.get("GITHUB_SHA", "")
    explicit_base = environment.get("PLAN_BASE_SHA", "")
    if explicit_base:
        if not SHA_RE.fullmatch(explicit_base):
            raise ValueError("PLAN_BASE_SHA is not a full SHA")
        return explicit_base, head
    # Reuse the strict PR merge-base resolver: two-parent merge, exact head+merge.
    from scripts.ci.pr_merge_base import comparison_base

    merge = environment.get("GITHUB_SHA", "")
    pr_head = environment.get("PLAN_PR_HEAD_SHA", "")
    if pr_head:
        base = comparison_base(pr_head, merge, root=root)
        return base, pr_head
    raise ValueError("No comparison base: set PLAN_BASE_SHA, or PR head via PLAN_PR_HEAD_SHA")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="ci-plan.json")
    parser.add_argument("--base", default=None, help="Trusted base SHA (else resolved)")
    parser.add_argument("--head", default=None, help="Head SHA (else GITHUB_SHA)")
    parser.add_argument("--root", default=None, help="Repo root (default: script's repo)")
    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    if args.base:
        env["PLAN_BASE_SHA"] = args.base
    if args.head:
        env["PLAN_PR_HEAD_SHA"] = args.head
    base, head = (args.base, args.head) if args.base and args.head else resolve_base(env, root=root)
    result = plan(base, head, root=root)
    Path(args.output).write_text(json.dumps(asdict(result), indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"lanes": result.lanes, "data_only": result.data_only}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
