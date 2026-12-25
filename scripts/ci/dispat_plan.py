"""Plan the reviewed stable release with Dispat, without changing source history."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from scripts.ci.generate_release_notes import STABLE_TAG_PATTERN, parse_subject
from scripts.sync_repo_version import assert_repo_version, sync_repo_version

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = {
    "guard": "src",
    "scanner": "distributions/plugin-scanner",
    "desktop-macos-arm64": "distributions/desktop-macos-arm64",
    "desktop-linux-x64": "distributions/desktop-linux-x64",
}


def git(*args: str, root: Path = ROOT) -> str:
    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()


def release_units(history: str) -> list[str]:
    """Subsystem scopes describe the change, not which product ships."""
    counts: Counter[str] = Counter()
    for message in history.split("\0"):
        subject, _, body = message.strip().partition("\n")
        parsed = parse_subject(subject)
        breaking = re.search(r"^BREAKING[ -]CHANGE: +\S", body, re.MULTILINE)
        if breaking or (parsed and parsed["breaking"]):
            counts["feat(*)!"] += 1
        elif parsed and parsed["type"] in {"feat", "fix", "perf", "revert"}:
            counts[f"{parsed['type']}(*)"] += 1
    # Feed only typed counts to CCME. No raw titles, command text, identities or
    # directive-like PR footers enter generated public text or release policy.
    return [f"{kind}: {count} change{'s' if count != 1 else ''}" for kind, count in sorted(counts.items())]


def planned_version(baseline: str, units: list[str]) -> str | None:
    """Evaluate the same fixed group in a throwaway repo with no remote."""
    if not STABLE_TAG_PATTERN.fullmatch(f"v{baseline}"):
        raise ValueError("Invalid stable baseline")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git("init", "-q", "-b", "main", root=root)
        for folder in PACKAGES.values():
            (root / folder).mkdir(parents=True)
        config = (ROOT / "dispat.yaml").read_text(encoding="utf-8")
        initials = dict.fromkeys(PACKAGES, baseline)
        (root / "dispat.yaml").write_text(
            config + f"\ncommitErrors: error\ninitials: {json.dumps(initials)}\n",
            encoding="utf-8",
        )
        for unit in units or ["chore(release): no pending changes"]:
            git(
                "-c",
                "user.name=Planner",
                "-c",
                "user.email=planner@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                unit,
                root=root,
            )
        result = subprocess.run(
            ["dispat", "status", "--group", "products", "--strict", "--require-release", "--log-format", "json"],
            cwd=root,
            # A nested invocation otherwise resolves back to the caller's checkout.
            env={k: v for k, v in os.environ.items() if not k.startswith("DISPAT_")},
            text=True,
            capture_output=True,
            check=False,
        )
        events = [json.loads(line) for line in (result.stdout + "\n" + result.stderr).splitlines() if line.strip()]
        if result.returncode == 3 and not units:
            return None
        for event in events:
            if event["level"] in {"warn", "error"}:
                print(event["message"])
        result.check_returncode()
        if any(event["level"] == "error" for event in events):
            raise ValueError("Dispat reported a planning error")
        versions = {row["package"]: row["version"] for row in events if "package" in row and "version" in row}
        if set(versions) != PACKAGES.keys() or len(set(versions.values())) != 1:
            raise ValueError("Dispat did not plan the complete fixed group")
        old, _, new = versions["guard"].partition(" -> ")
        if old != baseline or not STABLE_TAG_PATTERN.fullmatch(f"v{new}"):
            raise ValueError("Unexpected Dispat stable version")
        return new


def plan(ref: str = "HEAD") -> tuple[str, str | None]:
    if git("rev-parse", "--is-shallow-repository") != "false":
        raise ValueError("Dispat requires full history and tags")
    tags = git("tag", "--merged", ref, "--list", "v*", "--sort=-version:refname").splitlines()
    tag = next((tag for tag in tags if STABLE_TAG_PATTERN.fullmatch(tag)), None)
    if tag is None:
        raise ValueError("No stable release tag in the selected history")
    history = git("log", "--no-merges", "--format=%B%x00", f"{tag}..{ref}")
    return tag[1:], planned_version(tag[1:], release_units(history))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Prepare the version and changelog for review.")
    parser.add_argument("--verify-merge", action="store_true")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    current = assert_repo_version(ROOT)
    baseline, version = plan("HEAD^1" if args.verify_merge else "HEAD")
    path = ROOT / "CHANGELOG.md"
    url = f"https://github.com/hashgraph-online/hol-guard/compare/v{baseline}...v{version}"
    heading = f"## [{version}]({url})"
    if args.verify_merge:
        headings = path.read_text(encoding="utf-8").splitlines()
        if current != version or args.write or headings.count(heading) != 1:
            raise ValueError("The reviewed version no longer matches the Dispat plan")
    elif current != baseline:
        raise ValueError("Repository version has no matching stable tag. Reconcile the previous release first.")
    elif args.write and version:
        text = path.read_text(encoding="utf-8")
        marker = "## Unreleased\n"
        if text.count(marker) != 1 or f"## [{version}]" in text:
            raise ValueError("Missing or ambiguous changelog insertion point")
        sync_repo_version(ROOT, version)
        path.write_text(text.replace(marker, f"{marker}\n{heading}\n"), encoding="utf-8")
    print(f"Dispat stable plan for the products group: {baseline} -> {version or 'unchanged'}")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as output:
            output.write(f"version={version or ''}\n")


if __name__ == "__main__":
    main()
