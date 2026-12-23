"""The git and package effect classes keep the tiers the remediation floor depends on.

Lowering a held or denied class would release a review a protection case relies on. This
test pins the tier of each class. Changing a tier means changing this table in the same pull
request, where a reviewer sees it, and the page that lists the git classes.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLASSES = ROOT / "contracts" / "effects" / "classes.v1.json"
PAGE = ROOT / "docs" / "guard" / "git-reviews-at-rung-1.md"

PINNED_TIERS = {
    "git.fetch.pinned": "routine-crossing",
    "git.fetch.unpinned": "denied",
    "git.push.routine": "routine-crossing",
    "git.push.force": "held-crossing",
    "git.push.protected": "held-crossing",
    "git.push.delete-ref": "held-crossing",
    "git.push.tag": "held-crossing",
    "git.push.workflow-change": "held-crossing",
    "git.push.foreign-remote": "held-crossing",
    "git.push.credential-file": "held-crossing",
    "git.push.secret-literal": "held-crossing",
    "git.push.known-secret": "denied",
    "package.install.fetch": "routine-crossing",
    "package.install.audit": "routine-crossing",
    "package.install.held": "held-crossing",
    "package.install.blocked": "denied",
    "package.publish.registry": "held-crossing",
}


def tiers() -> dict[str, str]:
    document = json.loads(CLASSES.read_text(encoding="utf-8"))
    return {
        entry["id"]: entry["tier"]
        for entry in document["classes"]
        if entry["id"].startswith(("git.", "package."))
    }


def test_no_git_or_package_class_is_lowered_added_or_dropped() -> None:
    assert tiers() == PINNED_TIERS


def test_the_page_lists_every_git_class_with_its_tier() -> None:
    page = PAGE.read_text(encoding="utf-8")
    label = {"routine-crossing": "routine, silent", "held-crossing": "held", "denied": "denied"}
    for identifier, tier in PINNED_TIERS.items():
        if identifier.startswith("git."):
            assert f"| `{identifier}` | {label[tier]} |" in page, identifier
